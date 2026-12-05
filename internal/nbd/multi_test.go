package nbd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

// fakeAddrConn wraps a net.Conn (e.g. net.Pipe) with a custom RemoteAddr so we can
// test VM IP / CIDR allowlist enforcement completely in-process without sockets.
type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (f fakeAddrConn) RemoteAddr() net.Addr { return f.remote }

type staticTCPAddr string

func (s staticTCPAddr) Network() string { return "tcp" }
func (s staticTCPAddr) String() string  { return string(s) }

func nbdSendOpt(t *testing.T, c net.Conn, opt uint32, payload []byte) {
	t.Helper()
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], nbdOptMagic)
	binary.BigEndian.PutUint32(hdr[8:12], opt)
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	if _, err := c.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if len(payload) > 0 {
		if _, err := c.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
}

func nbdBuildGoPayload(name string) []byte {
	b := make([]byte, 4+len(name)+2)
	binary.BigEndian.PutUint32(b[0:4], uint32(len(name)))
	copy(b[4:4+len(name)], name)
	return b
}

func nbdReadOptReply(t *testing.T, c net.Conn) (uint32, []byte) {
	t.Helper()
	var hdr [20]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	repType := binary.BigEndian.Uint32(hdr[12:16])
	repLen := binary.BigEndian.Uint32(hdr[16:20])
	var data []byte
	if repLen > 0 {
		data = make([]byte, repLen)
		if _, err := io.ReadFull(c, data); err != nil {
			t.Fatal(err)
		}
	}
	return repType, data
}

func TestMultiServerStrictPoolIPAllowlistAndExclusiveLock(t *testing.T) {
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)
	eng.SetMaxStorageBytes(100 * 1024 * 1024) // 100 MiB strict pool

	ctx := context.Background()
	// Allocate 60 MiB for vm1-disk (allowed only from 172.16.0.10)
	if _, err := eng.CreateVirtualDrive(ctx, "vm1-disk", 60*1024*1024, 1*1024*1024, []string{"172.16.0.10"}, false, "VM-1"); err != nil {
		t.Fatalf("CreateVirtualDrive vm1-disk: %v", err)
	}
	// Allocate 40 MiB for vm2-ro (allowed from 172.16.0.0/24, read-only)
	if _, err := eng.CreateVirtualDrive(ctx, "vm2-ro", 40*1024*1024, 1*1024*1024, []string{"172.16.0.0/24"}, true, "VM-2 RO"); err != nil {
		t.Fatalf("CreateVirtualDrive vm2-ro: %v", err)
	}
	// Strict hard allocation: even 16 MiB more must fail!
	if _, err := eng.CreateVirtualDrive(ctx, "vm3-over", 16*1024*1024, 1*1024*1024, nil, false, ""); !errors.Is(err, engine.ErrPoolCapacityExceeded) {
		t.Fatalf("expected ErrPoolCapacityExceeded, got %v", err)
	}
	pool := eng.PoolSummary(ctx)
	if pool.TotalBytes != 100*1024*1024 || pool.AllocatedBytes != 100*1024*1024 || pool.UnallocatedBytes != 0 {
		t.Fatalf("unexpected pool summary: %+v", pool)
	}

	ms := NewMultiServer(eng, nil)

	startSession := func(remoteIP string) (net.Conn, <-chan error) {
		sConn, cConn := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- ms.ServeConn(ctx, fakeAddrConn{Conn: sConn, remote: staticTCPAddr(remoteIP + ":44321")})
			_ = sConn.Close()
		}()
		var greet [18]byte
		if _, err := io.ReadFull(cConn, greet[:]); err != nil {
			t.Fatal(err)
		}
		_ = binary.Write(cConn, binary.BigEndian, uint32(nbdFlagFixedNewstyle|nbdFlagNoZeroes))
		return cConn, done
	}

	// 1. Unauthorized VM IP (10.0.0.99) is rejected on vm1-disk with NBD_REP_ERR_POLICY
	cUnauth, doneUnauth := startSession("10.0.0.99")
	nbdSendOpt(t, cUnauth, nbdOptGo, nbdBuildGoPayload("vm1-disk"))
	if rep, _ := nbdReadOptReply(t, cUnauth); rep != nbdRepErrPolicy {
		t.Fatalf("expected nbdRepErrPolicy for unauthorized IP, got 0x%x", rep)
	}
	nbdSendOpt(t, cUnauth, nbdOptAbort, nil)
	_, _ = nbdReadOptReply(t, cUnauth)
	_ = cUnauth.Close()
	<-doneUnauth

	// 2. Authorized VM-1 (172.16.0.10) attaches vm1-disk RW, writes & reads data
	c1, done1 := startSession("172.16.0.10")
	nbdSendOpt(t, c1, nbdOptGo, nbdBuildGoPayload("vm1-disk"))
	for {
		rep, _ := nbdReadOptReply(t, c1)
		if rep == nbdRepAck {
			break
		}
		if rep != nbdRepInfo {
			t.Fatalf("unexpected reply attaching vm1-disk: 0x%x", rep)
		}
	}
	if !ms.IsAttached("vm1-disk") || ms.AttachmentStatus("vm1-disk").ClientIP != "172.16.0.10" {
		t.Fatalf("expected vm1-disk attached by 172.16.0.10, got %+v", ms.AttachmentStatus("vm1-disk"))
	}

	// 3. Second concurrent RW attach (even from same IP) is rejected with NBD_REP_ERR_POLICY!
	cDup, doneDup := startSession("172.16.0.10")
	nbdSendOpt(t, cDup, nbdOptGo, nbdBuildGoPayload("vm1-disk"))
	if rep, _ := nbdReadOptReply(t, cDup); rep != nbdRepErrPolicy {
		t.Fatalf("expected nbdRepErrPolicy on duplicate RW attach, got 0x%x", rep)
	}
	nbdSendOpt(t, cDup, nbdOptAbort, nil)
	_, _ = nbdReadOptReply(t, cDup)
	_ = cDup.Close()
	<-doneDup

	// 4. VM-1 writes 4096 bytes at offset 4096 and reads them back
	payload := bytes.Repeat([]byte("SAN-BLOCK-DATA!!"), 256)
	var wReq [28]byte
	binary.BigEndian.PutUint32(wReq[0:4], nbdRequestMagic)
	binary.BigEndian.PutUint16(wReq[6:8], nbdCmdWrite)
	binary.BigEndian.PutUint64(wReq[8:16], 1)
	binary.BigEndian.PutUint64(wReq[16:24], 4096)
	binary.BigEndian.PutUint32(wReq[24:28], uint32(len(payload)))
	_, _ = c1.Write(wReq[:])
	_, _ = c1.Write(payload)
	var wRep [16]byte
	_, _ = io.ReadFull(c1, wRep[:])
	if binary.BigEndian.Uint32(wRep[4:8]) != nbdErrNone {
		t.Fatalf("write failed: err=%d", binary.BigEndian.Uint32(wRep[4:8]))
	}

	// Read back
	var rReq [28]byte
	binary.BigEndian.PutUint32(rReq[0:4], nbdRequestMagic)
	binary.BigEndian.PutUint16(rReq[6:8], nbdCmdRead)
	binary.BigEndian.PutUint64(rReq[8:16], 2)
	binary.BigEndian.PutUint64(rReq[16:24], 4096)
	binary.BigEndian.PutUint32(rReq[24:28], 4096)
	_, _ = c1.Write(rReq[:])
	var rRep [16]byte
	_, _ = io.ReadFull(c1, rRep[:])
	got := make([]byte, 4096)
	_, _ = io.ReadFull(c1, got)
	if !bytes.Equal(got, payload) {
		t.Fatal("readback mismatch on vm1-disk")
	}

	// 5. ForceDetach immediately drops VM-1 and releases the lock
	if n := ms.ForceDetach("vm1-disk"); n != 1 {
		t.Fatalf("expected ForceDetach=1, got %d", n)
	}
	_ = c1.Close()
	select {
	case <-done1:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for detached session to exit")
	}
	if ms.IsAttached("vm1-disk") {
		t.Fatal("expected vm1-disk to be detached after ForceDetach")
	}

	// 6. Read-only drive rejects write with NBD_ERR_EPERM and allows multiple readers
	cRO1, doneRO1 := startSession("172.16.0.20")
	nbdSendOpt(t, cRO1, nbdOptGo, nbdBuildGoPayload("vm2-ro"))
	for {
		rep, _ := nbdReadOptReply(t, cRO1)
		if rep == nbdRepAck {
			break
		}
	}
	cRO2, doneRO2 := startSession("172.16.0.21")
	nbdSendOpt(t, cRO2, nbdOptGo, nbdBuildGoPayload("vm2-ro"))
	for {
		rep, _ := nbdReadOptReply(t, cRO2)
		if rep == nbdRepAck {
			break
		}
	}
	if ms.AttachmentStatus("vm2-ro").ClientCount != 2 {
		t.Fatalf("expected 2 concurrent RO readers, got %+v", ms.AttachmentStatus("vm2-ro"))
	}
	// Attempt write on RO drive -> NBD_ERR_EPERM
	_, _ = cRO1.Write(wReq[:])
	_, _ = cRO1.Write(payload)
	_, _ = io.ReadFull(cRO1, wRep[:])
	if binary.BigEndian.Uint32(wRep[4:8]) != nbdErrEPERM {
		t.Fatalf("expected nbdErrEPERM on RO drive write, got %d", binary.BigEndian.Uint32(wRep[4:8]))
	}
	_ = cRO1.Close()
	_ = cRO2.Close()
	<-doneRO1
	<-doneRO2
}

func TestAsyncDriveDeletionHidesExportAndResumesOnRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "catalog.db")
	cacheDir := filepath.Join(dir, "cache")
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	mem := memory.New()

	meta1, err := metadata.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	lru1, _ := cache.NewDiskLRU(cacheDir, 32*1024*1024)
	eng1 := engine.New(c, meta1, lru1, mem, metrics.New())
	eng1.SetMaxStorageBytes(100 * 1024 * 1024)

	ctx := context.Background()
	drv, err := eng1.CreateVirtualDrive(ctx, "media-disk", 64*1024*1024, 64*1024, nil, false, "8TB sim")
	if err != nil {
		t.Fatalf("CreateVirtualDrive: %v", err)
	}
	// Seed 24 chunks into the drive's bucket
	for i := 0; i < 24; i++ {
		if _, err := eng1.PutObject(ctx, drv.Bucket, blockKey(uint64(i)), "application/octet-stream", bytes.NewReader([]byte("chunk-data"))); err != nil {
			t.Fatalf("PutObject chunk %d: %v", i, err)
		}
	}

	// Mark deleting directly (simulating a daemon crash right after persisting deleting state)
	if err := meta1.SetDriveState("media-disk", metadata.DriveStateDeleting); err != nil {
		t.Fatal(err)
	}
	if eng1.TotalAllocatedDriveBytes() != 0 {
		t.Fatalf("expected deleting drive excluded from allocated pool, got %d", eng1.TotalAllocatedDriveBytes())
	}

	// Verify MultiServer rejects attaching a drive in deleting state
	ms := NewMultiServer(eng1, nil)
	sConn, cConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ms.ServeConn(ctx, fakeAddrConn{Conn: sConn, remote: staticTCPAddr("127.0.0.1:45000")})
		_ = sConn.Close()
	}()
	var greet [18]byte
	_, _ = io.ReadFull(cConn, greet[:])
	_ = binary.Write(cConn, binary.BigEndian, uint32(nbdFlagFixedNewstyle|nbdFlagNoZeroes))
	nbdSendOpt(t, cConn, nbdOptGo, nbdBuildGoPayload("media-disk"))
	if rep, _ := nbdReadOptReply(t, cConn); rep != nbdRepErrUnknown {
		t.Fatalf("expected nbdRepErrUnknown for deleting drive, got 0x%x", rep)
	}
	nbdSendOpt(t, cConn, nbdOptAbort, nil)
	_, _ = nbdReadOptReply(t, cConn)
	_ = cConn.Close()
	<-done

	// Simulate restart: close meta1, reopen meta2 on the same SQLite DB, call eng2.Start(ctx)
	eng1.Close()
	_ = meta1.Close()

	meta2, err := metadata.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta2.Close() })
	lru2, _ := cache.NewDiskLRU(cacheDir, 32*1024*1024)
	eng2 := engine.New(c, meta2, lru2, mem, metrics.New())
	eng2.Start(ctx)
	t.Cleanup(eng2.Close)

	// Wait for resumed background purge to finish deleting all 24 chunks + bucket + drive record
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := eng2.GetVirtualDrive("media-disk"); errors.Is(err, metadata.ErrDriveNotFound) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := eng2.GetVirtualDrive("media-disk"); !errors.Is(err, metadata.ErrDriveNotFound) {
		t.Fatalf("expected media-disk to be purged after restart recovery, err=%v", err)
	}
	if meta2.BucketExists(drv.Bucket) {
		t.Fatalf("expected backing bucket %s to be deleted", drv.Bucket)
	}
}
