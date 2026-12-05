package nbd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/s3"
)

func TestSystemBucketIsolationAndDriveOverflowGuards(t *testing.T) {
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, err := metadata.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)
	eng.SetMaxStorageBytes(256 * 1024 * 1024)

	ctx := context.Background()

	// 1. Overflow & invalid blockSize checks (math.MaxInt64 must NEVER wrap negative!)
	for _, badSz := range []int64{math.MaxInt64, math.MaxInt64 - 10, engine.MaxDriveSizeBytes + 1} {
		if _, err := eng.CreateVirtualDrive(ctx, "overflow-drv", badSz, 0, nil, false, ""); !errors.Is(err, engine.ErrDriveSizeTooLarge) {
			t.Fatalf("CreateVirtualDrive(%d): want ErrDriveSizeTooLarge, got %v", badSz, err)
		}
	}
	if _, err := eng.CreateVirtualDrive(ctx, "bad-blk", 32*1024*1024, 5000, nil, false, ""); !errors.Is(err, engine.ErrInvalidDriveBlockSize) {
		t.Fatalf("unaligned blockSize: want ErrInvalidDriveBlockSize, got %v", err)
	}
	if _, err := eng.CreateVirtualDrive(ctx, "huge-blk", 32*1024*1024, 64*1024*1024, nil, false, ""); !errors.Is(err, engine.ErrInvalidDriveBlockSize) {
		t.Fatalf("oversized blockSize: want ErrInvalidDriveBlockSize, got %v", err)
	}

	// 2. Create user bucket + virtual drive, verify system bucket isolation
	if err := eng.CreateBucket("user-logs"); err != nil {
		t.Fatal(err)
	}
	if err := eng.CreateBucket("nbd-user-attempt"); !errors.Is(err, metadata.ErrInvalidBucketName) {
		t.Fatalf("creating reserved nbd-* bucket must fail with ErrInvalidBucketName, got %v", err)
	}

	drv, err := eng.CreateVirtualDrive(ctx, "vm-root", 64*1024*1024, 1024*1024, nil, false, "")
	if err != nil {
		t.Fatalf("CreateVirtualDrive: %v", err)
	}
	if _, err := eng.ResizeVirtualDrive(ctx, "vm-root", math.MaxInt64); !errors.Is(err, engine.ErrDriveSizeTooLarge) {
		t.Fatalf("ResizeVirtualDrive(MaxInt64): want ErrDriveSizeTooLarge, got %v", err)
	}

	// Seed a block in drv.Bucket
	if _, err := eng.PutObject(ctx, drv.Bucket, blockKey(0), "application/octet-stream", bytes.NewReader([]byte("superblock"))); err != nil {
		t.Fatal(err)
	}

	// User ListBuckets hides nbd-vm-root
	userBuckets := eng.ListBuckets()
	if len(userBuckets) != 1 || userBuckets[0].Name != "user-logs" {
		t.Fatalf("expected only user-logs in eng.ListBuckets(), got %+v", userBuckets)
	}
	if err := eng.DeleteBucket(drv.Bucket); !errors.Is(err, engine.ErrSystemBucketProtected) {
		t.Fatalf("DeleteBucket on system bucket: want ErrSystemBucketProtected, got %v", err)
	}
	if err := eng.SetBucketRetention(drv.Bucket, time.Second); !errors.Is(err, engine.ErrSystemBucketProtected) {
		t.Fatalf("SetBucketRetention on system bucket: want ErrSystemBucketProtected, got %v", err)
	}

	// Even if retention_seconds were somehow non-zero in raw metadata, SweepExpired must NEVER touch system buckets!
	_ = meta.SetBucketRetention(drv.Bucket, 1)
	time.Sleep(5 * time.Millisecond)
	if swept, err := eng.SweepExpired(ctx); err != nil || swept != 0 {
		t.Fatalf("SweepExpired touched system bucket: swept=%d err=%v", swept, err)
	}
	if _, err := eng.HeadObject(drv.Bucket, blockKey(0)); err != nil {
		t.Fatalf("system block lost after SweepExpired: %v", err)
	}

	// S3 gateway blocks all direct access to nbd-* buckets
	ak, sk := "root_ak_12345", "root_sk_1234567890123456"
	s3Srv := s3.NewServer(eng, s3.NewAuthenticator(ak, sk, "us-east-1"), reg, nil, 0)
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodPut} {
		req := httptest.NewRequest(m, "http://s3.local/"+drv.Bucket, nil)
		s3.SignRequest(req, ak, sk, "us-east-1", "UNSIGNED-PAYLOAD", time.Now().UTC())
		rec := httptest.NewRecorder()
		s3Srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("S3 %s /%s: want 403, got %d (%s)", m, drv.Bucket, rec.Code, rec.Body.String())
		}
	}
}

func TestBlockStoreBoundedDirtyHeapAndSparsePiBTrim(t *testing.T) {
	ctx := context.Background()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 64*1024*1024)
	eng := engine.New(c, meta, lru, memory.New(), metrics.New())

	// 1. 1 PiB sparse thin-provisioned Trim must finish in O(allocated) (<100ms), not O(268M blocks)!
	pibStore, err := NewBlockStore(eng, "nbd-pib-sparse", engine.MaxDriveSizeBytes, 4*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	if err := pibStore.WriteAt(ctx, 0, []byte("PIB-HEADER")); err != nil {
		t.Fatal(err)
	}
	if err := pibStore.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := pibStore.Trim(ctx, 0, engine.MaxDriveSizeBytes); err != nil {
		t.Fatalf("1 PiB Trim failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("1 PiB sparse Trim took %s (expected O(allocated) fast path)", elapsed)
	}

	// 2. Aggressive unaligned hole-punching (Trim) & partial-zero WriteAt across 64 x 1 MiB blocks
	// with maxDirtyBlocks=4 MUST never exceed 4 dirty blocks in RAM and keep HeapInuse < 128 MiB!
	const blkSz = 1024 * 1024 // 1 MiB
	const numBlks = 64
	bs, err := NewBlockStore(eng, "nbd-holepunch", numBlks*blkSz, blkSz)
	if err != nil {
		t.Fatal(err)
	}
	bs.SetMaxDirtyBlocks(4)

	pattern := bytes.Repeat([]byte{0x5A}, blkSz)
	for i := 0; i < numBlks; i++ {
		if err := bs.WriteAt(ctx, int64(i)*blkSz, pattern); err != nil {
			t.Fatalf("seed block %d: %v", i, err)
		}
		if dc := bs.DirtyBlockCount(); dc >= 4 {
			t.Fatalf("DirtyBlockCount after WriteAt=%d (must flush at 4)", dc)
		}
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	// Punch 4 KiB unaligned holes via Trim across all 64 blocks
	for i := 0; i < numBlks; i++ {
		if err := bs.Trim(ctx, int64(i)*blkSz+4096, 8192); err != nil {
			t.Fatalf("unaligned Trim %d: %v", i, err)
		}
		if dc := bs.DirtyBlockCount(); dc >= 4 {
			t.Fatalf("DirtyBlockCount after unaligned Trim=%d (must flush at 4)", dc)
		}
	}
	// Partial zero-writes across all 64 blocks
	zeroSlice := make([]byte, 4096)
	for i := 0; i < numBlks; i++ {
		if err := bs.WriteAt(ctx, int64(i)*blkSz+16384, zeroSlice); err != nil {
			t.Fatalf("partial zero WriteAt %d: %v", i, err)
		}
		if dc := bs.DirtyBlockCount(); dc >= 4 {
			t.Fatalf("DirtyBlockCount after partial zero WriteAt=%d (must flush at 4)", dc)
		}
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapInuse >= 128*1024*1024 {
		t.Fatalf("HeapInuse=%d bytes (>= 128 MiB cap)", ms.HeapInuse)
	}

	// Verify hole-punched & zero-written ranges read back zeros while surrounding bytes remain 0x5A
	got, err := bs.ReadAt(ctx, 0, 24576)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[0:4096], bytes.Repeat([]byte{0x5A}, 4096)) ||
		!bytes.Equal(got[4096:12288], make([]byte, 8192)) ||
		!bytes.Equal(got[12288:16384], bytes.Repeat([]byte{0x5A}, 4096)) ||
		!bytes.Equal(got[16384:20480], make([]byte, 4096)) ||
		!bytes.Equal(got[20480:24576], bytes.Repeat([]byte{0x5A}, 4096)) {
		t.Fatal("hole-punched block contents corrupted")
	}
}

func TestIPv6ZoneAllowlistsHandshakeDeadlineAndLiveSessionSync(t *testing.T) {
	// 1. IPv6 link-local zone stripping & dual-stack catch-alls
	if got := extractClientIP(staticTCPAddr("[fe80::1234%eth0]:44123")); got != "fe80::1234" {
		t.Fatalf("extractClientIP zone strip: got %q, want 'fe80::1234'", got)
	}
	if !IsIPAllowed("fe80::1234%eth0", []string{"fe80::/64"}) {
		t.Fatalf("expected %s to match fe80::/64", "fe80::1234%eth0")
	}
	if !IsIPAllowed("fe80::1234%wlan0", []string{"fe80::1234"}) {
		t.Fatalf("expected %s to match fe80::1234", "fe80::1234%wlan0")
	}
	if !IsIPAllowed("172.16.0.10", []string{"::/0"}) {
		t.Fatal("expected IPv4 client on dual-stack socket to match ::/0 catch-all")
	}
	if !IsIPAllowed("::ffff:172.16.0.10", []string{"172.16.0.0/24"}) {
		t.Fatal("expected IPv4-mapped IPv6 address to match 172.16.0.0/24")
	}
	if IsIPAllowed("172.16.0.10", []string{"2001:db8::/32"}) {
		t.Fatal("IPv4 client must NEVER match 2001:db8::/32")
	}

	// 2. Handshake deadline + live Resize / ReadOnly / AllowedIPs sync on active VM session
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.db"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	eng := engine.New(c, meta, lru, memory.New(), metrics.New())
	eng.SetMaxStorageBytes(128 * 1024 * 1024)

	ctx := context.Background()
	if _, err := eng.CreateVirtualDrive(ctx, "live-vm", 32*1024*1024, 1024*1024, []string{"fe80::/64"}, false, ""); err != nil {
		t.Fatal(err)
	}

	ms := NewMultiServer(eng, nil)
	ms.SetHandshakeTimeout(80 * time.Millisecond)

	// Hung handshake client must time out within ~80ms
	sHung, cHung := net.Pipe()
	hungDone := make(chan error, 1)
	go func() {
		hungDone <- ms.ServeConn(ctx, fakeAddrConn{Conn: sHung, remote: staticTCPAddr("[fe80::1%eth0]:50000")})
		_ = sHung.Close()
	}()
	var greet [18]byte
	_, _ = io.ReadFull(cHung, greet[:])
	select {
	case err := <-hungDone:
		if err == nil {
			t.Fatal("expected timeout error on stalled handshake")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled handshake did not enforce deadline")
	}
	_ = cHung.Close()

	// Restore generous handshake timeout and attach VM over link-local IPv6 with %eth0 zone!
	ms.SetHandshakeTimeout(5 * time.Second)
	sConn, cConn := net.Pipe()
	sessDone := make(chan error, 1)
	go func() {
		sessDone <- ms.ServeConn(ctx, fakeAddrConn{Conn: sConn, remote: staticTCPAddr("[fe80::abcd%eth0]:50001")})
		_ = sConn.Close()
	}()
	_, _ = io.ReadFull(cConn, greet[:])
	_ = binary.Write(cConn, binary.BigEndian, uint32(nbdFlagFixedNewstyle|nbdFlagNoZeroes))
	nbdSendOpt(t, cConn, nbdOptGo, nbdBuildGoPayload("live-vm"))
	for {
		rep, _ := nbdReadOptReply(t, cConn)
		if rep == nbdRepAck {
			break
		}
	}

	sendCmd := func(cmd uint16, cookie uint64, offset uint64, length uint32, data []byte) (uint32, []byte) {
		var hdr [28]byte
		binary.BigEndian.PutUint32(hdr[0:4], nbdRequestMagic)
		binary.BigEndian.PutUint16(hdr[6:8], cmd)
		binary.BigEndian.PutUint64(hdr[8:16], cookie)
		binary.BigEndian.PutUint64(hdr[16:24], offset)
		binary.BigEndian.PutUint32(hdr[24:28], length)
		if _, err := cConn.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
		if len(data) > 0 {
			if _, err := cConn.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		var rep [16]byte
		if _, err := io.ReadFull(cConn, rep[:]); err != nil {
			t.Fatal(err)
		}
		errCode := binary.BigEndian.Uint32(rep[4:8])
		var out []byte
		if cmd == nbdCmdRead && errCode == nbdErrNone {
			out = make([]byte, length)
			if _, err := io.ReadFull(cConn, out); err != nil {
				t.Fatal(err)
			}
		}
		return errCode, out
	}

	// Writing at 40 MiB fails before resize (32 MiB drive)
	data4K := bytes.Repeat([]byte("GROW"), 1024)
	if code, _ := sendCmd(nbdCmdWrite, 1, 40*1024*1024, 4096, data4K); code != nbdErrEIO {
		t.Fatalf("write past 32 MiB before resize: want EIO, got %d", code)
	}

	// Live Online Resize to 64 MiB propagates immediately to the active session!
	if _, err := eng.ResizeVirtualDrive(ctx, "live-vm", 64*1024*1024); err != nil {
		t.Fatalf("ResizeVirtualDrive: %v", err)
	}
	if code, _ := sendCmd(nbdCmdWrite, 2, 40*1024*1024, 4096, data4K); code != nbdErrNone {
		t.Fatalf("write at 40 MiB after live resize failed: code=%d", code)
	}
	if code, got := sendCmd(nbdCmdRead, 3, 40*1024*1024, 4096, nil); code != nbdErrNone || !bytes.Equal(got, data4K) {
		t.Fatalf("read at 40 MiB after live resize mismatch: code=%d", code)
	}

	// Live RW -> RO toggle propagates immediately to the active session!
	if _, err := eng.UpdateVirtualDriveAccess("live-vm", []string{"fe80::/64"}, true, "flipped RO"); err != nil {
		t.Fatal(err)
	}
	if code, _ := sendCmd(nbdCmdWrite, 4, 0, 4096, data4K); code != nbdErrEPERM {
		t.Fatalf("write after live RO flip: want EPERM, got %d", code)
	}
	if code, got := sendCmd(nbdCmdRead, 5, 40*1024*1024, 4096, nil); code != nbdErrNone || !bytes.Equal(got, data4K) {
		t.Fatalf("read after live RO flip failed: code=%d", code)
	}

	// Revoking client IP immediately disconnects the active session!
	if _, err := eng.UpdateVirtualDriveAccess("live-vm", []string{"10.99.0.1"}, true, "revoked IP"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sessDone:
	case <-time.After(2 * time.Second):
		t.Fatal("revoking client IP did not disconnect active NBD session")
	}
	_ = cConn.Close()
}
