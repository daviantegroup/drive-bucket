package nbd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func TestNBDProtocolReadWriteFlushTrim(t *testing.T) {
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 16*1024*1024)
	eng := engine.New(c, meta, lru, memory.New(), metrics.New())

	// 1 MiB virtual disk with 64 KiB blocks for fast testing
	const blockSize = 64 * 1024
	const diskSize = 1024 * 1024
	bs, err := NewBlockStore(eng, "nbd-disk", diskSize, blockSize)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(bs, nil)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go func() {
		_ = srv.ServeConn(context.Background(), serverConn)
		_ = serverConn.Close()
	}()

	// 1. Fixed-Newstyle handshake with NBD_OPT_GO
	var greet [18]byte
	if _, err := io.ReadFull(clientConn, greet[:]); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(greet[0:8]) != nbdMagic {
		t.Fatalf("bad NBDMAGIC")
	}
	_ = binary.Write(clientConn, binary.BigEndian, uint32(nbdFlagFixedNewstyle|nbdFlagNoZeroes))

	// Send NBD_OPT_GO (empty export name)
	var opt [22]byte
	binary.BigEndian.PutUint64(opt[0:8], nbdOptMagic)
	binary.BigEndian.PutUint32(opt[8:12], nbdOptGo)
	binary.BigEndian.PutUint32(opt[12:16], 6) // 4-byte name len (0) + 2-byte info count (0)
	_, _ = clientConn.Write(opt[:])

	// Drain option replies until NBD_REP_ACK
	for {
		var repHdr [20]byte
		if _, err := io.ReadFull(clientConn, repHdr[:]); err != nil {
			t.Fatal(err)
		}
		repType := binary.BigEndian.Uint32(repHdr[12:16])
		repLen := binary.BigEndian.Uint32(repHdr[16:20])
		if repLen > 0 {
			_, _ = io.CopyN(io.Discard, clientConn, int64(repLen))
		}
		if repType == nbdRepAck {
			break
		}
	}

	sendReq := func(cmd uint16, cookie uint64, offset uint64, length uint32, payload []byte) (uint32, []byte) {
		var hdr [28]byte
		binary.BigEndian.PutUint32(hdr[0:4], nbdRequestMagic)
		binary.BigEndian.PutUint16(hdr[6:8], cmd)
		binary.BigEndian.PutUint64(hdr[8:16], cookie)
		binary.BigEndian.PutUint64(hdr[16:24], offset)
		binary.BigEndian.PutUint32(hdr[24:28], length)
		_, _ = clientConn.Write(hdr[:])
		if len(payload) > 0 {
			_, _ = clientConn.Write(payload)
		}
		if cmd == nbdCmdDisc {
			return 0, nil
		}
		var rep [16]byte
		if _, err := io.ReadFull(clientConn, rep[:]); err != nil {
			t.Fatal(err)
		}
		code := binary.BigEndian.Uint32(rep[4:8])
		var out []byte
		if cmd == nbdCmdRead && code == 0 {
			out = make([]byte, length)
			_, _ = io.ReadFull(clientConn, out)
		}
		return code, out
	}

	// 2. Thin-provisioned read returns zeroes
	code, z := sendReq(nbdCmdRead, 1, 0, 128, nil)
	if code != 0 || !bytes.Equal(z, make([]byte, 128)) {
		t.Fatalf("expected zeroed thin read, code=%d", code)
	}

	// 3. Cross-block write (spans block 0 -> block 1) + Flush + Read back
	payload := bytes.Repeat([]byte("EXT4-BLOCK-DATA!"), 100) // 1600 bytes
	offset := uint64(blockSize - 500)
	if code, _ := sendReq(nbdCmdWrite, 2, offset, uint32(len(payload)), payload); code != 0 {
		t.Fatalf("write failed: code=%d", code)
	}
	if code, _ := sendReq(nbdCmdFlush, 3, 0, 0, nil); code != 0 {
		t.Fatalf("flush failed: code=%d", code)
	}
	code, got := sendReq(nbdCmdRead, 4, offset, uint32(len(payload)), nil)
	if code != 0 || !bytes.Equal(got, payload) {
		t.Fatalf("readback mismatch: code=%d", code)
	}

	// 4. Trim block 0 & block 1 -> reads back zeroes and reclaims objects
	if code, _ := sendReq(nbdCmdTrim, 5, 0, blockSize*2, nil); code != 0 {
		t.Fatalf("trim failed: code=%d", code)
	}
	code, afterTrim := sendReq(nbdCmdRead, 6, offset, uint32(len(payload)), nil)
	if code != 0 || !bytes.Equal(afterTrim, make([]byte, len(payload))) {
		t.Fatalf("expected zeroes after trim")
	}

	sendReq(nbdCmdDisc, 7, 0, 0, nil)
}

func TestBlockStoreZeroElisionAndCompression(t *testing.T) {
	ctx := context.Background()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 32*1024*1024)
	eng := engine.New(c, meta, lru, memory.New(), metrics.New())

	const blockSize = 4 * 1024 * 1024 // 4 MiB
	const diskSize = 64 * 1024 * 1024 // 64 MiB
	bs, err := NewBlockStore(eng, "nbd-sparse", diskSize, blockSize)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Writing all zeros to unallocated blocks must allocate 0 objects and 0 dirty blocks
	zeros := make([]byte, blockSize+4096)
	if err := bs.WriteAt(ctx, 0, zeros); err != nil {
		t.Fatalf("WriteAt zeros: %v", err)
	}
	if err := bs.Trim(ctx, blockSize*2, blockSize*4+4096); err != nil {
		t.Fatalf("Trim unallocated: %v", err)
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatalf("Flush after zero writes: %v", err)
	}
	if objs, _ := eng.ListObjects("nbd-sparse", ""); len(objs) != 0 {
		t.Fatalf("expected 0 stored blocks after zero writes/trims, got %d", len(objs))
	}

	// 2. Writing 4 KiB of sparse filesystem metadata into a 4 MiB block must compress dramatically
	metaPage := bytes.Repeat([]byte("XFS-AG-SUPERBLOCK"), 240) // ~4080 bytes
	if err := bs.WriteAt(ctx, 0, metaPage); err != nil {
		t.Fatalf("WriteAt metadata: %v", err)
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatalf("Flush metadata: %v", err)
	}
	obj, err := eng.HeadObject("nbd-sparse", blockKey(0))
	if err != nil {
		t.Fatalf("HeadObject block 0: %v", err)
	}
	if obj.ContentType != compressedBlockContentType {
		t.Fatalf("expected compressed content type %q, got %q", compressedBlockContentType, obj.ContentType)
	}
	if obj.Size >= 32*1024 {
		t.Fatalf("expected 4 MiB sparse block to compress under 32 KiB, got %d bytes", obj.Size)
	}
	got, err := bs.ReadAt(ctx, 0, len(metaPage))
	if err != nil || !bytes.Equal(got, metaPage) {
		t.Fatalf("sparse compressed block readback mismatch: err=%v", err)
	}

	// 3. Overwriting that 4 KiB metadata back to all zeros must deallocate block 0 completely
	if err := bs.WriteAt(ctx, 0, make([]byte, len(metaPage))); err != nil {
		t.Fatalf("WriteAt zero overwrite: %v", err)
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatalf("Flush after zero overwrite: %v", err)
	}
	if _, err := eng.HeadObject("nbd-sparse", blockKey(0)); err != metadata.ErrObjectNotFound {
		t.Fatalf("expected block 0 to be deallocated after zero overwrite, err=%v", err)
	}

	// 4. Incompressible random 4 MiB block falls back to raw application/octet-stream and round-trips cleanly
	randBlk := make([]byte, blockSize)
	if _, err := rand.Read(randBlk); err != nil {
		t.Fatal(err)
	}
	if err := bs.WriteAt(ctx, blockSize, randBlk); err != nil {
		t.Fatalf("WriteAt random: %v", err)
	}
	if err := bs.Flush(ctx); err != nil {
		t.Fatalf("Flush random: %v", err)
	}
	randObj, err := eng.HeadObject("nbd-sparse", blockKey(1))
	if err != nil {
		t.Fatalf("HeadObject block 1: %v", err)
	}
	if randObj.ContentType != "application/octet-stream" || randObj.Size != blockSize {
		t.Fatalf("expected incompressible block stored raw, got type=%q size=%d", randObj.ContentType, randObj.Size)
	}
	gotRand, err := bs.ReadAt(ctx, blockSize, blockSize)
	if err != nil || !bytes.Equal(gotRand, randBlk) {
		t.Fatalf("random block readback mismatch: err=%v", err)
	}

	// 5. Truncated deflate block must fail integrity check rather than silently zero-filling
	compressed, ct := encodeBlock(bytes.Repeat([]byte("A"), blockSize))
	if ct != compressedBlockContentType || len(compressed) < 8 {
		t.Fatalf("expected compressible payload, ct=%q len=%d", ct, len(compressed))
	}
	if _, err := decodeBlock(compressed[:len(compressed)/2], compressedBlockContentType, blockSize); err == nil {
		t.Fatalf("expected decodeBlock to reject truncated deflate stream")
	}
}
