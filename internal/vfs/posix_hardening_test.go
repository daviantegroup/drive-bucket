package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

type countingStore struct {
	backend.BlobStore
	gets atomic.Int32
	puts atomic.Int32
}

func (c *countingStore) GetBlob(ctx context.Context, remoteID string) (io.ReadCloser, error) {
	c.gets.Add(1)
	return c.BlobStore.GetBlob(ctx, remoteID)
}

func (c *countingStore) PutBlob(ctx context.Context, name string, r io.Reader, size int64) (string, error) {
	c.puts.Add(1)
	return c.BlobStore.PutBlob(ctx, name, r, size)
}

func TestVFSFsyncCloseFlushZeroDownloadOTruncAndPersistedAttrs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, err := metadata.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	store := &countingStore{BlobStore: memory.New()}
	eng := engine.New(c, meta, lru, store, metrics.New())

	fs1, err := New(eng, "posix-bkt", false, 0)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fsync commits dirty handle durably before Release
	fAttr, fh, err := fs1.CreateMode(ctx, RootIno, "run.sh", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if fAttr.Mode != 0o100755 {
		t.Fatalf("CreateMode 0755: got mode %#o", fAttr.Mode)
	}
	script := []byte("#!/bin/sh\necho ok\n")
	if _, err := fs1.Write(fh, 0, script); err != nil {
		t.Fatal(err)
	}
	if err := fs1.Fsync(ctx, fh, false); err != nil {
		t.Fatalf("Fsync failed: %v", err)
	}
	var raw bytes.Buffer
	if _, err := eng.GetObject(ctx, "posix-bkt", "run.sh", &raw); err != nil || !bytes.Equal(raw.Bytes(), script) {
		t.Fatalf("object not durable immediately after Fsync: err=%v got=%q", err, raw.String())
	}
	if err := fs1.Release(ctx, fh); err != nil {
		t.Fatal(err)
	}

	// 2. Dirty open handle NOT released before FS.Close() MUST still be flushed on unmount!
	_, dirtyFH, err := fs1.Create(ctx, RootIno, "unmount-dirty.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs1.Write(dirtyFH, 0, []byte("survived-unmount-close")); err != nil {
		t.Fatal(err)
	}
	fs1.Close()

	// 3. Remount fresh FS2: verify unmount-dirty.txt survived AND run.sh kept mode 0755!
	fs2, err := New(eng, "posix-bkt", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fs2.Close)

	dirtyLookup, err := fs2.Lookup(RootIno, "unmount-dirty.txt")
	if err != nil || dirtyLookup.Size != uint64(len("survived-unmount-close")) {
		t.Fatalf("unmount-dirty.txt lost on FS.Close(): attr=%+v err=%v", dirtyLookup, err)
	}
	runLookup, err := fs2.Lookup(RootIno, "run.sh")
	if err != nil || runLookup.Mode != 0o100755 {
		t.Fatalf("run.sh mode not persisted across remount: got %#o err=%v", runLookup.Mode, err)
	}

	// 4. O_TRUNC on a cold 2 MiB file MUST NOT download from the backend!
	bigAttr, bigFH, err := fs2.Create(ctx, RootIno, "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs2.Write(bigFH, 0, bytes.Repeat([]byte("L"), 2*1024*1024)); err != nil {
		t.Fatal(err)
	}
	if err := fs2.Release(ctx, bigFH); err != nil {
		t.Fatal(err)
	}
	lru.Clear()
	store.gets.Store(0)

	trAttr, trFH, err := fs2.OpenFlags(ctx, bigAttr.Ino, true, true)
	if err != nil {
		t.Fatalf("OpenFlags(O_TRUNC) failed: %v", err)
	}
	if store.gets.Load() != 0 {
		t.Fatalf("O_TRUNC downloaded cold object (%d GetBlob calls); expected 0!", store.gets.Load())
	}
	if trAttr.Size != 0 {
		t.Fatalf("expected truncated size 0, got %d", trAttr.Size)
	}
	if _, err := fs2.Write(trFH, 0, []byte("tiny")); err != nil {
		t.Fatal(err)
	}
	if err := fs2.Release(ctx, trFH); err != nil {
		t.Fatal(err)
	}

	// 5. SetAttr chmod + utimens updates metadata in O(1) with 0 GetBlob / 0 PutBlob calls!
	lru.Clear()
	store.gets.Store(0)
	store.puts.Store(0)
	newMode := uint32(0o750)
	fixedTime := time.Date(2025, 5, 20, 10, 15, 30, 123456000, time.UTC)
	updatedAttr, err := fs2.SetAttr(ctx, bigAttr.Ino, SetAttrOpts{
		Mode:  &newMode,
		Mtime: &fixedTime,
	})
	if err != nil {
		t.Fatalf("SetAttr failed: %v", err)
	}
	if store.gets.Load() != 0 || store.puts.Load() != 0 {
		t.Fatalf("SetAttr chmod/utimens performed blob I/O: gets=%d puts=%d", store.gets.Load(), store.puts.Load())
	}
	if updatedAttr.Mode != 0o100750 || !updatedAttr.Mtime.Equal(fixedTime) {
		t.Fatalf("SetAttr mismatch: mode=%#o mtime=%v", updatedAttr.Mode, updatedAttr.Mtime)
	}

	// Remount FS3 to prove chmod + utimens persisted in SQLite!
	fs3, err := New(eng, "posix-bkt", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs3.Close()
	reloaded, err := fs3.Lookup(RootIno, "large.bin")
	if err != nil || reloaded.Mode != 0o100750 || !reloaded.Mtime.Equal(fixedTime) || reloaded.Size != 4 {
		t.Fatalf("persisted SetAttr mismatch after remount: %+v err=%v", reloaded, err)
	}
}

func TestVFSDirectoryRenameAndParentInodes(t *testing.T) {
	ctx := context.Background()
	fs := newTestVFS(t, false)
	defer fs.Close()

	srcDir, err := fs.MkdirMode(ctx, RootIno, "project-v1", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	subDir, err := fs.Mkdir(ctx, srcDir.Ino, "bin")
	if err != nil {
		t.Fatal(err)
	}
	deepDir, err := fs.Mkdir(ctx, subDir.Ino, "linux")
	if err != nil {
		t.Fatal(err)
	}

	// Verify accurate ".." parent inode chain
	if p, err := fs.ParentIno(deepDir.Ino); err != nil || p != subDir.Ino {
		t.Fatalf("ParentIno(deep) = %d (err=%v), want %d", p, err, subDir.Ino)
	}
	if p, err := fs.ParentIno(subDir.Ino); err != nil || p != srcDir.Ino {
		t.Fatalf("ParentIno(sub) = %d (err=%v), want %d", p, err, srcDir.Ino)
	}
	if p, err := fs.ParentIno(srcDir.Ino); err != nil || p != RootIno {
		t.Fatalf("ParentIno(src) = %d (err=%v), want %d", p, err, RootIno)
	}
	if p, err := fs.ParentIno(RootIno); err != nil || p != RootIno {
		t.Fatalf("ParentIno(Root) = %d (err=%v), want %d", p, err, RootIno)
	}

	// Create file inside deepDir and keep an open writable handle across directory Rename!
	appAttr, fh, err := fs.CreateMode(ctx, deepDir.Ino, "app", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Write(fh, 0, []byte("binary-v1")); err != nil {
		t.Fatal(err)
	}
	if err := fs.FsyncDir(ctx, deepDir.Ino); err != nil {
		t.Fatalf("FsyncDir failed: %v", err)
	}

	// Moving a directory into a subdirectory of itself MUST return EINVAL
	if err := fs.Rename(ctx, RootIno, "project-v1", subDir.Ino, "illegal"); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("rename dir into own subdir: want EINVAL, got %v", err)
	}

	// Moving onto a non-empty target directory MUST return ENOTEMPTY
	nonEmpty, _ := fs.Mkdir(ctx, RootIno, "occupied")
	_, occFH, _ := fs.Create(ctx, nonEmpty.Ino, "keep.txt")
	_ = fs.Release(ctx, occFH)
	if err := fs.Rename(ctx, RootIno, "project-v1", RootIno, "occupied"); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("rename dir onto non-empty dir: want ENOTEMPTY, got %v", err)
	}

	// Rename entire directory tree project-v1 -> project-v2!
	if err := fs.Rename(ctx, RootIno, "project-v1", RootIno, "project-v2"); err != nil {
		t.Fatalf("directory Rename failed: %v", err)
	}
	if _, err := fs.Lookup(RootIno, "project-v1"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("old directory still exists after Rename: %v", err)
	}

	movedRoot, err := fs.Lookup(RootIno, "project-v2")
	if err != nil || movedRoot.Ino != srcDir.Ino || movedRoot.Mode != 0o040700 {
		t.Fatalf("moved root dir mismatch: %+v err=%v (want ino=%d mode=040700)", movedRoot, err, srcDir.Ino)
	}

	// Write additional bytes through the pre-existing open handle and close it!
	if _, err := fs.Write(fh, 9, []byte("-patched")); err != nil {
		t.Fatal(err)
	}
	if err := fs.Release(ctx, fh); err != nil {
		t.Fatal(err)
	}

	movedBin, err := fs.Lookup(movedRoot.Ino, "bin")
	if err != nil || movedBin.Ino != subDir.Ino {
		t.Fatalf("moved bin dir mismatch: %+v err=%v", movedBin, err)
	}
	movedLinux, err := fs.Lookup(movedBin.Ino, "linux")
	if err != nil || movedLinux.Ino != deepDir.Ino {
		t.Fatalf("moved linux dir mismatch: %+v err=%v", movedLinux, err)
	}
	movedApp, err := fs.Lookup(movedLinux.Ino, "app")
	if err != nil || movedApp.Ino != appAttr.Ino || movedApp.Mode != 0o100755 {
		t.Fatalf("moved app file mismatch: %+v err=%v", movedApp, err)
	}
	rfh, err := fs.Open(ctx, movedApp.Ino, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fs.Read(rfh, 0, 64)
	_ = fs.Release(ctx, rfh)
	if err != nil || string(got) != "binary-v1-patched" {
		t.Fatalf("read moved app mismatch: %q err=%v", got, err)
	}
}

func TestVFSMultiProcessSharedORDWRCoherency(t *testing.T) {
	ctx := context.Background()
	fs := newTestVFS(t, false)
	defer fs.Close()

	// Simulate PostgreSQL relation file opened O_RDWR simultaneously by 8 backends + 1 reader O_RDWR
	attr, initFH, err := fs.CreateMode(ctx, RootIno, "pgbench_accounts", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Write(initFH, 0, bytes.Repeat([]byte{0xAA}, 8*8192)); err != nil {
		t.Fatal(err)
	}
	if err := fs.Release(ctx, initFH); err != nil {
		t.Fatal(err)
	}

	// Open 8 concurrent O_RDWR handles simultaneously BEFORE any writes happen
	fhs := make([]uint64, 8)
	for i := 0; i < 8; i++ {
		fh, err := fs.Open(ctx, attr.Ino, true)
		if err != nil {
			t.Fatalf("backend %d open O_RDWR: %v", i, err)
		}
		fhs[i] = fh
	}

	// Each backend writes its own 8 KiB page without flushing/closing
	for i := 0; i < 8; i++ {
		page := bytes.Repeat([]byte{byte('0' + i)}, 8192)
		if _, err := fs.Write(fhs[i], int64(i*8192), page); err != nil {
			t.Fatalf("backend %d write: %v", i, err)
		}
	}

	// A 9th O_RDWR handle (like psql seq scan) opens while all 8 are still open and MUST see all 8 pages!
	scanFH, err := fs.Open(ctx, attr.Ino, true)
	if err != nil {
		t.Fatal(err)
	}
	liveData, err := fs.Read(scanFH, 0, 8*8192)
	if err != nil || len(liveData) != 8*8192 {
		t.Fatalf("live O_RDWR scan read len=%d err=%v", len(liveData), err)
	}
	for i := 0; i < 8; i++ {
		want := bytes.Repeat([]byte{byte('0' + i)}, 8192)
		if !bytes.Equal(liveData[i*8192:(i+1)*8192], want) {
			t.Fatalf("live O_RDWR page %d mismatch (got %q)", i, liveData[i*8192:i*8192+8])
		}
	}
	_ = fs.Release(ctx, scanFH)

	// Close backends in reverse order — backend 0 closing LAST must NOT clobber pages 1..7!
	for i := 7; i >= 0; i-- {
		if err := fs.Release(ctx, fhs[i]); err != nil {
			t.Fatalf("release backend %d: %v", i, err)
		}
	}

	// Fresh read-only open after all closes must still see all 8 pages intact!
	roFH, err := fs.Open(ctx, attr.Ino, false)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := fs.Read(roFH, 0, 8*8192)
	_ = fs.Release(ctx, roFH)
	if err != nil || len(persisted) != 8*8192 {
		t.Fatalf("persisted read len=%d err=%v", len(persisted), err)
	}
	for i := 0; i < 8; i++ {
		want := bytes.Repeat([]byte{byte('0' + i)}, 8192)
		if !bytes.Equal(persisted[i*8192:(i+1)*8192], want) {
			t.Fatalf("persisted page %d clobbered on out-of-order close!", i)
		}
	}
}
