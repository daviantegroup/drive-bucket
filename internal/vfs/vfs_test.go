package vfs

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func newTestVFS(t *testing.T, readOnly bool) *FS {
	t.Helper()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 16*1024*1024)
	eng := engine.New(c, meta, lru, memory.New(), metrics.New())

	fs, err := New(eng, "media", readOnly, 20*1024*1024*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestVFSFullPOSIXLifecycle(t *testing.T) {
	ctx := context.Background()
	fs := newTestVFS(t, false)

	// Mkdir
	moviesAttr, err := fs.Mkdir(ctx, RootIno, "movies")
	if err != nil || !moviesAttr.IsDir {
		t.Fatalf("Mkdir failed: attr=%+v err=%v", moviesAttr, err)
	}

	// Create + Write + Flush + Release
	fileAttr, fh, err := fs.Create(ctx, moviesAttr.Ino, "clip.mkv")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := fs.Write(fh, 0, []byte("encrypted-4k-video-stream")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := fs.Release(ctx, fh); err != nil {
		t.Fatalf("Release failed: %v", err)
	}

	// Lookup & Read back
	lookedUp, err := fs.Lookup(moviesAttr.Ino, "clip.mkv")
	if err != nil || lookedUp.Ino != fileAttr.Ino || lookedUp.Size != 25 {
		t.Fatalf("Lookup mismatch: %+v err=%v", lookedUp, err)
	}
	rfh, err := fs.Open(ctx, lookedUp.Ino, false)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	got, err := fs.Read(rfh, 10, 8)
	if err != nil || string(got) != "4k-video" {
		t.Fatalf("Read slice mismatch: %q err=%v", got, err)
	}
	_ = fs.Release(ctx, rfh)

	// Rename
	if err := fs.Rename(ctx, moviesAttr.Ino, "clip.mkv", moviesAttr.Ino, "movie.mkv"); err != nil {
		t.Fatalf("Rename failed: %v", err)
	}
	entries, err := fs.ReadDir(moviesAttr.Ino)
	if err != nil || len(entries) != 1 || entries[0].Name != "movie.mkv" {
		t.Fatalf("ReadDir after rename: %+v err=%v", entries, err)
	}

	// StatFS reports 20 TiB capacity
	st := fs.StatFS()
	if st.TotalBytes != 20*1024*1024*1024*1024 || st.FreeBytes >= st.TotalBytes {
		t.Fatalf("unexpected StatFS: %+v", st)
	}

	// Unlink & Rmdir
	if err := fs.Unlink(ctx, moviesAttr.Ino, "movie.mkv"); err != nil {
		t.Fatalf("Unlink failed: %v", err)
	}
	if err := fs.Rmdir(ctx, RootIno, "movies"); err != nil {
		t.Fatalf("Rmdir failed: %v", err)
	}
}

func TestVFSDiskStagingUnlinkWhileOpenAndRefresh(t *testing.T) {
	ctx := context.Background()
	fs := newTestVFS(t, false)
	t.Cleanup(fs.Close)

	// 1. Overly long filename returns ENAMETOOLONG
	if _, _, err := fs.Create(ctx, RootIno, strings.Repeat("x", 256)); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("expected ENAMETOOLONG, got %v", err)
	}

	// 2. Sparse write at 8 MiB offset uses disk staging and preserves live dirty size across ReadDir refresh
	attr, fh, err := fs.Create(ctx, RootIno, "sparse.bin")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	const sparseOffset = 8 * 1024 * 1024
	tail := []byte("SPARSE-TAIL")
	if _, err := fs.Write(fh, sparseOffset, tail); err != nil {
		t.Fatalf("Write sparse: %v", err)
	}
	if _, err := fs.ReadDir(RootIno); err != nil {
		t.Fatalf("ReadDir while dirty: %v", err)
	}
	curAttr, err := fs.GetAttr(attr.Ino)
	if err != nil || curAttr.Size != uint64(sparseOffset+len(tail)) {
		t.Fatalf("expected dirty size %d preserved across refresh, got %+v err=%v", sparseOffset+len(tail), curAttr, err)
	}
	readBack, err := fs.Read(fh, sparseOffset, len(tail))
	if err != nil || !bytes.Equal(readBack, tail) {
		t.Fatalf("Read from dirty staging handle failed: %q err=%v", readBack, err)
	}
	if err := fs.Release(ctx, fh); err != nil {
		t.Fatalf("Release sparse: %v", err)
	}

	// Truncate down to 4096 bytes without loading whole 8 MiB into RAM
	trAttr, err := fs.Truncate(ctx, attr.Ino, 4096)
	if err != nil || trAttr.Size != 4096 {
		t.Fatalf("Truncate failed: %+v err=%v", trAttr, err)
	}

	// 3. Unlink while open + dirty must NOT resurrect deleted file on Release
	_, ufh, err := fs.Create(ctx, RootIno, "ephemeral.log")
	if err != nil {
		t.Fatalf("Create ephemeral: %v", err)
	}
	if _, err := fs.Write(ufh, 0, []byte("unflushed-data")); err != nil {
		t.Fatalf("Write ephemeral: %v", err)
	}
	if err := fs.Unlink(ctx, RootIno, "ephemeral.log"); err != nil {
		t.Fatalf("Unlink open file: %v", err)
	}
	if err := fs.Release(ctx, ufh); err != nil {
		t.Fatalf("Release unlinked file: %v", err)
	}
	if _, err := fs.Lookup(RootIno, "ephemeral.log"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("unlinked file must not be resurrected after Release, got err=%v", err)
	}
}

// TestVFSConcurrentHandlesAndRefresh drives writes, flushes, directory refreshes, and unlinks from
// many goroutines at once (mirroring the concurrent FUSE worker pool). Run with -race in CI to
// catch unsynchronized access to open-handle state.
func TestVFSConcurrentHandlesAndRefresh(t *testing.T) {
	ctx := context.Background()
	fs := newTestVFS(t, false)
	t.Cleanup(fs.Close)

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*4)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			name := fmt.Sprintf("f-%d.bin", w)
			_, fh, err := fs.Create(ctx, RootIno, name)
			if err != nil {
				errCh <- err
				return
			}
			for i := 0; i < 20; i++ {
				if _, err := fs.Write(fh, int64(i*512), bytes.Repeat([]byte{byte(w)}, 512)); err != nil {
					errCh <- err
					return
				}
				if i%5 == 0 {
					if err := fs.Flush(ctx, fh); err != nil {
						errCh <- err
						return
					}
				}
			}
			if w%2 == 0 {
				if err := fs.Unlink(ctx, RootIno, name); err != nil {
					errCh <- err
					return
				}
			}
			if err := fs.Release(ctx, fh); err != nil {
				errCh <- err
			}
		}(w)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := fs.ReadDir(RootIno); err != nil {
					errCh <- err
					return
				}
				_, _ = fs.Lookup(RootIno, "f-0.bin")
				_ = fs.StatFS()
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent VFS operation failed: %v", err)
	}

	entries, err := fs.ReadDir(RootIno)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != workers/2 {
		t.Fatalf("expected %d surviving files (odd workers), got %d: %+v", workers/2, len(entries), entries)
	}
	for _, e := range entries {
		attr, err := fs.GetAttr(e.Ino)
		if err != nil || attr.Size != 20*512 {
			t.Fatalf("%s: expected size %d, got %+v err=%v", e.Name, 20*512, attr, err)
		}
	}
}