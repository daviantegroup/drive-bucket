package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	key, err := crypto.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.New(key)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := metadata.Open(filepath.Join(t.TempDir(), "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, err := cache.NewDiskLRU(t.TempDir(), 10*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	return New(c, meta, lru, memory.New(), metrics.New())
}

func TestEnginePutGetCacheMissAndMultipart(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)

	if err := eng.CreateBucket("backups"); err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("homelab-backup-block-"), 4000)
	meta, err := eng.PutObject(ctx, "backups", "immich/db.sql", "application/sql", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if meta.Size != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", meta.Size, len(payload))
	}

	// Read 1: cache hit
	var out bytes.Buffer
	if _, err := eng.GetObject(ctx, "backups", "immich/db.sql", &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, out.Bytes()) {
		t.Fatal("cache hit content mismatch")
	}
	if eng.metrics.CacheHits.Load() != 1 {
		t.Fatalf("expected 1 cache hit, got %d", eng.metrics.CacheHits.Load())
	}

	// Evict from local cache -> force backend fetch & decrypt
	eng.cache.Delete(cacheKey("backups", "immich/db.sql"))
	out.Reset()
	if _, err := eng.GetObject(ctx, "backups", "immich/db.sql", &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, out.Bytes()) {
		t.Fatal("cache miss content mismatch")
	}
	if eng.metrics.CacheMisses.Load() != 1 {
		t.Fatalf("expected 1 cache miss, got %d", eng.metrics.CacheMisses.Load())
	}

	// Multipart upload
	uid, err := eng.InitiateMultipart("backups", "media/movie.mkv", "video/x-matroska")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.UploadPart("backups", "media/movie.mkv", uid, 1, bytes.NewReader([]byte("part-one-"))); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.UploadPart("backups", "media/movie.mkv", uid, 2, bytes.NewReader([]byte("part-two"))); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CompleteMultipart(ctx, "backups", "media/movie.mkv", uid, []int{1, 2}); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if _, err := eng.GetObject(ctx, "backups", "media/movie.mkv", &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "part-one-part-two" {
		t.Fatalf("multipart content mismatch: %q", out.String())
	}
}
