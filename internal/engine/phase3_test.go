package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func TestAsyncWriteBackAndCrashRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	metaPath := filepath.Join(t.TempDir(), "catalog.json")
	cacheDir := t.TempDir()
	mem := memory.New()

	meta1, _ := metadata.Open(metaPath)
	t.Cleanup(func() { _ = meta1.Close() })
	lru1, _ := cache.NewDiskLRU(cacheDir, 10*1024*1024)
	eng1 := New(c, meta1, lru1, mem, metrics.New())
	eng1.EnableWriteBack(2)
	eng1.Start(ctx)

	_ = eng1.CreateBucket("loki-logs")
	payload := []byte("fast-nvme-writeback-log-chunk")
	m, err := eng1.PutObject(ctx, "loki-logs", "chunk-1", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if m.Synced {
		t.Fatalf("expected initial PutObject in write-back mode to return Synced=false")
	}

	// Wait for background worker to flush to remote backend
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, err := eng1.HeadObject("loki-logs", "chunk-1")
		if err == nil && got.Synced && got.RemoteID != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	finalMeta, err := eng1.HeadObject("loki-logs", "chunk-1")
	if err != nil || !finalMeta.Synced || finalMeta.RemoteID == "" {
		t.Fatalf("expected object to sync in background, got %+v err=%v", finalMeta, err)
	}

	// Test encrypted catalog snapshot backup & restore onto a brand-new host
	if err := eng1.BackupCatalog(ctx); err != nil {
		t.Fatalf("BackupCatalog failed: %v", err)
	}
	eng1.Close()

	meta2, _ := metadata.Open(filepath.Join(t.TempDir(), "restored-catalog.json"))
	t.Cleanup(func() { _ = meta2.Close() })
	lru2, _ := cache.NewDiskLRU(t.TempDir(), 10*1024*1024)
	eng2 := New(c, meta2, lru2, mem, metrics.New())
	if err := eng2.RestoreCatalog(ctx); err != nil {
		t.Fatalf("RestoreCatalog failed: %v", err)
	}

	var out bytes.Buffer
	if _, err := eng2.GetObjectRange(ctx, "loki-logs", "chunk-1", 5, 4, &out); err != nil {
		t.Fatalf("GetObjectRange after restore failed: %v", err)
	}
	if out.String() != "nvme" {
		t.Fatalf("unexpected restored range slice: %q", out.String())
	}
}
