package engine

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/crypto"
)

func TestBucketLifecycleExpirationAndKeyRotation(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)

	if err := eng.CreateBucket("loki-logs"); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetBucketRetention("loki-logs", 1*time.Hour); err != nil {
		t.Fatal(err)
	}

	// Put an object and backdate its LastModified past the 1h retention cutoff
	meta, err := eng.PutObject(ctx, "loki-logs", "old.log", "text/plain", bytes.NewReader([]byte("expired-data")))
	if err != nil {
		t.Fatal(err)
	}
	meta.LastModified = time.Now().UTC().Add(-2 * time.Hour)
	_ = eng.meta.PutObject(meta)

	if _, err := eng.PutObject(ctx, "loki-logs", "fresh.log", "text/plain", bytes.NewReader([]byte("keep-me"))); err != nil {
		t.Fatal(err)
	}

	deleted, err := eng.SweepExpired(ctx)
	if err != nil || deleted != 1 {
		t.Fatalf("SweepExpired: deleted=%d err=%v", deleted, err)
	}
	if _, err := eng.HeadObject("loki-logs", "old.log"); err == nil {
		t.Fatalf("expected old.log to be expired")
	}

	// Rotate master key and verify fresh.log decrypts under the new key
	newKey, _ := crypto.GenerateMasterKey()
	newCipher, _ := crypto.New(newKey)
	rotated, err := eng.RotateMasterKey(ctx, newCipher)
	if err != nil || rotated != 1 {
		t.Fatalf("RotateMasterKey: rotated=%d err=%v", rotated, err)
	}

	var out bytes.Buffer
	if _, err := eng.GetObject(ctx, "loki-logs", "fresh.log", &out); err != nil {
		t.Fatalf("GetObject after key rotation failed: %v", err)
	}
	if out.String() != "keep-me" {
		t.Fatalf("unexpected content after rotation: %q", out.String())
	}

	// Dynamic storage quota cap: shrink cap -> existing reads work, new writes blocked, grow cap -> writes resume
	eng.SetMaxStorageBytes(10)
	if _, err := eng.PutObject(ctx, "loki-logs", "too-big.log", "text/plain", bytes.NewReader([]byte("0123456789abcdef"))); err != ErrStorageQuotaExceeded {
		t.Fatalf("expected ErrStorageQuotaExceeded, got %v", err)
	}
	// Existing data remains readable even when cap is shrunk below current usage
	out.Reset()
	if _, err := eng.GetObject(ctx, "loki-logs", "fresh.log", &out); err != nil || out.String() != "keep-me" {
		t.Fatalf("existing object unreadable after cap shrink: %v", err)
	}
	// Growing cap immediately allows new writes without data movement
	eng.SetMaxStorageBytes(1024)
	if _, err := eng.PutObject(ctx, "loki-logs", "fits-now.log", "text/plain", bytes.NewReader([]byte("0123456789abcdef"))); err != nil {
		t.Fatalf("expected write to succeed after growing cap: %v", err)
	}
}
