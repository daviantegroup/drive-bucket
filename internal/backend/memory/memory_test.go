package memory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/backend"
)

func TestMemoryStoreBlobsAndSnapshots(t *testing.T) {
	ctx := context.Background()
	s := New()

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if _, err := s.GetBlob(ctx, "missing"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	id, err := s.PutBlob(ctx, "a.dbkt", bytes.NewReader([]byte("ciphertext")), 10)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := s.GetBlob(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "ciphertext" {
		t.Fatalf("blob mismatch: %q", got)
	}
	if err := s.DeleteBlob(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetBlob(ctx, id); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Snapshot round-trip
	if err := s.PutSnapshot(ctx, "catalog.dbkt.snap", bytes.NewReader([]byte("snap-data")), 9); err != nil {
		t.Fatal(err)
	}
	src, err := s.GetSnapshot(ctx, "catalog.dbkt.snap")
	if err != nil {
		t.Fatal(err)
	}
	sgot, _ := io.ReadAll(src)
	_ = src.Close()
	if string(sgot) != "snap-data" {
		t.Fatalf("snapshot mismatch: %q", sgot)
	}
}
