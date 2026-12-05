package metadata

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.CreateBucket("../escape"); err != ErrInvalidBucketName {
		t.Fatalf("expected ErrInvalidBucketName, got %v", err)
	}
	if err := s.CreateBucket("loki-logs"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutObject(ObjectMeta{
		Bucket:       "loki-logs",
		Key:          "chunks/001.gz",
		Size:         4096,
		CipherSize:   4160,
		ETag:         "deadbeef",
		RemoteID:     "drive-id-1",
		LastModified: time.Now().UTC(),
		Synced:       true,
	}); err != nil {
		t.Fatal(err)
	}

	// Re-open from disk and verify atomic persistence
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	obj, err := s2.GetObject("loki-logs", "chunks/001.gz")
	if err != nil {
		t.Fatal(err)
	}
	if obj.RemoteID != "drive-id-1" || obj.Size != 4096 {
		t.Fatalf("unexpected persisted object: %+v", obj)
	}
}
