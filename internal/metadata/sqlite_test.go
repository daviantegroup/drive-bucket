package metadata

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteAutoMigrationFromLegacyJSON(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "catalog.json")
	legacy := `{
		"buckets": {"photos": {"name": "photos", "created_at": "2026-01-01T00:00:00Z", "retention_seconds": 86400}},
		"objects": {"photos": {"a.jpg": {"bucket": "photos", "key": "a.jpg", "size": 1234, "cipher_size": 1300, "etag": "abc", "content_type": "image/jpeg", "remote_id": "rid1", "last_modified": "2026-01-02T00:00:00Z", "synced": true}}},
		"uploads": {}
	}`
	if err := os.WriteFile(jsonPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(jsonPath)
	if err != nil {
		t.Fatalf("Open with legacy catalog.json: %v", err)
	}
	defer s.Close()

	if !s.BucketExists("photos") {
		t.Fatal("expected migrated bucket photos")
	}
	o, err := s.GetObject("photos", "a.jpg")
	if err != nil || o.Size != 1234 || o.RemoteID != "rid1" {
		t.Fatalf("migrated object mismatch: o=%+v err=%v", o, err)
	}
	if _, err := os.Stat(jsonPath + ".migrated"); err != nil {
		t.Fatalf("expected catalog.json.migrated backup: %v", err)
	}
}

func TestSQLiteVacuumSnapshotAndFullRestore(t *testing.T) {
	dir1 := t.TempDir()
	s1, err := Open(filepath.Join(dir1, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	if err := s1.CreateBucket("bucket-1"); err != nil {
		t.Fatal(err)
	}
	if err := s1.PutObject(ObjectMeta{
		Bucket: "bucket-1", Key: "dir/file.txt", Size: 42, CipherSize: 99, ETag: "deadbeef",
		ContentType: "text/plain", RemoteID: "r1", LastModified: time.Now().UTC(), Synced: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s1.CreateDrive(VirtualDrive{
		Name: "vm1-disk", Bucket: "nbd-vm1-disk", SizeBytes: 64 * 1024 * 1024,
		BlockSize: 4 * 1024 * 1024, AllowedIPs: []string{"172.16.0.10"}, Notes: "VM1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s1.SaveMetricsPoints("10s", []MetricsPoint{
		{Timestamp: 1700000010, DownloadBps: 1024, UploadBps: 2048},
		{Timestamp: 1700000020, DownloadBps: 4096, UploadBps: 8192},
	}, 360); err != nil {
		t.Fatal(err)
	}
	if err := s1.SetConfigValue("storage_cap_bytes", []byte("107374182400")); err != nil {
		t.Fatal(err)
	}
	if err := s1.SetConfigValue("s3_keys_enc", []byte("encrypted-blob")); err != nil {
		t.Fatal(err)
	}

	snap, err := s1.ExportSnapshot()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if !bytes.HasPrefix(snap, []byte(sqliteHeaderMagic)) {
		t.Fatalf("expected SQLite snapshot magic header")
	}

	// Restore into a completely fresh SQLite database
	dir2 := t.TempDir()
	s2, err := Open(filepath.Join(dir2, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	if err := s2.ImportSnapshot(snap); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}

	// Verify ALL tables restored cleanly: buckets, objects, virtual_drives, metrics_history, kv_config
	if !s2.BucketExists("bucket-1") {
		t.Fatal("bucket bucket-1 missing after restore")
	}
	if o, err := s2.GetObject("bucket-1", "dir/file.txt"); err != nil || o.Size != 42 {
		t.Fatalf("object missing after restore: %+v %v", o, err)
	}
	if d, err := s2.GetDrive("vm1-disk"); err != nil || d.SizeBytes != 64*1024*1024 || len(d.AllowedIPs) != 1 {
		t.Fatalf("virtual drive missing after restore: %+v %v", d, err)
	}
	pts, err := s2.LoadMetricsPoints("10s", 10)
	if err != nil || len(pts) != 2 || pts[1].UploadBps != 8192 {
		t.Fatalf("metrics_history missing after restore: %+v %v", pts, err)
	}
	val, ok, err := s2.GetConfigValue("s3_keys_enc")
	if err != nil || !ok || string(val) != "encrypted-blob" {
		t.Fatalf("kv_config missing after restore: %q ok=%v err=%v", string(val), ok, err)
	}

	// Reject corrupted SQLite snapshot without harming live DB
	bad := append([]byte(sqliteHeaderMagic), bytes.Repeat([]byte{0xFF}, 4096)...)
	if err := s2.ImportSnapshot(bad); err == nil {
		t.Fatal("expected error importing corrupted sqlite snapshot")
	}
	if !s2.BucketExists("bucket-1") {
		t.Fatal("live DB was damaged after failed restore")
	}
}
