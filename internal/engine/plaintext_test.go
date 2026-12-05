package engine

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func TestPerBucketPlaintextAndEncryptedModes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key1, _ := crypto.GenerateMasterKey()
	c1, _ := crypto.New(key1)
	meta, err := metadata.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	mem := memory.New()
	eng := New(c1, meta, lru, mem, metrics.New())

	// 1. Create one encrypted bucket (default) and one plaintext/native Drive bucket
	if err := eng.CreateBucket("vault-enc"); err != nil {
		t.Fatal(err)
	}
	if err := eng.CreateBucketWithOptions("native-media", false); err != nil {
		t.Fatal(err)
	}

	bEnc, _ := eng.GetBucket("vault-enc")
	bPlain, _ := eng.GetBucket("native-media")
	if !bEnc.Encrypted || bPlain.Encrypted {
		t.Fatalf("unexpected bucket flags: enc=%v plain=%v", bEnc.Encrypted, bPlain.Encrypted)
	}

	// 2. Upload identical payload to both buckets
	payload := []byte("hello native google drive world - 0123456789abcdef!")
	encMeta, err := eng.PutObject(ctx, "vault-enc", "secret/doc.txt", "text/plain", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	plainMeta, err := eng.PutObject(ctx, "native-media", "photos/2026/readme.txt", "text/plain", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Encrypted bucket stores ciphertext; plaintext bucket stores exact raw bytes + native path & MIME
	if !encMeta.Encrypted || encMeta.CipherSize <= encMeta.Size {
		t.Fatalf("expected encrypted object metadata, got %+v", encMeta)
	}
	if plainMeta.Encrypted || plainMeta.CipherSize != plainMeta.Size {
		t.Fatalf("expected plaintext object metadata, got %+v", plainMeta)
	}

	rcPlain, _ := mem.GetBlob(ctx, plainMeta.RemoteID)
	rawPlain, _ := io.ReadAll(rcPlain)
	_ = rcPlain.Close()
	if !bytes.Equal(rawPlain, payload) {
		t.Fatalf("expected raw plaintext stored in backend, got %q", rawPlain)
	}
	if np, nm, ok := mem.NativeMeta(plainMeta.RemoteID); !ok || np != "native-media/photos/2026/readme.txt" || nm != "text/plain" {
		t.Fatalf("unexpected native path/mime: ok=%v path=%q mime=%q", ok, np, nm)
	}

	rcEnc, _ := mem.GetBlob(ctx, encMeta.RemoteID)
	rawEnc, _ := io.ReadAll(rcEnc)
	_ = rcEnc.Close()
	if bytes.Equal(rawEnc, payload) {
		t.Fatal("encrypted bucket stored plaintext bytes!")
	}

	// 3. GetObject (warm cache + cold cache miss) and GetObjectRange on plaintext object
	var got bytes.Buffer
	if _, err := eng.GetObject(ctx, "native-media", "photos/2026/readme.txt", &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("warm read mismatch: %q", got.String())
	}
	// Evict from local cache to force backend fetch
	lru.Delete(cacheKey("native-media", "photos/2026/readme.txt"))
	got.Reset()
	if _, err := eng.GetObject(ctx, "native-media", "photos/2026/readme.txt", &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("cold read mismatch: %q", got.String())
	}
	// Range read [6, 6+19) -> "native google drive"
	var rng bytes.Buffer
	if _, err := eng.GetObjectRange(ctx, "native-media", "photos/2026/readme.txt", 6, 19, &rng); err != nil {
		t.Fatal(err)
	}
	if rng.String() != "native google drive" {
		t.Fatalf("range read mismatch: got %q", rng.String())
	}

	// 4. Overwrite in plaintext bucket updates in-place (same RemoteID)
	payload2 := []byte("updated plaintext content v2")
	plainMeta2, err := eng.PutObject(ctx, "native-media", "photos/2026/readme.txt", "text/plain", bytes.NewReader(payload2))
	if err != nil {
		t.Fatal(err)
	}
	if plainMeta2.RemoteID != plainMeta.RemoteID {
		t.Fatalf("expected in-place overwrite keeping RemoteID %q, got %q", plainMeta.RemoteID, plainMeta2.RemoteID)
	}

	// 5. RotateMasterKey rotates only encrypted objects and leaves plaintext objects untouched
	key2, _ := crypto.GenerateMasterKey()
	c2, _ := crypto.New(key2)
	rotated, err := eng.RotateMasterKey(ctx, c2)
	if err != nil {
		t.Fatal(err)
	}
	if rotated != 1 {
		t.Fatalf("expected only 1 encrypted object rotated, got %d", rotated)
	}
	got.Reset()
	if _, err := eng.GetObject(ctx, "native-media", "photos/2026/readme.txt", &got); err != nil || !bytes.Equal(got.Bytes(), payload2) {
		t.Fatalf("plaintext object corrupted after key rotation: err=%v got=%q", err, got.String())
	}

	// 6. Async write-back mode works on plaintext buckets too
	engWB := New(c2, meta, lru, mem, metrics.New())
	engWB.EnableWriteBack(2)
	engWB.Start(ctx)
	t.Cleanup(engWB.Close)

	wbData := []byte("async write-back native drive file")
	if _, err := engWB.PutObject(ctx, "native-media", "async/note.txt", "text/plain", bytes.NewReader(wbData)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m, err := engWB.HeadObject("native-media", "async/note.txt"); err == nil && m.Synced && m.RemoteID != "" {
			if np, _, ok := mem.NativeMeta(m.RemoteID); !ok || np != "native-media/async/note.txt" {
				t.Fatalf("unexpected async native path: ok=%v path=%q", ok, np)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for async plaintext write-back sync")
}
