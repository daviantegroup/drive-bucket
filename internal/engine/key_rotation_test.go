package engine

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/kms"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/quota"
	"github.com/daviantegroup/drive-bucket/internal/vault"
)

type quotaFaultStore struct {
	backend.BlobStore
	mu          sync.Mutex
	maxPuts     int // <= 0 means unlimited
	putCount    int
	totalPuts   atomic.Int64
	totalGets   atomic.Int64
}

func (s *quotaFaultStore) PutBlob(ctx context.Context, name string, r io.Reader, size int64) (string, error) {
	s.mu.Lock()
	if s.maxPuts > 0 && s.putCount >= s.maxPuts {
		s.mu.Unlock()
		return "", quota.ErrDailyQuotaExceeded
	}
	s.putCount++
	s.mu.Unlock()
	s.totalPuts.Add(1)
	return s.BlobStore.PutBlob(ctx, name, r, size)
}

func (s *quotaFaultStore) GetBlob(ctx context.Context, remoteID string) (io.ReadCloser, error) {
	s.totalGets.Add(1)
	return s.BlobStore.GetBlob(ctx, remoteID)
}

func TestResumableRotateMasterKeyPreservesMetadataAndMultipartETag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	oldKey, _ := crypto.GenerateMasterKey()
	newKey, _ := crypto.GenerateMasterKey()
	oldCipher, err := crypto.New(oldKey)
	if err != nil {
		t.Fatal(err)
	}

	meta, err := metadata.Open(filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()

	lru, err := cache.NewDiskLRU(filepath.Join(dir, "cache"), 64*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	mem := memory.New()
	store := &quotaFaultStore{BlobStore: mem}
	eng := New(oldCipher, meta, lru, store, metrics.New())

	if err := eng.CreateBucket("app-data"); err != nil {
		t.Fatal(err)
	}
	if err := eng.CreateBucketWithOptions("public-docs", false); err != nil {
		t.Fatal(err)
	}
	if err := eng.EnsureSystemBucket("nbd-vm01"); err != nil {
		t.Fatal(err)
	}

	type expectedObj struct {
		bucket   string
		key      string
		payload  []byte
		etag     string
		modTime  time.Time
		userMeta map[string]string
	}
	var expected []expectedObj

	baseTime := time.Date(2024, 6, 15, 10, 20, 30, 123456789, time.UTC)

	// Seed 18 regular encrypted objects with distinct historical LastModified & UserMeta
	for i := 0; i < 18; i++ {
		key := fmt.Sprintf("item-%02d.bin", i)
		payload := bytes.Repeat([]byte(fmt.Sprintf("payload-%02d-", i)), 1024)
		mt := baseTime.Add(time.Duration(i) * time.Hour)
		um := map[string]string{
			"env":             "production",
			"dbkt-posix-mode": "0640",
			"seq":             strconv.Itoa(i),
		}
		om, err := eng.PutObjectWithOptions(ctx, "app-data", key, PutOptions{
			ContentType:          "application/octet-stream",
			UserMeta:             um,
			LastModifiedOverride: &mt,
		}, bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("seed %s: %v", key, err)
		}
		expected = append(expected, expectedObj{
			bucket:   "app-data",
			key:      key,
			payload:  payload,
			etag:     om.ETag,
			modTime:  mt,
			userMeta: um,
		})
	}

	// Seed 1 multipart encrypted object with composite S3 ETag ("<hex>-2") and historical LastModified
	upID, err := eng.InitiateMultipartWithMeta("app-data", "multipart-archive.tar", "application/x-tar", map[string]string{"origin": "restic"})
	if err != nil {
		t.Fatal(err)
	}
	part1 := bytes.Repeat([]byte("part-one-"), 9000)
	part2 := bytes.Repeat([]byte("part-two-"), 7000)
	if _, err := eng.UploadPart("app-data", "multipart-archive.tar", upID, 1, bytes.NewReader(part1)); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.UploadPart("app-data", "multipart-archive.tar", upID, 2, bytes.NewReader(part2)); err != nil {
		t.Fatal(err)
	}
	mpuMeta, err := eng.CompleteMultipart(ctx, "app-data", "multipart-archive.tar", upID, []int{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(mpuMeta.ETag, "-2") {
		t.Fatalf("expected multipart composite ETag ending in -2, got %q", mpuMeta.ETag)
	}
	mpuMod := baseTime.Add(-48 * time.Hour)
	if _, err := eng.UpdateObjectAttrs("app-data", "multipart-archive.tar", nil, &mpuMod); err != nil {
		t.Fatal(err)
	}
	expected = append(expected, expectedObj{
		bucket:   "app-data",
		key:      "multipart-archive.tar",
		payload:  append(append([]byte(nil), part1...), part2...),
		etag:     mpuMeta.ETag,
		modTime:  mpuMod,
		userMeta: map[string]string{"origin": "restic"},
	})

	// Seed 1 NBD encrypted block in system bucket "nbd-vm01"
	nbdMod := baseTime.Add(-24 * time.Hour)
	nbdPayload := bytes.Repeat([]byte{0xAB, 0xCD, 0xEF, 0x01}, 4096)
	nbdMeta, err := eng.PutObjectWithOptions(ctx, "nbd-vm01", "blk/00000000", PutOptions{
		LastModifiedOverride: &nbdMod,
	}, bytes.NewReader(nbdPayload))
	if err != nil {
		t.Fatal(err)
	}
	expected = append(expected, expectedObj{
		bucket:  "nbd-vm01",
		key:     "blk/00000000",
		payload: nbdPayload,
		etag:    nbdMeta.ETag,
		modTime: nbdMod,
	})

	// Seed 1 plaintext object in unencrypted bucket (must be untouched by key rotation)
	plainMod := baseTime.Add(-72 * time.Hour)
	plainPayload := []byte("native-plaintext-readme")
	if _, err := eng.PutObjectWithOptions(ctx, "public-docs", "README.txt", PutOptions{
		ContentType:          "text/plain",
		LastModifiedOverride: &plainMod,
	}, bytes.NewReader(plainPayload)); err != nil {
		t.Fatal(err)
	}

	// Build target DBK2 cipher ("key-2026-v2") + dual-key read cipher (old DBK1 + new DBK2)
	targetKR, err := kms.NewLocalKeyring("key-2026-v2", newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	newCipher, err := crypto.NewWithKMS(targetKR)
	if err != nil {
		t.Fatal(err)
	}

	readKR, err := kms.NewLocalKeyring("key-2026-v2", newKey, map[string][]byte{"legacy-v1": oldKey})
	if err != nil {
		t.Fatal(err)
	}
	readCipher, err := crypto.NewWithKMS(readKR, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}

	// Clear warm SSD cache so we can measure exact backend GetBlob/PutBlob counts across passes!
	eng.ClearCache()
	store.totalPuts.Store(0)
	store.totalGets.Store(0)

	// Pass 1: Fail with ErrDailyQuotaExceeded after 8 objects rotate (out of 20 encrypted objects).
	store.mu.Lock()
	store.putCount = 0
	store.maxPuts = 8
	store.mu.Unlock()

	rotEng1 := New(readCipher, meta, lru, store, metrics.New())
	rotated1, err := rotEng1.RotateMasterKey(ctx, newCipher)
	if !errors.Is(err, quota.ErrDailyQuotaExceeded) {
		t.Fatalf("expected ErrDailyQuotaExceeded on Pass 1, got rotated=%d err=%v", rotated1, err)
	}
	if rotated1 != 8 {
		t.Fatalf("expected Pass 1 to complete 8 objects before quota cap, got %d", rotated1)
	}

	// Pass 2 (Next Day): Lift quota cap, clear SSD cache, and resume with the exact same command/ciphers.
	// Objects 1..8 MUST be skipped in O(1) SQLite scan (zero GetBlob / PutBlob for those 8!).
	lru.Clear()
	store.mu.Lock()
	store.maxPuts = 0
	store.mu.Unlock()
	store.totalPuts.Store(0)
	store.totalGets.Store(0)

	rotEng2 := New(readCipher, meta, lru, store, metrics.New())
	rotated2, err := rotEng2.RotateMasterKey(ctx, newCipher)
	if err != nil {
		t.Fatalf("Pass 2 RotateMasterKey failed: %v", err)
	}
	if rotated2 != 12 {
		t.Fatalf("expected Pass 2 to rotate remaining 12 encrypted objects, got %d", rotated2)
	}
	if gotGets, gotPuts := store.totalGets.Load(), store.totalPuts.Load(); gotGets != 12 || gotPuts != 12 {
		t.Fatalf("expected exact 12 GetBlob and 12 PutBlob calls on Pass 2 (skipping 8 rotated + 1 plaintext), got gets=%d puts=%d", gotGets, gotPuts)
	}

	// Pass 3 (Idempotency check): Re-running after completion does 0 work and 0 I/O.
	store.totalPuts.Store(0)
	store.totalGets.Store(0)
	rotated3, err := rotEng2.RotateMasterKey(ctx, newCipher)
	if err != nil || rotated3 != 0 {
		t.Fatalf("expected Pass 3 rotated=0 err=nil, got rotated=%d err=%v", rotated3, err)
	}
	if store.totalGets.Load() != 0 || store.totalPuts.Load() != 0 {
		t.Fatalf("expected 0 backend I/O on already-rotated catalog, got gets=%d puts=%d", store.totalGets.Load(), store.totalPuts.Load())
	}

	// Final Verification: Boot a strict new-key-only Engine (oldKey completely absent!) with cold cache
	// and verify every object's plaintext, LastModified (nanosecond exact), multipart ETag, and UserMeta!
	lru.Clear()
	strictNewEng := New(newCipher, meta, lru, store, metrics.New())
	for _, want := range expected {
		head, err := strictNewEng.HeadObject(want.bucket, want.key)
		if err != nil {
			t.Fatalf("HeadObject(%s/%s): %v", want.bucket, want.key, err)
		}
		if head.ETag != want.etag {
			t.Fatalf("%s/%s ETag mutated across rotation: got %q want %q", want.bucket, want.key, head.ETag, want.etag)
		}
		if !head.LastModified.Equal(want.modTime) {
			t.Fatalf("%s/%s LastModified mutated across rotation: got %s want %s", want.bucket, want.key, head.LastModified.Format(time.RFC3339Nano), want.modTime.Format(time.RFC3339Nano))
		}
		for mk, mv := range want.userMeta {
			if head.UserMeta[mk] != mv {
				t.Fatalf("%s/%s UserMeta[%q] mismatch: got %q want %q", want.bucket, want.key, mk, head.UserMeta[mk], mv)
			}
		}
		var out bytes.Buffer
		if _, err := strictNewEng.GetObject(ctx, want.bucket, want.key, &out); err != nil {
			t.Fatalf("strict new-key GetObject(%s/%s) failed: %v", want.bucket, want.key, err)
		}
		if !bytes.Equal(out.Bytes(), want.payload) {
			t.Fatalf("%s/%s payload mismatch after rotation", want.bucket, want.key)
		}
	}

	// Plaintext object also intact with original timestamp
	plainHead, err := strictNewEng.HeadObject("public-docs", "README.txt")
	if err != nil || !plainHead.LastModified.Equal(plainMod) {
		t.Fatalf("plaintext object metadata altered: head=%+v err=%v", plainHead, err)
	}
}

type mockTransitTransport struct{ h http.Handler }

func (t mockTransitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestResumableVaultTransitInPlaceKeyVersionRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	var mu sync.Mutex
	curVer := 1
	minDecryptVer := 1
	keys := map[int][]byte{1: make([]byte, 32), 2: make([]byte, 32)}
	_, _ = io.ReadFull(rand.Reader, keys[1])
	_, _ = io.ReadFull(rand.Reader, keys[2])

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/transit/encrypt/dbkt-key", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Plaintext string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
		mu.Lock()
		v := curVer
		k := keys[v]
		mu.Unlock()
		blk, _ := aes.NewCipher(k)
		aead, _ := cipher.NewGCM(blk)
		nonce := make([]byte, 12)
		_, _ = io.ReadFull(rand.Reader, nonce)
		ct := aead.Seal(nonce, nonce, pt, nil)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]string{"ciphertext": fmt.Sprintf("vault:v%d:%s", v, base64.StdEncoding.EncodeToString(ct))},
		})
	})
	mux.HandleFunc("/v1/transit/decrypt/dbkt-key", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Ciphertext string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		parts := strings.SplitN(req.Ciphertext, ":", 3)
		ver, _ := strconv.Atoi(strings.TrimPrefix(parts[1], "v"))
		mu.Lock()
		minV := minDecryptVer
		k := keys[ver]
		mu.Unlock()
		if ver < minV {
			http.Error(w, "key version below min_decryption_version", http.StatusBadRequest)
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(parts[2])
		blk, _ := aes.NewCipher(k)
		aead, _ := cipher.NewGCM(blk)
		pt, err := aead.Open(nil, raw[:12], raw[12:], nil)
		if err != nil {
			http.Error(w, "bad tag", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)},
		})
	})

	vc, err := vault.New(vault.Config{
		Address:    "https://vault.local",
		Token:      "s.tok",
		HTTPClient: &http.Client{Transport: mockTransitTransport{h: mux}},
	})
	if err != nil {
		t.Fatal(err)
	}
	vt, err := kms.NewVaultTransitWrapper(vc, "transit", "dbkt-key")
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.NewWithKMS(vt)
	if err != nil {
		t.Fatal(err)
	}

	meta, _ := metadata.Open(filepath.Join(dir, "catalog.db"))
	defer meta.Close()
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 32*1024*1024)
	store := &quotaFaultStore{BlobStore: memory.New()}
	eng := New(c, meta, lru, store, metrics.New())
	_ = eng.CreateBucket("vault-bkt")

	for i := 0; i < 6; i++ {
		if _, err := eng.PutObject(ctx, "vault-bkt", fmt.Sprintf("f-%d", i), "text/plain", strings.NewReader(fmt.Sprintf("data-%d", i))); err != nil {
			t.Fatal(err)
		}
	}

	// Rotate Transit key inside Vault to v2 (ActiveKeyID remains "vault:transit/dbkt-key"!)
	mu.Lock()
	curVer = 2
	mu.Unlock()

	// Pass 1 stops after 3 objects
	store.mu.Lock()
	store.putCount = 0
	store.maxPuts = 3
	store.mu.Unlock()
	n1, err := eng.RotateMasterKey(ctx, c)
	if !errors.Is(err, quota.ErrDailyQuotaExceeded) || n1 != 3 {
		t.Fatalf("expected Pass 1 to stop at 3 objects, got n1=%d err=%v", n1, err)
	}

	// Pass 2 resumes and rotates ONLY the remaining 3 objects
	store.mu.Lock()
	store.maxPuts = 0
	store.mu.Unlock()
	store.totalPuts.Store(0)
	n2, err := eng.RotateMasterKey(ctx, c)
	if err != nil || n2 != 3 || store.totalPuts.Load() != 3 {
		t.Fatalf("expected Pass 2 to rotate remaining 3 objects with 3 PutBlobs, got n2=%d puts=%d err=%v", n2, store.totalPuts.Load(), err)
	}

	// Enforce min_decryption_version=2 on Vault and clear DEK + SSD caches -> all 6 objects still decrypt!
	mu.Lock()
	minDecryptVer = 2
	mu.Unlock()
	c.ConfigureDEKCache(4096, 5*time.Minute, time.Now)
	lru.Clear()

	for i := 0; i < 6; i++ {
		var buf bytes.Buffer
		if _, err := eng.GetObject(ctx, "vault-bkt", fmt.Sprintf("f-%d", i), &buf); err != nil {
			t.Fatalf("object f-%d failed with min_decryption_version=2: %v", i, err)
		}
		if buf.String() != fmt.Sprintf("data-%d", i) {
			t.Fatalf("object f-%d content mismatch: %q", i, buf.String())
		}
	}
}
