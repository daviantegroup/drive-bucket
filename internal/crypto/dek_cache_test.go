package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/kms"
)

type countingWrapper struct {
	inner       kms.KeyWrapper
	wrapCalls   atomic.Int64
	unwrapCalls atomic.Int64
}

func (w *countingWrapper) Provider() string    { return w.inner.Provider() }
func (w *countingWrapper) ActiveKeyID() string { return w.inner.ActiveKeyID() }

func (w *countingWrapper) WrapDEK(ctx context.Context, plaintextDEK []byte) (string, []byte, error) {
	w.wrapCalls.Add(1)
	return w.inner.WrapDEK(ctx, plaintextDEK)
}

func (w *countingWrapper) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	w.unwrapCalls.Add(1)
	return w.inner.UnwrapDEK(ctx, keyID, wrappedDEK)
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestDEKCacheOneUnwrapForThousandRangeReadsAndZeroOnEvict(t *testing.T) {
	kek, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	kr, err := kms.NewLocalKeyring("kms-prod-v1", kek, nil)
	if err != nil {
		t.Fatal(err)
	}
	cw := &countingWrapper{inner: kr}
	c, err := NewWithKMS(cw)
	if err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	c.ConfigureDEKCache(2, 5*time.Minute, nowFn)

	// Encrypt a multi-chunk (512 KiB = 8 chunks) DBK2 object.
	plain := make([]byte, 512*1024)
	if _, err := io.ReadFull(rand.Reader, plain); err != nil {
		t.Fatal(err)
	}
	var cipherBuf bytes.Buffer
	if _, _, err := c.EncryptStream(&cipherBuf, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	cipherBytes := cipherBuf.Bytes()
	if got := cw.wrapCalls.Load(); got != 1 {
		t.Fatalf("expected 1 WrapDEK call, got %d", got)
	}

	// 1. Perform 1,000 DecryptRange reads (first read warms cache, remaining 999 run across 16 goroutines)
	// and assert exact 1 UnwrapDEK KMS RPC total.
	var firstOut bytes.Buffer
	if _, err := c.DecryptRange(&firstOut, bytes.NewReader(cipherBytes), 0, 4096); err != nil {
		t.Fatalf("initial DecryptRange failed: %v", err)
	}
	if !bytes.Equal(firstOut.Bytes(), plain[:4096]) {
		t.Fatal("initial range plaintext mismatch")
	}

	// Capture raw backing slice inside dekCache to verify cryptographic zeroization later.
	c.cache.mu.Lock()
	if len(c.cache.items) != 1 {
		c.cache.mu.Unlock()
		t.Fatalf("expected 1 cached DEK entry, got %d", len(c.cache.items))
	}
	var firstRawSlice []byte
	for _, elem := range c.cache.items {
		firstRawSlice = elem.Value.(*dekCacheEntry).dek
	}
	c.cache.mu.Unlock()
	if allZero(firstRawSlice) {
		t.Fatal("cached DEK should contain non-zero key material while live")
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	const remainingReads = 999
	perWorker := remainingReads / 9 // 9 * 111 = 999 -> total 1,000 DecryptRange calls!
	for w := 0; w < 9; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			var out bytes.Buffer
			for i := 0; i < perWorker; i++ {
				off := int64(((workerID*111 + i) * 3571) % (len(plain) - 8192))
				length := int64(4096 + (i%5)*512)
				out.Reset()
				n, err := c.DecryptRange(&out, bytes.NewReader(cipherBytes), off, length)
				if err != nil {
					errCh <- err
					return
				}
				if n != length || !bytes.Equal(out.Bytes(), plain[off:off+length]) {
					errCh <- errors.New("concurrent DecryptRange byte mismatch")
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent DecryptRange failed: %v", err)
	}

	if got := cw.unwrapCalls.Load(); got != 1 {
		t.Fatalf("expected exact 1 KMS UnwrapDEK RPC across 1,000 range reads, got %d", got)
	}

	// 2. Advance clock past 5-minute TTL -> cached DEK must be zeroed and re-fetched once.
	advanceClock(5*time.Minute + time.Second)
	var afterTTL bytes.Buffer
	if _, err := c.DecryptRange(&afterTTL, bytes.NewReader(cipherBytes), 1024, 2048); err != nil {
		t.Fatalf("DecryptRange after TTL expiry failed: %v", err)
	}
	if !allZero(firstRawSlice) {
		t.Fatal("expired DEK backing slice was NOT zeroed in memory on TTL eviction")
	}
	if got := cw.unwrapCalls.Load(); got != 2 {
		t.Fatalf("expected UnwrapDEK count 2 after TTL expiry, got %d", got)
	}

	// 3. Verify LRU capacity eviction (maxEntries=2) zeroes evicted DEK memory.
	c.cache.mu.Lock()
	var obj1Slice []byte
	for _, elem := range c.cache.items {
		obj1Slice = elem.Value.(*dekCacheEntry).dek
	}
	c.cache.mu.Unlock()

	var obj2, obj3 bytes.Buffer
	_, _, _ = c.EncryptStream(&obj2, bytes.NewReader([]byte("second-object")))
	_, _, _ = c.EncryptStream(&obj3, bytes.NewReader([]byte("third-object")))

	var sink bytes.Buffer
	if _, err := c.DecryptStream(&sink, bytes.NewReader(obj2.Bytes())); err != nil {
		t.Fatal(err)
	}
	sink.Reset()
	if _, err := c.DecryptStream(&sink, bytes.NewReader(obj3.Bytes())); err != nil {
		t.Fatal(err)
	}
	if !allZero(obj1Slice) {
		t.Fatal("LRU-evicted DEK backing slice was NOT zeroed in memory")
	}

	// 4. Verify KW3 WrapKey/UnwrapKey intentionally consults live KMS (never caching admin secret keys),
	// and Close() zeroes all remaining cached object DEK entries.
	wrappedSecret, err := c.WrapKey([]byte("super-secret-s3-credential"))
	if err != nil {
		t.Fatal(err)
	}
	beforeKW := cw.unwrapCalls.Load()
	for i := 0; i < 3; i++ {
		pt, err := c.UnwrapKey(wrappedSecret)
		if err != nil || string(pt) != "super-secret-s3-credential" {
			t.Fatalf("UnwrapKey iteration %d failed: %v", i, err)
		}
	}
	if got := cw.unwrapCalls.Load() - beforeKW; got != 3 {
		t.Fatalf("expected KW3 UnwrapKey to consult live KMS on each call (3), got %d", got)
	}

	c.cache.mu.Lock()
	var remainingSlices [][]byte
	for _, elem := range c.cache.items {
		remainingSlices = append(remainingSlices, elem.Value.(*dekCacheEntry).dek)
	}
	c.cache.mu.Unlock()
	if len(remainingSlices) == 0 {
		t.Fatal("expected live DEK entries before Close()")
	}

	c.Close()
	for idx, s := range remainingSlices {
		if !allZero(s) {
			t.Fatalf("cached DEK slice %d was NOT zeroed on Cipher.Close()", idx)
		}
	}
}
