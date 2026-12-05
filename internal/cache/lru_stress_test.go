package cache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestDiskLRUStartupScanPurgesTempAndPreservesPinnedAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	c1, err := NewDiskLRU(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Put("unsynced-oldest", bytes.NewReader([]byte("0123456789"))); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Put("evict-me-middle", bytes.NewReader([]byte("abcdefghij"))); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Put("keep-me-newest", bytes.NewReader([]byte("ABCDEFGHIJ"))); err != nil {
		t.Fatal(err)
	}

	// Set deterministic mtimes: unsynced-oldest (t-3m) < evict-me-middle (t-2m) < keep-me-newest (t-1m)
	now := time.Now()
	hkOld := hashKey("unsynced-oldest")
	hkMid := hashKey("evict-me-middle")
	hkNew := hashKey("keep-me-newest")
	_ = os.Chtimes(filepath.Join(dir, hkOld[:2], hkOld), now.Add(-3*time.Minute), now.Add(-3*time.Minute))
	_ = os.Chtimes(filepath.Join(dir, hkMid[:2], hkMid), now.Add(-2*time.Minute), now.Add(-2*time.Minute))
	_ = os.Chtimes(filepath.Join(dir, hkNew[:2], hkNew), now.Add(-1*time.Minute), now.Add(-1*time.Minute))

	// Plant crash leftovers in .tmp and inside a shard directory
	orphanTmp := filepath.Join(c1.StagingDir(), ".dbkt-put-crash")
	if err := os.WriteFile(orphanTmp, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	shardCrash := filepath.Join(dir, hkOld[:2], ".dbkt-cache-crash")
	if err := os.WriteFile(shardCrash, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	shardJunk := filepath.Join(dir, hkOld[:2], "not-a-valid-sha256")
	if err := os.WriteFile(shardJunk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate daemon restart with smaller maxBytes=20. NewDiskLRU must index all 30 bytes
	// WITHOUT evicting unsynced-oldest before Engine has a chance to Pin() it.
	c2, err := NewDiskLRU(dir, 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphanTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .tmp crash leftover to be purged, stat err=%v", err)
	}
	if _, err := os.Stat(shardCrash); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected shard .dbkt-cache-* leftover to be purged, stat err=%v", err)
	}
	if _, err := os.Stat(shardJunk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected invalid shard file to be purged, stat err=%v", err)
	}

	cur, maxB, cnt := c2.Stats()
	if cur != 30 || maxB != 20 || cnt != 3 {
		t.Fatalf("startup scan stats = (%d, %d, %d), want (30, 20, 3)", cur, maxB, cnt)
	}

	// Engine re-pins unsynced-oldest, then triggers initial Evict()
	if !c2.Pin("unsynced-oldest") {
		t.Fatalf("Pin(unsynced-oldest) returned false on warm restart")
	}
	if c2.Pin("missing-key") {
		t.Fatalf("Pin(missing-key) must return false")
	}
	c2.Evict()

	// evict-me-middle (oldest unpinned) must be evicted; unsynced-oldest (pinned) and keep-me-newest must remain
	cur, _, cnt = c2.Stats()
	if cur != 20 || cnt != 2 || c2.PinnedBytes() != 10 {
		t.Fatalf("post-Evict stats = cur=%d cnt=%d pinned=%d, want 20/2/10", cur, cnt, c2.PinnedBytes())
	}
	if f, _, ok := c2.Open("evict-me-middle"); ok {
		_ = f.Close()
		t.Fatalf("expected evict-me-middle to be evicted")
	}
	for _, k := range []string{"unsynced-oldest", "keep-me-newest"} {
		f, _, ok := c2.Open(k)
		if !ok {
			t.Fatalf("expected %s to remain cached", k)
		}
		_ = f.Close()
	}
}

func TestDiskLRUNeverSelfEvictsWhenPinnedExceedsMaxBytes(t *testing.T) {
	c, err := NewDiskLRU(t.TempDir(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutPinned("pin-1", bytes.NewReader([]byte("0123456789abcdef")), true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutPinned("pin-2", bytes.NewReader([]byte("FEDCBA9876543210")), true); err != nil {
		t.Fatal(err)
	}
	// pinnedBytes = 32 > maxBytes = 20. Writing an unpinned cold item must NOT self-evict itself!
	if _, err := c.Put("cold-1", bytes.NewReader([]byte("cold-one!!"))); err != nil {
		t.Fatal(err)
	}
	f1, sz, ok := c.Open("cold-1")
	if !ok || sz != 10 {
		t.Fatalf("newly written unpinned entry self-evicted when pinnedBytes > maxBytes: ok=%v sz=%d", ok, sz)
	}
	_ = f1.Close()

	// Writing cold-2 must evict cold-1 while preserving cold-2 and both pinned entries
	if _, err := c.Put("cold-2", bytes.NewReader([]byte("cold-two!!"))); err != nil {
		t.Fatal(err)
	}
	if fOld, _, ok := c.Open("cold-1"); ok {
		_ = fOld.Close()
		t.Fatalf("expected cold-1 to be evicted when cold-2 arrived over capacity")
	}
	f2, _, ok := c.Open("cold-2")
	if !ok {
		t.Fatalf("expected cold-2 to remain available")
	}
	_ = f2.Close()
	for _, pk := range []string{"pin-1", "pin-2"} {
		pf, _, ok := c.Open(pk)
		if !ok {
			t.Fatalf("pinned entry %s was evicted", pk)
		}
		_ = pf.Close()
	}
}

func TestDiskLRUHoldsAndPinBackpressure(t *testing.T) {
	c, err := NewDiskLRU(t.TempDir(), 20)
	if err != nil {
		t.Fatal(err)
	}
	c.SetMaxPinnedBytes(25)

	// 1. CommitIfUnpinnedWithHolds must refuse to clobber a pinned key
	if _, err := c.PutPinned("wb-key", bytes.NewReader([]byte("new-writeback-v2")), true); err != nil {
		t.Fatal(err)
	}
	stg := filepath.Join(c.StagingDir(), "stale-cold-v1")
	if err := os.WriteFile(stg, []byte("old-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	committed, err := c.CommitIfUnpinnedWithHolds("wb-key", stg, 6, 1)
	if err != nil || committed {
		t.Fatalf("CommitIfUnpinnedWithHolds must not overwrite pinned key: committed=%v err=%v", committed, err)
	}
	_ = os.Remove(stg)
	f, _, ok := c.Open("wb-key")
	if !ok {
		t.Fatal("wb-key missing")
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if string(got) != "new-writeback-v2" {
		t.Fatalf("pinned content clobbered: got %q", got)
	}

	// 2. Pin backpressure blocks once pinnedBytes >= maxPinnedBytes and wakes on Unpin
	if _, err := c.PutPinned("wb-key-2", bytes.NewReader([]byte("0123456789")), true); err != nil {
		t.Fatal(err)
	}
	// Now pinnedBytes = 16 + 10 = 26 >= maxPinnedBytes (25)
	cancelCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := c.WaitForPinSpace(cancelCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded under pin backpressure, got %v", err)
	}

	unblocked := make(chan error, 1)
	go func() {
		unblocked <- c.WaitForPinSpace(context.Background())
	}()
	time.Sleep(20 * time.Millisecond)
	c.Unpin("wb-key")
	select {
	case err := <-unblocked:
		if err != nil {
			t.Fatalf("WaitForPinSpace failed after Unpin: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForPinSpace did not wake after Unpin")
	}
}

func TestDiskLRU50GoroutineConcurrentStress(t *testing.T) {
	c, err := NewDiskLRU(t.TempDir(), 4096)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 50
	const iterations = 40
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	// Pre-populate and pin 10 protected keys whose bytes must survive the entire storm
	for i := 0; i < 10; i++ {
		pk := fmt.Sprintf("pinned-anchor-%d", i)
		payload := []byte(fmt.Sprintf("anchor-payload-%04d", i))
		if _, err := c.PutPinned(pk, bytes.NewReader(payload), true); err != nil {
			t.Fatal(err)
		}
	}

	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for it := 0; it < iterations; it++ {
				hotKey := fmt.Sprintf("hot-%d", (id+it)%12)
				data := bytes.Repeat([]byte{byte('a' + (id+it)%26)}, 128+(it%64))
				if _, err := c.Put(hotKey, bytes.NewReader(data)); err != nil {
					errCh <- fmt.Errorf("Put(%s): %w", hotKey, err)
					return
				}
				if f, _, ok := c.Open(hotKey); ok {
					_, _ = io.Copy(io.Discard, f)
					// Intentionally overlap open file handles with concurrent overwrites on other goroutines
					_ = f.Close()
				}
				if it%7 == 0 {
					c.Delete(fmt.Sprintf("hot-%d", (id+it+3)%12))
				}
				// Verify pinned anchors remain readable at all times
				ak := fmt.Sprintf("pinned-anchor-%d", (id+it)%10)
				af, _, ok := c.Open(ak)
				if !ok {
					errCh <- fmt.Errorf("pinned key %s disappeared under load", ak)
					return
				}
				got, rerr := io.ReadAll(af)
				_ = af.Close()
				want := fmt.Sprintf("anchor-payload-%04d", (id+it)%10)
				if rerr != nil || string(got) != want {
					errCh <- fmt.Errorf("pinned key %s corrupted: got %q err=%v", ak, got, rerr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	cur, _, _ := c.Stats()
	if cur < c.PinnedBytes() || c.PinnedBytes() <= 0 {
		t.Fatalf("invalid byte accounting after stress: cur=%d pinned=%d", cur, c.PinnedBytes())
	}
}
