package quota

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type memStateStore struct {
	mu sync.Mutex
	kv map[string][]byte
}

func (m *memStateStore) GetConfigValue(key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.kv[key]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), v...), true, nil
}

func (m *memStateStore) SetConfigValue(key string, val []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kv == nil {
		m.kv = make(map[string][]byte)
	}
	m.kv[key] = append([]byte(nil), val...)
	return nil
}

func TestRolling24HourQuotaNoMidnightCliffAndPersistence(t *testing.T) {
	store := &memStateStore{}
	cur := time.Date(2026, 11, 28, 23, 50, 0, 0, time.UTC)

	l := New(100, 10, 1000)
	l.nowFunc = func() time.Time { return cur }
	l.AttachStateStore(store)

	if err := l.ReserveUpload(600); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := l.ReserveUpload(500); !errors.Is(err, ErrDailyQuotaExceeded) {
		t.Fatalf("expected ErrDailyQuotaExceeded, got %v", err)
	}
	l.ReleaseUpload(200) // net 400 @ 23:50

	// Advance 20 minutes past UTC midnight (00:10 UTC): rolling 24h window MUST STILL count the 400 bytes!
	cur = cur.Add(20 * time.Minute)
	if used, _ := l.DailyStats(); used != 400 {
		t.Fatalf("UTC midnight must NOT reset rolling 24h quota: got used=%d, want 400", used)
	}
	if err := l.ReserveUpload(500); err != nil {
		t.Fatalf("expected 400+500 <= 1000 to succeed, got %v", err)
	}

	// Simulate daemon restart at 00:15 UTC: new Limiter must restore 900 bytes from StateStore!
	cur = cur.Add(5 * time.Minute)
	l2 := New(100, 10, 1000)
	l2.nowFunc = func() time.Time { return cur }
	l2.AttachStateStore(store)
	if used, _ := l2.DailyStats(); used != 900 {
		t.Fatalf("expected persisted rolling usage 900 after restart, got %d", used)
	}
	if err := l2.ReserveUpload(200); !errors.Is(err, ErrDailyQuotaExceeded) {
		t.Fatalf("expected ErrDailyQuotaExceeded after restart, got %v", err)
	}

	// Advance past 23:50 + 24h (to 23:51 next day): the first 400 bytes age out, leaving only the 500 from 00:10!
	cur = time.Date(2026, 11, 29, 23, 51, 0, 0, time.UTC)
	if used, _ := l2.DailyStats(); used != 500 {
		t.Fatalf("expected 400-byte bucket to expire after 24h leaving 500, got %d", used)
	}

	// Advance past 00:10 + 24h: all buckets expire cleanly to 0
	cur = cur.Add(25 * time.Minute)
	if used, capBytes := l2.DailyStats(); used != 0 || capBytes != 1000 {
		t.Fatalf("expected 0/1000 after full 24h window elapsed, got %d/%d", used, capBytes)
	}
}

func TestWaitAPIFIFOFairnessAndContextCancelRefund(t *testing.T) {
	// 50 tokens/sec (1 token every 20ms), burst=1
	l := New(50, 1, 1000)
	ctx := context.Background()

	// Consume initial burst token immediately
	if err := l.WaitAPI(ctx); err != nil {
		t.Fatalf("burst token failed: %v", err)
	}

	// Cancel a waiter with tight deadline -> must fail fast and refund its reserved slot
	shortCtx, cancel := context.WithTimeout(ctx, 5*time.Millisecond)
	defer cancel()
	if err := l.WaitAPI(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// Enqueue 4 callers sequentially in strict order; verify they wake in exact FIFO order 0, 1, 2, 3!
	var mu sync.Mutex
	var wakeOrder []int
	var wg sync.WaitGroup
	entered := make(chan struct{})

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			entered <- struct{}{}
			if err := l.WaitAPI(ctx); err != nil {
				t.Errorf("caller %d failed: %v", id, err)
				return
			}
			mu.Lock()
			wakeOrder = append(wakeOrder, id)
			mu.Unlock()
		}(i)
		<-entered
		time.Sleep(3 * time.Millisecond) // establish deterministic arrival order before 20ms slot ticks
	}
	wg.Wait()

	if len(wakeOrder) != 4 {
		t.Fatalf("expected 4 completions, got %v", wakeOrder)
	}
	for i, got := range wakeOrder {
		if got != i {
			t.Fatalf("FIFO fairness violated: wakeOrder=%v, want [0 1 2 3]", wakeOrder)
		}
	}
}
