package quota

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"
)

const rollingWindowMinutes int64 = 24 * 60 // 1,440 1-minute buckets = rolling 24-hour window
const quotaLedgerConfigKey = "quota_rolling_24h_v1"

// ErrDailyQuotaExceeded is returned when an upload would exceed the configured
// rolling 24-hour Google Drive upload cap (e.g. 700 GiB safety limit below Google's 750 GB cap).
var ErrDailyQuotaExceeded = errors.New("quota: daily upload limit exceeded")

// StateStore persists the rolling 24-hour upload byte ledger across daemon restarts
// (implemented natively by *metadata.Store).
type StateStore interface {
	GetConfigValue(key string) ([]byte, bool, error)
	SetConfigValue(key string, val []byte) error
}

type persistedLedger struct {
	Buckets map[int64]int64 `json:"buckets"`
}

// Limiter enforces both starvation-free FIFO API requests-per-second (token bucket)
// and a persistent rolling 24-hour upload byte cap.
type Limiter struct {
	mu sync.Mutex

	rate       float64
	burst      float64
	tokens     float64
	lastRefill time.Time

	dailyCap      int64
	minuteBuckets map[int64]int64 // unixMinute -> net reserved/uploaded bytes
	store         StateStore
	nowFunc       func() time.Time
}

// New creates a Limiter with maxTPS requests/sec, burst capacity, and rolling 24h dailyUploadBytes cap.
func New(maxTPS float64, burst int, dailyUploadBytes int64) *Limiter {
	now := time.Now().UTC()
	if burst <= 0 && maxTPS > 0 {
		burst = 1
	}
	return &Limiter{
		rate:          maxTPS,
		burst:         float64(burst),
		tokens:        float64(burst),
		lastRefill:    now,
		dailyCap:      dailyUploadBytes,
		minuteBuckets: make(map[int64]int64),
		nowFunc:       func() time.Time { return time.Now().UTC() },
	}
}

// AttachStateStore loads any persisted rolling 24h upload ledger from store and persists future updates.
func (l *Limiter) AttachStateStore(store StateStore) {
	if store == nil {
		return
	}
	raw, ok, err := store.GetConfigValue(quotaLedgerConfigKey)

	l.mu.Lock()
	l.store = store
	if err == nil && ok && len(raw) > 0 {
		var saved persistedLedger
		if jerr := json.Unmarshal(raw, &saved); jerr == nil && len(saved.Buckets) > 0 {
			nowMin := l.currentMinuteLocked()
			cutoff := nowMin - rollingWindowMinutes + 1
			for m, b := range saved.Buckets {
				if m >= cutoff && m <= nowMin+60 && b > 0 {
					l.minuteBuckets[m] += b
				}
			}
		}
	}
	l.pruneRollingWindowLocked()
	l.mu.Unlock()
}

func (l *Limiter) currentMinuteLocked() int64 {
	return l.nowFunc().UTC().Unix() / 60
}

func (l *Limiter) pruneRollingWindowLocked() int64 {
	nowMin := l.currentMinuteLocked()
	cutoff := nowMin - rollingWindowMinutes + 1
	var total int64
	for m, b := range l.minuteBuckets {
		if m < cutoff || b <= 0 {
			delete(l.minuteBuckets, m)
			continue
		}
		total += b
	}
	return total
}

func (l *Limiter) persistLocked() {
	if l.store == nil {
		return
	}
	raw, err := json.Marshal(persistedLedger{Buckets: l.minuteBuckets})
	if err != nil {
		return
	}
	store := l.store
	// Save synchronously (SQLite WAL write is sub-millisecond and bounded to <=1,440 ints)
	_ = store.SetConfigValue(quotaLedgerConfigKey, raw)
}

// WaitAPI reserves the next available API request slot in strict FIFO order and blocks
// until that slot arrives or ctx is cancelled (refunding unused wait time on cancellation).
// A non-positive rate disables TPS throttling.
func (l *Limiter) WaitAPI(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	if l.rate <= 0 {
		l.mu.Unlock()
		return nil
	}
	now := l.nowFunc()
	if elapsed := now.Sub(l.lastRefill).Seconds(); elapsed > 0 {
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.lastRefill = now
	}

	// Reserve one token immediately (tokens may go negative to assign strict FIFO future slots)
	l.tokens -= 1.0
	if l.tokens >= 0 {
		l.mu.Unlock()
		return nil
	}
	waitSec := (-l.tokens) / l.rate
	rateSnap := l.rate
	fireAt := now.Add(time.Duration(waitSec * float64(time.Second)))
	l.mu.Unlock()

	waitDur := time.Duration(waitSec * float64(time.Second))
	if waitDur <= 0 {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok && fireAt.After(deadline) {
		// Caller deadline will expire before this FIFO slot; refund the reserved token immediately
		l.mu.Lock()
		l.tokens += 1.0
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.mu.Unlock()
		return context.DeadlineExceeded
	}

	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		l.mu.Lock()
		cur := l.nowFunc()
		if elapsed := cur.Sub(l.lastRefill).Seconds(); elapsed > 0 {
			l.tokens += elapsed * l.rate
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.lastRefill = cur
		}
		if cur.Before(fireAt) {
			refund := fireAt.Sub(cur).Seconds() * rateSnap
			if refund > 1.0 {
				refund = 1.0
			}
			l.tokens += refund
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
		}
		l.mu.Unlock()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ReserveUpload checks and reserves n bytes against the rolling 24-hour upload cap.
// A non-positive dailyCap disables byte capping while still tracking rolling 24h telemetry.
func (l *Limiter) ReserveUpload(n int64) error {
	if n <= 0 {
		return nil
	}
	l.mu.Lock()
	used := l.pruneRollingWindowLocked()
	if l.dailyCap > 0 && used+n > l.dailyCap {
		l.mu.Unlock()
		return ErrDailyQuotaExceeded
	}
	nowMin := l.currentMinuteLocked()
	l.minuteBuckets[nowMin] += n
	l.persistLocked()
	l.mu.Unlock()
	return nil
}

// ReleaseUpload refunds reserved bytes when an upload fails before completing.
func (l *Limiter) ReleaseUpload(n int64) {
	if n <= 0 {
		return
	}
	l.mu.Lock()
	l.pruneRollingWindowLocked()

	mins := make([]int64, 0, len(l.minuteBuckets))
	for m := range l.minuteBuckets {
		mins = append(mins, m)
	}
	// Refund from newest minute buckets first so older historical usage ages out naturally
	sort.Slice(mins, func(i, j int) bool { return mins[i] > mins[j] })

	rem := n
	for _, m := range mins {
		if rem <= 0 {
			break
		}
		avail := l.minuteBuckets[m]
		if avail <= rem {
			rem -= avail
			delete(l.minuteBuckets, m)
		} else {
			l.minuteBuckets[m] = avail - rem
			rem = 0
		}
	}
	l.persistLocked()
	l.mu.Unlock()
}

// DailyStats returns (usedBytes, capBytes) across the rolling 24-hour window.
func (l *Limiter) DailyStats() (int64, int64) {
	l.mu.Lock()
	used := l.pruneRollingWindowLocked()
	capBytes := l.dailyCap
	l.mu.Unlock()
	return used, capBytes
}
