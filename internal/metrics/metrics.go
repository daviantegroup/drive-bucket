package metrics

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

// ThroughputPoint represents one sampled interval of download/upload throughput in bytes/sec.
type ThroughputPoint struct {
	Timestamp   int64   `json:"ts"`
	DownloadBps float64 `json:"down_bps"`
	UploadBps   float64 `json:"up_bps"`
}

// Registry holds lock-free atomic telemetry for Prometheus scraping and the Web Console.
type Registry struct {
	S3RequestsTotal   atomic.Uint64
	S3ErrorsTotal     atomic.Uint64
	S3AuthFailures    atomic.Uint64
	BytesUploaded     atomic.Uint64
	BytesDownloaded   atomic.Uint64
	ClientBytesIn     atomic.Uint64
	ClientBytesOut    atomic.Uint64
	CacheHits         atomic.Uint64
	CacheMisses       atomic.Uint64
	GDriveAPICalls    atomic.Uint64
	GDriveAPIRetries  atomic.Uint64
	GDriveAPIErrors   atomic.Uint64
	WriteBackFailed   atomic.Uint64
	ActiveMounts      atomic.Int64
	PendingUploads    atomic.Int64
	LastCatalogBackup atomic.Int64 // Unix seconds of last encrypted catalog snapshot backup

	// Optional bearer token protecting /metrics (leaves /healthz and /readyz open for probes)
	AuthToken string

	// Dynamic gauge callbacks wired by engine/cache/quota
	CacheStatsFn func() (used int64, max int64, items int)
	QuotaStatsFn func() (used int64, capBytes int64)
	ReadyFn      func() bool

	// Rolling throughput history (10s buckets for 15m/1h, 1m buckets for 24h)
	tpMu        sync.RWMutex
	tp10s       []ThroughputPoint // up to 360 samples (1 hour at 10s resolution)
	tp1m        []ThroughputPoint // up to 1440 samples (24 hours at 1m resolution)
	lastSample  time.Time
	lastIn      uint64
	lastOut     uint64
	historyPath string
	metaStore   *metadata.Store
}

// AttachSQLiteHistory loads persisted throughput history from the unified SQLite catalog
// and writes ongoing 10s/1m samples directly into SQLite for single-file DR backup/restore.
func (r *Registry) AttachSQLiteHistory(store *metadata.Store) {
	if store == nil {
		return
	}
	r.tpMu.Lock()
	r.metaStore = store
	if pts10s, err := store.LoadMetricsPoints("10s", 360); err == nil && len(pts10s) > 0 {
		r.tp10s = make([]ThroughputPoint, len(pts10s))
		for i, p := range pts10s {
			r.tp10s[i] = ThroughputPoint{Timestamp: p.Timestamp, DownloadBps: p.DownloadBps, UploadBps: p.UploadBps}
		}
	}
	if pts1m, err := store.LoadMetricsPoints("1m", 1440); err == nil && len(pts1m) > 0 {
		r.tp1m = make([]ThroughputPoint, len(pts1m))
		for i, p := range pts1m {
			r.tp1m[i] = ThroughputPoint{Timestamp: p.Timestamp, DownloadBps: p.DownloadBps, UploadBps: p.UploadBps}
		}
	}
	r.tpMu.Unlock()
}

type metricsHistoryFile struct {
	TP10s []ThroughputPoint `json:"tp10s"`
	TP1m  []ThroughputPoint `json:"tp1m"`
}

// EnableHistory loads any existing throughput history from path and persists updates
// periodically (and via SaveHistory on shutdown) so charts survive daemon restarts.
func (r *Registry) EnableHistory(path string) {
	r.tpMu.Lock()
	r.historyPath = path
	if raw, err := os.ReadFile(path); err == nil {
		var h metricsHistoryFile
		if json.Unmarshal(raw, &h) == nil {
			if len(h.TP10s) > 360 {
				h.TP10s = h.TP10s[len(h.TP10s)-360:]
			}
			if len(h.TP1m) > 1440 {
				h.TP1m = h.TP1m[len(h.TP1m)-1440:]
			}
			r.tp10s = h.TP10s
			r.tp1m = h.TP1m
		}
	}
	r.tpMu.Unlock()
}

// SaveHistory persists rolling throughput history to SQLite (or JSON fallback).
func (r *Registry) SaveHistory() {
	r.tpMu.RLock()
	store := r.metaStore
	path := r.historyPath
	tp10s := append([]ThroughputPoint(nil), r.tp10s...)
	tp1m := append([]ThroughputPoint(nil), r.tp1m...)
	r.tpMu.RUnlock()

	if store != nil {
		toMeta := func(in []ThroughputPoint) []metadata.MetricsPoint {
			out := make([]metadata.MetricsPoint, len(in))
			for i, p := range in {
				out[i] = metadata.MetricsPoint{Timestamp: p.Timestamp, DownloadBps: p.DownloadBps, UploadBps: p.UploadBps}
			}
			return out
		}
		_ = store.SaveMetricsPoints("10s", toMeta(tp10s), 360)
		_ = store.SaveMetricsPoints("1m", toMeta(tp1m), 1440)
		return
	}
	if path == "" {
		return
	}
	h := metricsHistoryFile{TP10s: tp10s, TP1m: tp1m}
	raw, err := json.Marshal(h)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, path)
	}
}

// New creates a new Registry.
func New() *Registry {
	return &Registry{
		lastSample: time.Now().UTC(),
	}
}

// StartSampler launches a lightweight 10-second background ticker that records rolling
// download/upload bytes/sec for the Web Console throughput chart.
func (r *Registry) StartSampler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		var minCount int
		var accDown, accUp float64
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				pt := r.recordSample(now.UTC())
				minCount++
				accDown += pt.DownloadBps
				accUp += pt.UploadBps
				if minCount >= 6 {
					r.tpMu.Lock()
					r.tp1m = append(r.tp1m, ThroughputPoint{
						Timestamp:   now.UTC().Unix(),
						DownloadBps: accDown / float64(minCount),
						UploadBps:   accUp / float64(minCount),
					})
					if len(r.tp1m) > 1440 {
						r.tp1m = r.tp1m[len(r.tp1m)-1440:]
					}
					r.tpMu.Unlock()
					r.SaveHistory()
					minCount = 0
					accDown = 0
					accUp = 0
				}
			}
		}
	}()
}

func (r *Registry) recordSample(now time.Time) ThroughputPoint {
	curIn := r.ClientBytesIn.Load()
	if curIn == 0 {
		curIn = r.BytesUploaded.Load()
	}
	curOut := r.ClientBytesOut.Load()
	if curOut == 0 {
		curOut = r.BytesDownloaded.Load()
	}

	r.tpMu.Lock()
	defer r.tpMu.Unlock()
	elapsed := now.Sub(r.lastSample).Seconds()
	if elapsed <= 0 {
		elapsed = 10
	}
	var upBps, downBps float64
	if curIn >= r.lastIn {
		upBps = float64(curIn-r.lastIn) / elapsed
	}
	if curOut >= r.lastOut {
		downBps = float64(curOut-r.lastOut) / elapsed
	}
	r.lastIn = curIn
	r.lastOut = curOut
	r.lastSample = now

	pt := ThroughputPoint{
		Timestamp:   now.Unix(),
		DownloadBps: downBps,
		UploadBps:   upBps,
	}
	r.tp10s = append(r.tp10s, pt)
	if len(r.tp10s) > 360 {
		r.tp10s = r.tp10s[len(r.tp10s)-360:]
	}
	return pt
}

// ThroughputSeries returns up to 30 evenly-spaced points for window ("15m", "1h", "24h")
// along with the most recent download/upload rates in bytes/sec.
func (r *Registry) ThroughputSeries(window string) (series []ThroughputPoint, curDown float64, curUp float64) {
	r.tpMu.RLock()
	defer r.tpMu.RUnlock()

	var src []ThroughputPoint
	switch window {
	case "15m":
		if len(r.tp10s) > 90 {
			src = r.tp10s[len(r.tp10s)-90:]
		} else {
			src = r.tp10s
		}
	case "24h":
		if len(r.tp1m) > 0 {
			src = r.tp1m
		} else {
			src = r.tp10s
		}
	default: // "1h"
		src = r.tp10s
	}

	if len(src) == 0 {
		now := time.Now().UTC().Unix()
		return []ThroughputPoint{
			{Timestamp: now - 60, DownloadBps: 0, UploadBps: 0},
			{Timestamp: now, DownloadBps: 0, UploadBps: 0},
		}, 0, 0
	}

	last := src[len(src)-1]
	curDown = last.DownloadBps
	curUp = last.UploadBps

	// Downsample to at most 30 points for crisp PatternFly area chart rendering
	const maxPts = 30
	if len(src) <= maxPts {
		out := make([]ThroughputPoint, len(src))
		copy(out, src)
		return out, curDown, curUp
	}
	out := make([]ThroughputPoint, 0, maxPts)
	step := float64(len(src)) / float64(maxPts)
	for i := 0; i < maxPts; i++ {
		start := int(float64(i) * step)
		end := int(float64(i+1) * step)
		if end > len(src) {
			end = len(src)
		}
		if start >= end {
			start = end - 1
		}
		var dSum, uSum float64
		for j := start; j < end; j++ {
			dSum += src[j].DownloadBps
			uSum += src[j].UploadBps
		}
		cnt := float64(end - start)
		out = append(out, ThroughputPoint{
			Timestamp:   src[end-1].Timestamp,
			DownloadBps: dSum / cnt,
			UploadBps:   uSum / cnt,
		})
	}
	return out, curDown, curUp
}

// Handler returns an HTTP handler exposing /metrics, /healthz, and /readyz.
func (r *Registry) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if r.ReadyFn != nil && !r.ReadyFn() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("/metrics", r.serveMetrics)
	return mux
}

func (r *Registry) serveMetrics(w http.ResponseWriter, req *http.Request) {
	if tok := strings.TrimSpace(r.AuthToken); tok != "" {
		got := strings.TrimSpace(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
		if got == "" {
			got = strings.TrimSpace(req.URL.Query().Get("token"))
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="drive-bucket-metrics"`)
			http.Error(w, "unauthorized\n", http.StatusUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	fmt.Fprintf(w, "# HELP drive_bucket_s3_requests_total Total S3 HTTP requests handled.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_s3_requests_total counter\n")
	fmt.Fprintf(w, "drive_bucket_s3_requests_total %d\n", r.S3RequestsTotal.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_s3_errors_total Total S3 HTTP errors returned.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_s3_errors_total counter\n")
	fmt.Fprintf(w, "drive_bucket_s3_errors_total %d\n", r.S3ErrorsTotal.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_s3_auth_failures_total Total S3 SigV4 authentication failures.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_s3_auth_failures_total counter\n")
	fmt.Fprintf(w, "drive_bucket_s3_auth_failures_total %d\n", r.S3AuthFailures.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_bytes_uploaded_total Total encrypted bytes uploaded to backend.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_bytes_uploaded_total counter\n")
	fmt.Fprintf(w, "drive_bucket_bytes_uploaded_total %d\n", r.BytesUploaded.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_bytes_downloaded_total Total encrypted bytes downloaded from backend.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_bytes_downloaded_total counter\n")
	fmt.Fprintf(w, "drive_bucket_bytes_downloaded_total %d\n", r.BytesDownloaded.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_cache_hits_total Local SSD cache hits.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_cache_hits_total counter\n")
	fmt.Fprintf(w, "drive_bucket_cache_hits_total %d\n", r.CacheHits.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_cache_misses_total Local SSD cache misses.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_cache_misses_total counter\n")
	fmt.Fprintf(w, "drive_bucket_cache_misses_total %d\n", r.CacheMisses.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_gdrive_api_calls_total Google Drive API calls issued.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_gdrive_api_calls_total counter\n")
	fmt.Fprintf(w, "drive_bucket_gdrive_api_calls_total %d\n", r.GDriveAPICalls.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_gdrive_api_retries_total Google Drive API retries on 429/5xx.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_gdrive_api_retries_total counter\n")
	fmt.Fprintf(w, "drive_bucket_gdrive_api_retries_total %d\n", r.GDriveAPIRetries.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_gdrive_api_errors_total Google Drive API terminal errors.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_gdrive_api_errors_total counter\n")
	fmt.Fprintf(w, "drive_bucket_gdrive_api_errors_total %d\n", r.GDriveAPIErrors.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_active_fuse_mounts Active FUSE3 Podman volume mounts.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_active_fuse_mounts gauge\n")
	fmt.Fprintf(w, "drive_bucket_active_fuse_mounts %d\n", r.ActiveMounts.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_pending_uploads Queued encrypted objects waiting for async Drive upload.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_pending_uploads gauge\n")
	fmt.Fprintf(w, "drive_bucket_pending_uploads %d\n", r.PendingUploads.Load())

	fmt.Fprintf(w, "# HELP drive_bucket_writeback_failed_total Async write-back uploads that permanently failed.\n")
	fmt.Fprintf(w, "# TYPE drive_bucket_writeback_failed_total counter\n")
	fmt.Fprintf(w, "drive_bucket_writeback_failed_total %d\n", r.WriteBackFailed.Load())

	if r.CacheStatsFn != nil {
		used, max, items := r.CacheStatsFn()
		fmt.Fprintf(w, "# HELP drive_bucket_cache_bytes Current local SSD cache usage in bytes.\n")
		fmt.Fprintf(w, "# TYPE drive_bucket_cache_bytes gauge\n")
		fmt.Fprintf(w, "drive_bucket_cache_bytes %d\n", used)
		fmt.Fprintf(w, "# HELP drive_bucket_cache_max_bytes Configured local SSD cache capacity in bytes.\n")
		fmt.Fprintf(w, "# TYPE drive_bucket_cache_max_bytes gauge\n")
		fmt.Fprintf(w, "drive_bucket_cache_max_bytes %d\n", max)
		fmt.Fprintf(w, "# HELP drive_bucket_cache_items Number of objects in local SSD cache.\n")
		fmt.Fprintf(w, "# TYPE drive_bucket_cache_items gauge\n")
		fmt.Fprintf(w, "drive_bucket_cache_items %d\n", items)
	}

	if r.QuotaStatsFn != nil {
		used, capBytes := r.QuotaStatsFn()
		fmt.Fprintf(w, "# HELP drive_bucket_daily_upload_bytes Encrypted bytes uploaded today (UTC).\n")
		fmt.Fprintf(w, "# TYPE drive_bucket_daily_upload_bytes gauge\n")
		fmt.Fprintf(w, "drive_bucket_daily_upload_bytes %d\n", used)
		fmt.Fprintf(w, "# HELP drive_bucket_daily_upload_cap_bytes Configured UTC daily upload cap in bytes.\n")
		fmt.Fprintf(w, "# TYPE drive_bucket_daily_upload_cap_bytes gauge\n")
		fmt.Fprintf(w, "drive_bucket_daily_upload_cap_bytes %d\n", capBytes)
	}
}
