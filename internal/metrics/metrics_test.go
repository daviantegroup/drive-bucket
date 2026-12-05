package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsHealthAndReadyEndpoints(t *testing.T) {
	reg := New()
	reg.S3RequestsTotal.Add(42)
	reg.ActiveMounts.Add(2)
	reg.PendingUploads.Add(3)
	reg.CacheStatsFn = func() (int64, int64, int) { return 1024, 4096, 5 }
	reg.QuotaStatsFn = func() (int64, int64) { return 500, 1000 }

	h := reg.Handler()

	// /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("/healthz unexpected: %d %q", rec.Code, rec.Body.String())
	}

	// /readyz -> 503 when ReadyFn returns false, 200 when true
	reg.ReadyFn = func() bool { return false }
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when not ready, got %d", rec.Code)
	}
	reg.ReadyFn = func() bool { return true }
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when ready, got %d", rec.Code)
	}

	// /metrics Prometheus exposition
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"drive_bucket_s3_requests_total 42",
		"drive_bucket_active_fuse_mounts 2",
		"drive_bucket_pending_uploads 3",
		"drive_bucket_cache_bytes 1024",
		"drive_bucket_daily_upload_bytes 500",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in /metrics output", want)
		}
	}
}
