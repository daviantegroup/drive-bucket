package gdrive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/quota"
	"github.com/daviantegroup/drive-bucket/internal/vault"
)

type recordingTokenStore struct {
	mu      sync.Mutex
	tok     *Token
	saves   int
	deleted bool
}

func (r *recordingTokenStore) Load(context.Context) (*Token, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tok == nil {
		return nil, errors.New("no token")
	}
	cp := *r.tok
	return &cp, nil
}

func (r *recordingTokenStore) Save(_ context.Context, tok *Token) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *tok
	r.tok = &cp
	r.saves++
	return nil
}

func (r *recordingTokenStore) Delete(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tok = nil
	r.deleted = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestDriveChaos403RateLimit401RefreshPartial308AndMidChunkReset exercises all critical Google Drive
// v3 failure modes in one deterministic end-to-end upload/download scenario:
// 1. Early-revoked OAuth access_token (HTTP 401) -> automatic refresh + rotated refresh_token persistence.
// 2. HTTP 403 userRateLimitExceeded -> jittered backoff retry (vs 403 storageQuotaExceeded fast-fail).
// 3. Partial 308 Range commit (server commits only 128 KiB of a 256 KiB chunk).
// 4. Mid-chunk TCP reset after partial server commit -> "bytes */totalSize" offset probe & exact resume.
func TestDriveChaos403RateLimit401RefreshPartial308AndMidChunkReset(t *testing.T) {
	const mockBase = "https://chaos-drive.local"
	const tokenEndpoint = "https://chaos-oauth.local/token"

	tStore := &recordingTokenStore{
		tok: &Token{
			AccessToken:  "revoked-early-token",
			RefreshToken: "refresh-v1",
			TokenType:    "Bearer",
			Expiry:       time.Now().Add(55 * time.Minute), // looks valid locally, but revoked on server!
		},
	}

	var refreshCalls atomic.Int32
	oauthClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != tokenEndpoint {
				t.Fatalf("unexpected oauth URL %s", r.URL.String())
			}
			_ = r.ParseForm()
			if r.Form.Get("refresh_token") != "refresh-v1" {
				rec := httptest.NewRecorder()
				http.Error(rec, "invalid_grant", http.StatusBadRequest)
				return rec.Result(), nil
			}
			refreshCalls.Add(1)
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"access_token":  "fresh-valid-token",
				"refresh_token": "refresh-v2-rotated", // rotated refresh_token!
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
			return rec.Result(), nil
		}),
	}

	ts, err := NewTokenSourceWithStore(context.Background(), "cid", "csec", tStore, oauthClient)
	if err != nil {
		t.Fatal(err)
	}
	ts.SetTokenURL(tokenEndpoint)

	var mu sync.Mutex
	serverBuf := make([]byte, 0)
	var rateLimitInjected bool
	var partial308Injected bool
	var midChunkDropInjected bool
	var probeCalls int
	storedFiles := map[string][]byte{}

	driveTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		// 1. Enforce valid Bearer token (reject revoked-early-token with 401!)
		if r.Header.Get("Authorization") != "Bearer fresh-valid-token" {
			rec := httptest.NewRecorder()
			http.Error(rec, `{"error":{"code":401,"message":"Invalid Credentials"}}`, http.StatusUnauthorized)
			return rec.Result(), nil
		}

		mu.Lock()
		defer mu.Unlock()

		// 2. Inject one Google Drive 403 userRateLimitExceeded on folder lookup
		if r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files" && !rateLimitInjected {
			rateLimitInjected = true
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusForbidden)
			_, _ = rec.WriteString(`{"error":{"errors":[{"domain":"usageLimits","reason":"userRateLimitExceeded","message":"User Rate Limit Exceeded"}],"code":403}}`)
			return rec.Result(), nil
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]any{"files": []any{}})
			return rec.Result(), nil

		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files":
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]string{"id": "fld-1"})
			return rec.Result(), nil

		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			serverBuf = serverBuf[:0]
			rec := httptest.NewRecorder()
			rec.Header().Set("Location", mockBase+"/upload-session/s1")
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil

		case r.Method == http.MethodPut && r.URL.Path == "/upload-session/s1":
			cr := r.Header.Get("Content-Range")
			// Status probe: "bytes */<total>"
			if strings.HasPrefix(cr, "bytes */") {
				probeCalls++
				total, _ := strconv.Atoi(strings.TrimPrefix(cr, "bytes */"))
				rec := httptest.NewRecorder()
				if total > 0 && len(serverBuf) == total {
					storedFiles["blob-chaos-1"] = append([]byte(nil), serverBuf...)
					_ = json.NewEncoder(rec).Encode(map[string]string{"id": "blob-chaos-1"})
					return rec.Result(), nil
				}
				if len(serverBuf) > 0 {
					rec.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(serverBuf)-1))
				}
				rec.WriteHeader(http.StatusPermanentRedirect)
				return rec.Result(), nil
			}

			// Parse "bytes start-end/total"
			var start, end, total int
			_, _ = fmt.Sscanf(cr, "bytes %d-%d/%d", &start, &end, &total)
			chunkData, _ := io.ReadAll(r.Body)
			if start != len(serverBuf) {
				rec := httptest.NewRecorder()
				http.Error(rec, fmt.Sprintf("out of sync: start=%d server=%d", start, len(serverBuf)), http.StatusBadRequest)
				return rec.Result(), nil
			}

			// Fault A: on first chunk (0..262143), commit only first 128 KiB and return 308 Range: bytes=0-131071!
			if !partial308Injected && len(chunkData) == 256*1024 {
				partial308Injected = true
				half := 128 * 1024
				serverBuf = append(serverBuf, chunkData[:half]...)
				rec := httptest.NewRecorder()
				rec.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(serverBuf)-1))
				rec.WriteHeader(http.StatusPermanentRedirect)
				return rec.Result(), nil
			}

			// Fault B: on second chunk (start == 262144), commit 100 KiB on server then drop TCP connection!
			if !midChunkDropInjected && start == 256*1024 {
				midChunkDropInjected = true
				serverBuf = append(serverBuf, chunkData[:100*1024]...)
				return nil, io.ErrUnexpectedEOF
			}

			serverBuf = append(serverBuf, chunkData...)
			rec := httptest.NewRecorder()
			if len(serverBuf) < total {
				rec.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(serverBuf)-1))
				rec.WriteHeader(http.StatusPermanentRedirect)
				return rec.Result(), nil
			}
			storedFiles["blob-chaos-1"] = append([]byte(nil), serverBuf...)
			_ = json.NewEncoder(rec).Encode(map[string]string{"id": "blob-chaos-1"})
			return rec.Result(), nil

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			data, ok := storedFiles[id]
			rec := httptest.NewRecorder()
			if !ok {
				rec.WriteHeader(http.StatusNotFound)
				return rec.Result(), nil
			}
			_, _ = rec.Write(data)
			return rec.Result(), nil
		}

		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusNotFound)
		return rec.Result(), nil
	})

	lim := quota.New(1000, 1000, 10*1024*1024)
	reg := metrics.New()
	client := NewClient(ts, lim, reg, "drive-bucket-vault", 256*1024)
	client.SetBaseURL(mockBase)
	client.SetBackoffBase(2 * time.Millisecond)
	client.httpClient = &http.Client{Transport: driveTransport}

	payload := make([]byte, 700*1024) // 2.73 chunks at 256 KiB chunkSize
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	id, err := client.PutBlob(ctx, "ab0123456789.dbkt", bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("PutBlob under chaos failed: %v", err)
	}
	if id != "blob-chaos-1" {
		t.Fatalf("unexpected id %q", id)
	}

	// Verify rotated refresh_token was persisted!
	savedTok, _ := tStore.Load(ctx)
	if refreshCalls.Load() != 1 || savedTok.RefreshToken != "refresh-v2-rotated" {
		t.Fatalf("expected 1 refresh persisting refresh-v2-rotated, got calls=%d tok=%+v", refreshCalls.Load(), savedTok)
	}
	if probeCalls == 0 {
		t.Fatal("expected mid-chunk drop to trigger bytes */totalSize probe")
	}

	// Verify reassembled payload on mock Drive matches byte-for-byte!
	rc, err := client.GetBlob(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled payload corrupted after partial 308 + mid-chunk drop! got %d bytes", len(got))
	}
}

func TestPermanent403FailsFastQuotaRefundStaleFolderSelfHealAndQueryEscape(t *testing.T) {
	// 1. Escape backslashes BEFORE single quotes
	if got := escapeDriveQuery(`dir\sub'name`); got != `dir\\sub\'name` {
		t.Fatalf("escapeDriveQuery = %q, want %q", got, `dir\\sub\'name`)
	}

	// 2. Verify streaming transport has no hard 5m Client.Timeout
	ts, _ := NewTokenSourceWithStore(context.Background(), "cid", "csec", staticTokenStore{
		tok: Token{AccessToken: "tok", Expiry: time.Now().Add(time.Hour)},
	}, nil)
	defaultClient := NewClient(ts, quota.New(1000, 1000, 1024*1024), metrics.New(), "vault", 300*1024)
	if defaultClient.httpClient.Timeout != 0 {
		t.Fatalf("expected httpClient.Timeout == 0 for multi-hour streaming downloads, got %s", defaultClient.httpClient.Timeout)
	}
	if defaultClient.chunkSize != 256*1024 {
		t.Fatalf("expected chunkSize 300 KiB to align down to 256 KiB multiple, got %d", defaultClient.chunkSize)
	}

	// 3. Permanent 403 storageQuotaExceeded fails fast (0 retries) AND failed upload refunds quota!
	var calls int
	failClient := NewClient(ts, quota.New(1000, 1000, 10000), metrics.New(), "vault", 256*1024)
	failClient.SetBaseURL("https://fail-drive.local")
	failClient.SetBackoffBase(2 * time.Millisecond)
	failClient.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			rec := httptest.NewRecorder()
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(rec).Encode(map[string]any{"files": []map[string]string{{"id": "fld-x"}}})
				return rec.Result(), nil
			}
			if r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files" {
				rec.Header().Set("Location", "https://fail-drive.local/sess/1")
				rec.WriteHeader(http.StatusOK)
				return rec.Result(), nil
			}
			// Chunk PUT fails permanently with 403 storageQuotaExceeded
			rec.WriteHeader(http.StatusForbidden)
			_, _ = rec.WriteString(`{"error":{"errors":[{"reason":"storageQuotaExceeded"}]}}`)
			return rec.Result(), nil
		}),
	}
	_, err := failClient.PutBlob(context.Background(), "aa11.dbkt", bytes.NewReader(make([]byte, 4000)), 4000)
	if err == nil {
		t.Fatal("expected PutBlob to fail on storageQuotaExceeded")
	}
	if used, _ := failClient.limiter.DailyStats(); used != 0 {
		t.Fatalf("failed upload leaked %d bytes of daily upload quota!", used)
	}
	// 2 folder GETs + 1 init POST + 1 chunk PUT = 4 calls (zero retries on storageQuotaExceeded!)
	if calls != 4 {
		t.Fatalf("expected 0 retries on permanent 403 storageQuotaExceeded (4 calls), got %d", calls)
	}
}

func TestVaultTokenStoreClearAndStreamingSnapshotStore(t *testing.T) {
	ctx := context.Background()

	// 1. VaultTokenStore ClearToken deletes secret from Vault KV v2
	var vaultData map[string]string
	vaultHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/secret/data/dbkt/oauth":
			var body struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			vaultData = body.Data
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/dbkt/oauth":
			if vaultData == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": vaultData}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/secret/metadata/dbkt/oauth":
			vaultData = nil
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	vc, err := vault.New(vault.Config{
		Address:    "https://vault.local",
		Token:      "tok",
		Mount:      "secret",
		HTTPClient: &http.Client{Transport: handlerRoundTripper{h: vaultHandler}},
	})
	if err != nil {
		t.Fatal(err)
	}
	vts := VaultTokenStore{Client: vc, Path: "dbkt/oauth"}
	ts := NewPendingTokenSource(ctx, "cid", "csec", vts, nil)
	if err := ts.ApplyToken(ctx, &Token{AccessToken: "at", RefreshToken: "rt", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if !ts.HasToken() {
		t.Fatal("expected HasToken() == true")
	}
	if err := ts.ClearToken(ctx); err != nil {
		t.Fatalf("ClearToken with VaultTokenStore failed: %v", err)
	}
	if _, err := vts.Load(ctx); err == nil {
		t.Fatal("expected Vault secret to be deleted after ClearToken")
	}

	// 2. Streaming PutSnapshot + in-place update + GetSnapshot via SetBaseURL (no hardcoded URLs!)
	var mu sync.Mutex
	files := map[string][]byte{}
	fileNames := map[string]string{}
	seq := 0
	snapHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			q := r.URL.Query().Get("q")
			if strings.Contains(q, folderMIME) && !strings.Contains(q, "mimeType!=") {
				_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{{"id": "root-1", "name": "vault"}}})
				return
			}
			var found []map[string]string
			for id, name := range fileNames {
				if strings.Contains(q, "name='"+name+"'") {
					found = append(found, map[string]string{"id": id, "mimeType": "application/octet-stream"})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"files": found})
		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			seq++
			id := fmt.Sprintf("snap-%d", seq)
			fileNames[id] = "catalog.dbkt.snap"
			w.Header().Set("Location", "https://snap-drive.local/up/"+id)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files/")
			w.Header().Set("Location", "https://snap-drive.local/up/"+id)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/up/"):
			id := strings.TrimPrefix(r.URL.Path, "/up/")
			b, _ := io.ReadAll(r.Body)
			files[id] = b
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			_, _ = w.Write(files[id])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	tokSrc, _ := NewTokenSourceWithStore(ctx, "cid", "csec", staticTokenStore{
		tok: Token{AccessToken: "ok", Expiry: time.Now().Add(time.Hour)},
	}, nil)
	gd := NewClient(tokSrc, quota.New(1000, 1000, 1024*1024), metrics.New(), "vault", 256*1024)
	gd.SetBaseURL("https://snap-drive.local")
	gd.httpClient = &http.Client{Transport: handlerRoundTripper{h: snapHandler}}

	if err := gd.PutSnapshot(ctx, "catalog.dbkt.snap", strings.NewReader("snap-v1"), 7); err != nil {
		t.Fatalf("PutSnapshot v1: %v", err)
	}
	if err := gd.PutSnapshot(ctx, "catalog.dbkt.snap", strings.NewReader("snap-v2-updated"), 15); err != nil {
		t.Fatalf("PutSnapshot v2: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected PutSnapshot to PATCH existing file in-place (1 file), got %d files", len(files))
	}
	rc, err := gd.GetSnapshot(ctx, "catalog.dbkt.snap")
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	gotSnap, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotSnap) != "snap-v2-updated" {
		t.Fatalf("GetSnapshot = %q, want snap-v2-updated", gotSnap)
	}
}

func TestSlowDripDownloadStaleFolderSelfHealAndNativeDedup(t *testing.T) {
	ctx := context.Background()
	tokSrc, _ := NewTokenSourceWithStore(ctx, "cid", "csec", staticTokenStore{
		tok: Token{AccessToken: "ok", Expiry: time.Now().Add(time.Hour)},
	}, nil)

	// 1. Real TCP httptest server with ResponseHeaderTimeout=30ms streaming body over 120ms (4x header timeout!)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		for i := 0; i < 4; i++ {
			time.Sleep(30 * time.Millisecond)
			_, _ = w.Write([]byte("chunk-"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
	}))
	defer slowSrv.Close()

	streamClient := NewClient(tokSrc, quota.New(1000, 1000, 1024*1024), metrics.New(), "vault", 256*1024)
	streamClient.SetBaseURL(slowSrv.URL)
	tr := streamClient.httpClient.Transport.(*http.Transport)
	tr.ResponseHeaderTimeout = 30 * time.Millisecond

	rc, err := streamClient.GetBlob(ctx, "slow-id")
	if err != nil {
		t.Fatalf("GetBlob header phase failed: %v", err)
	}
	slowData, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(slowData) != "chunk-chunk-chunk-chunk-" {
		t.Fatalf("slow-drip download killed prematurely: got %q err=%v", slowData, err)
	}

	// 2. Stale cached shard folder 404 self-healing + Native filename deduplication (existingRemoteID == "")
	var mu sync.Mutex
	folders := map[string]string{} // id -> name
	files := map[string]struct {
		name, parent string
		data         []byte
	}{}
	idSeq := 0
	next := func(p string) string { idSeq++; return fmt.Sprintf("%s-%d", p, idSeq) }
	var patchCount int

	healHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			q := r.URL.Query().Get("q")
			if strings.Contains(q, "mimeType='"+folderMIME+"'") {
				var out []map[string]string
				for id, name := range folders {
					if strings.Contains(q, "name='"+name+"'") {
						out = append(out, map[string]string{"id": id, "name": name})
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"files": out})
				return
			}
			var out []map[string]string
			for id, f := range files {
				if strings.Contains(q, "name='"+f.name+"'") && strings.Contains(q, "'"+f.parent+"' in parents") {
					out = append(out, map[string]string{"id": id, "mimeType": "text/plain"})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"files": out})

		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files":
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			if len(meta.Parents) > 0 {
				if _, ok := folders[meta.Parents[0]]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
			id := next("fld")
			folders[id] = meta.Name
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})

		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			if len(meta.Parents) > 0 {
				if _, ok := folders[meta.Parents[0]]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
			id := next("f")
			parent := ""
			if len(meta.Parents) > 0 {
				parent = meta.Parents[0]
			}
			files[id] = struct {
				name, parent string
				data         []byte
			}{name: meta.Name, parent: parent}
			w.Header().Set("Location", "https://heal.local/up/"+id)
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files/"):
			patchCount++
			id := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files/")
			if _, ok := files[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Location", "https://heal.local/up/"+id)
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/up/"):
			id := strings.TrimPrefix(r.URL.Path, "/up/")
			b, _ := io.ReadAll(r.Body)
			cur := files[id]
			cur.data = b
			files[id] = cur
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
		}
	})

	hc := NewClient(tokSrc, quota.New(1000, 1000, 1024*1024), metrics.New(), "vault", 256*1024)
	hc.SetBaseURL("https://heal.local")
	hc.httpClient = &http.Client{Transport: handlerRoundTripper{h: healHandler}}

	if _, err := hc.PutBlob(ctx, "ff01.dbkt", strings.NewReader("b1"), 2); err != nil {
		t.Fatal(err)
	}
	// Externally wipe all folders in Drive while hc still holds cached folder IDs!
	mu.Lock()
	clear(folders)
	mu.Unlock()

	if _, err := hc.PutBlob(ctx, "ff02.dbkt", strings.NewReader("b2"), 2); err != nil {
		t.Fatalf("PutBlob failed to self-heal after cached shard folder 404: %v", err)
	}

	// Upload native file without existingRemoteID twice -> second call must deduplicate via findFileInFolder + PATCH!
	nid1, err := hc.PutNativeBlob(ctx, "docs", "readme.txt", "text/plain", "", strings.NewReader("v1"), 2)
	if err != nil {
		t.Fatal(err)
	}
	nid2, err := hc.PutNativeBlob(ctx, "docs", "readme.txt", "text/plain", "", strings.NewReader("v2"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if nid1 != nid2 || patchCount != 1 {
		t.Fatalf("expected Native dedup to PATCH existing file %q (patchCount=1), got %q patchCount=%d", nid1, nid2, patchCount)
	}
}
