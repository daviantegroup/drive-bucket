package webui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/daviantegroup/drive-bucket/internal/backend/gdrive"
	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebUIGDriveOAuthSetupFlow(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	cipher, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 4<<20)
	reg := metrics.New()
	eng := engine.New(cipher, meta, lru, memory.New(), reg)

	// Mock Google OAuth2 token endpoint (no real network needed)
	mockHTTP := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "code=auth-code-123") || !strings.Contains(string(body), "code_verifier=") {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"ya29.mock","refresh_token":"1//mock-refresh","token_type":"Bearer","expires_in":3600}`)),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil
		}),
	}

	tokenPath := filepath.Join(dir, "gdrive-token.json")
	credsPath := filepath.Join(dir, "oauth-client.json")
	ts := gdrive.NewPendingTokenSource(context.Background(), "", "", gdrive.FileTokenStore{Path: tokenPath}, mockHTTP)

	srv, err := newWithFS(eng, reg, Config{
		Username:     "admin",
		Password:     "supersecretpass123",
		Version:      "0.2.0-test",
		Backend:      "gdrive",
		S3ListenAddr: "127.0.0.1:9000",
		S3AccessKey:  "testaccesskey",
		S3SecretKey:  "testsecretkey1234567890",
		DriveAuth: &DriveAuth{
			TokenSource:   ts,
			RootFolder:    "drive-bucket-vault",
			CredsFilePath: credsPath,
			PingFn:        func(context.Context) error { return nil },
			QuotaFn:       func(context.Context) (uint64, uint64, error) { return 2 << 40, 500 << 30, nil },
		},
	}, fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}})
	if err != nil {
		t.Fatalf("newWithFS: %v", err)
	}

	loginRec := doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"supersecretpass123"}`), nil, true)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	// 1. Initial status: supported=true, configured=false, connected=false
	rec := doReq(t, srv, http.MethodGet, "/api/gdrive/status", nil, cookie, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"configured":false`) {
		t.Fatalf("unexpected initial status: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Upload Google client_secret.json
	clientJSON := `{"installed":{"client_id":"1234567890-abcdef.apps.googleusercontent.com","client_secret":"GOCSPX-supersecret"}}`
	payload, _ := json.Marshal(map[string]string{"client_secret_json": clientJSON})
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/credentials", payload, cookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("save credentials failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "GOCSPX-supersecret") {
		t.Fatal("client_secret must never be returned in API response")
	}
	// Verify persisted to 0600 file
	if id, sec := LoadClientCredsFile(credsPath); id == "" || sec != "GOCSPX-supersecret" {
		t.Fatalf("credentials not persisted cleanly: id=%q", id)
	}

	// 3. Start OAuth PKCE flow (manual Desktop App LAN mode)
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/oauth/start", []byte(`{"mode":"manual"}`), cookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth start failed: %d %s", rec.Code, rec.Body.String())
	}
	var startResp struct {
		AuthURL string `json:"auth_url"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("unmarshal start: %v", err)
	}
	if !strings.Contains(startResp.AuthURL, "code_challenge_method=S256") {
		t.Fatalf("expected PKCE S256 in auth_url: %s", startResp.AuthURL)
	}

	// 4. Complete OAuth by pasting full redirected URL
	completeBody, _ := json.Marshal(map[string]string{
		"input": "http://127.0.0.1/?state=" + startResp.State + "&code=auth-code-123&scope=https://www.googleapis.com/auth/drive.file",
	})
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/oauth/complete", completeBody, cookie, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"connected":true`) {
		t.Fatalf("oauth complete failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Test connection & quota
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/test", nil, cookie, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("gdrive test failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Disconnect clears token
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/disconnect", nil, cookie, true)
	if rec.Code != http.StatusOK || ts.HasToken() {
		t.Fatalf("disconnect failed: %d hasToken=%v", rec.Code, ts.HasToken())
	}

	// 7. Browser Redirect Callback flow (SameSite=Lax top-level GET navigation) + Login-CSRF rejection
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSite=Lax so Google OAuth browser redirect carries session cookie, got %v", cookie.SameSite)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/oauth/start", []byte(`{"mode":"auto"}`), cookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth auto start failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)

	// Attacker with a different session cookie cannot hijack admin's pending OAuth state
	otherCookie := loginTest(t, srv)
	hijackRec := doReq(t, srv, http.MethodGet, "/api/gdrive/oauth/callback?state="+startResp.State+"&code=auth-code-123", nil, otherCookie, false)
	if hijackRec.Code != http.StatusSeeOther || !strings.Contains(hijackRec.Header().Get("Location"), "oauth_error=exchange_failed") {
		t.Fatalf("expected cross-session OAuth callback hijack to fail, got %d loc=%q", hijackRec.Code, hijackRec.Header().Get("Location"))
	}

	// Legitimate session completes top-level GET callback cleanly
	rec = doReq(t, srv, http.MethodPost, "/api/gdrive/oauth/start", []byte(`{"mode":"auto"}`), cookie, true)
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	cbRec := doReq(t, srv, http.MethodGet, "/api/gdrive/oauth/callback?state="+startResp.State+"&code=auth-code-123", nil, cookie, false)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/?tab=settings&oauth=connected" {
		t.Fatalf("expected browser redirect callback to succeed, got %d loc=%q", cbRec.Code, cbRec.Header().Get("Location"))
	}
	if !ts.HasToken() {
		t.Fatal("expected token to be persisted after browser OAuth callback")
	}
}
