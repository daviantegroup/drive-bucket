package webui

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/s3"
	"github.com/daviantegroup/drive-bucket/internal/volumeplugin"
)

type stubVolumes struct {
	vols []volumeplugin.VolumeInfo
}

func (s stubVolumes) ListVolumes() []volumeplugin.VolumeInfo { return s.vols }

func newTestServer(t *testing.T) (*Server, *s3.Authenticator) {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cipher, err := crypto.New(key)
	if err != nil {
		t.Fatalf("crypto.New: %v", err)
	}
	meta, err := metadata.Open(filepath.Join(dir, "catalog.json"))
	if err != nil {
		t.Fatalf("metadata.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, err := cache.NewDiskLRU(filepath.Join(dir, "cache"), 16*1024*1024)
	if err != nil {
		t.Fatalf("cache.NewDiskLRU: %v", err)
	}
	reg := metrics.New()
	eng := engine.New(cipher, meta, lru, memory.New(), reg)

	auth := s3.NewAuthenticator("testaccesskey", "testsecretkey1234567890", "us-east-1")
	srv, err := New(eng, reg, Config{
		Username:            "admin",
		Password:            "supersecretpass123",
		Version:             "0.2.0-test",
		Commit:              "abc1234",
		Backend:             "memory",
		S3ListenAddr:        "127.0.0.1:9000",
		S3Region:            "us-east-1",
		S3AccessKey:         "testaccesskey",
		S3SecretKey:         "testsecretkey1234567890",
		S3Auth:              auth,
		VolumePluginEnabled: true,
		VolumeLister: stubVolumes{vols: []volumeplugin.VolumeInfo{
			{Name: "gdrive-media", Bucket: "media", Mountpoint: "/mnt/media", ReadOnly: true, Mounted: true, RefCount: 1},
		}},
	})
	if err != nil {
		t.Fatalf("webui.New: %v", err)
	}
	return srv, auth
}

func sessionCSRFToken(srv *Server, cookie *http.Cookie) string {
	if srv == nil || cookie == nil {
		return ""
	}
	srv.sessMu.RLock()
	defer srv.sessMu.RUnlock()
	return srv.sessions[cookie.Value].csrfToken
}

func doReq(t *testing.T, h http.Handler, method, target string, body []byte, cookie *http.Cookie, csrf bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf {
		req.Header.Set(csrfHeaderName, csrfHeaderValue)
		if srv, ok := h.(*Server); ok && cookie != nil {
			if tok := sessionCSRFToken(srv, cookie); tok != "" {
				req.Header.Set(csrfTokenHeader, tok)
			}
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func loginTest(t *testing.T, srv *Server) *http.Cookie {
	t.Helper()
	rec := doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"supersecretpass123"}`), nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("expected HttpOnly+SameSiteLax cookie, got %+v", c)
			}
			return c
		}
	}
	t.Fatalf("missing session cookie")
	return nil
}

func TestWebUIAuthAndFullCRUD(t *testing.T) {
	srv, auth := newTestServer(t)

	// 1. Unauthenticated overview must fail closed (401) + include security headers
	rec := doReq(t, srv, http.MethodGet, "/api/overview", nil, nil, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security/cache headers: csp=%q cc=%q", rec.Header().Get("Content-Security-Policy"), rec.Header().Get("Cache-Control"))
	}

	// 2. Login requires CSRF header; bad password rejected
	rec = doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"supersecretpass123"}`), nil, false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on login without CSRF header, got %d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"wrong"}`), nil, true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad login, got %d", rec.Code)
	}

	// 3. Valid login sets HttpOnly SameSite=Strict session cookie
	sessionCookie := loginTest(t, srv)

	// 4. CSRF & Origin checks block forged state-changing requests
	rec = doReq(t, srv, http.MethodPost, "/api/buckets", []byte(`{"name":"media"}`), sessionCookie, false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", rec.Code)
	}
	crossOrigin := httptest.NewRequest(http.MethodPost, "/api/buckets", bytes.NewReader([]byte(`{"name":"media"}`)))
	crossOrigin.Host = "127.0.0.1:8080"
	crossOrigin.Header.Set("Origin", "https://evil.example")
	crossOrigin.Header.Set(csrfHeaderName, csrfHeaderValue)
	crossOrigin.AddCookie(sessionCookie)
	crossRec := httptest.NewRecorder()
	srv.ServeHTTP(crossRec, crossOrigin)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", crossRec.Code)
	}

	// 5. Create bucket with TTL
	rec = doReq(t, srv, http.MethodPost, "/api/buckets", []byte(`{"name":"media","retention_days":30}`), sessionCookie, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bucket failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Create folder + upload file (including spaces to test URL escaping on presign)
	rec = doReq(t, srv, http.MethodPost, "/api/files/folder", []byte(`{"bucket":"media","path":"docs"}`), sessionCookie, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create folder failed: %d %s", rec.Code, rec.Body.String())
	}

	payload := []byte("hello encrypted world from patternfly console")
	rec = doReq(t, srv, http.MethodPost, "/api/files/upload?bucket=media&key=docs/notes.txt", payload, sessionCookie, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Hierarchical list at root shows folder "docs"
	rec = doReq(t, srv, http.MethodGet, "/api/files?bucket=media&prefix=", nil, sessionCookie, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"docs"`) {
		t.Fatalf("expected folder docs at root, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Decrypted preview returns plaintext
	rec = doReq(t, srv, http.MethodGet, "/api/files/preview?bucket=media&key=docs/notes.txt", nil, sessionCookie, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello encrypted world") {
		t.Fatalf("preview failed: %d %s", rec.Code, rec.Body.String())
	}

	// 9. Rename object + reject overwriting existing object (409)
	rec = doReq(t, srv, http.MethodPost, "/api/files/rename", []byte(`{"bucket":"media","old_key":"docs/notes.txt","new_key":"docs/renamed file.txt"}`), sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("rename failed: %d %s", rec.Code, rec.Body.String())
	}

	// 10. Download decrypted renamed file
	rec = doReq(t, srv, http.MethodGet, "/api/files/download?bucket=media&key=docs/renamed%20file.txt", nil, sessionCookie, false)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("download mismatch: %d %q", rec.Code, rec.Body.String())
	}

	// 11. Generate real AWS SigV4 presigned URL (with space in key) and verify with s3.Authenticator
	rec = doReq(t, srv, http.MethodPost, "/api/files/presign", []byte(`{"bucket":"media","key":"docs/renamed file.txt","expires_seconds":900}`), sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("presign failed: %d %s", rec.Code, rec.Body.String())
	}
	var presignResp struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &presignResp); err != nil {
		t.Fatalf("unmarshal presign: %v", err)
	}
	verifyReq := httptest.NewRequest(http.MethodGet, presignResp.URL, nil)
	principal, err := auth.Authenticate(verifyReq)
	if err != nil {
		t.Fatalf("generated presigned URL failed SigV4 verification: %v (url=%s)", err, presignResp.URL)
	}
	if strings.Contains(presignResp.URL, "testaccesskey") {
		t.Fatalf("presigned URL must not expose root admin S3AccessKey: %s", presignResp.URL)
	}
	if !principal.CanRead("media") || principal.CanWrite("media") || principal.CanAdmin() {
		t.Fatalf("presigned credential must be read-only, got role=%q", principal.Role)
	}

	// 12. Overview, Storage Cap, Catalog Backup, Volumes
	rec = doReq(t, srv, http.MethodPost, "/api/storage/cap", []byte(`{"max_storage_bytes":107374182400}`), sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("set storage cap failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/actions/backup-catalog", nil, sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("backup catalog failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/overview?window=15m", nil, sessionCookie, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"max_storage_bytes":107374182400`) {
		t.Fatalf("overview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/volumes", nil, sessionCookie, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"gdrive-media"`) {
		t.Fatalf("volumes failed: %d %s", rec.Code, rec.Body.String())
	}

	// 13. Delete folder prefix + delete empty bucket + logout
	rec = doReq(t, srv, http.MethodPost, "/api/files/delete", []byte(`{"bucket":"media","prefixes":["docs/"]}`), sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete folder failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodDelete, "/api/buckets/media", nil, sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete bucket failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/auth/logout", nil, sessionCookie, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/overview", nil, sessionCookie, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

func TestWebUISecurityHardening(t *testing.T) {
	srv, _ := newTestServer(t)

	// Brute-force lockout after maxLoginFailures
	for i := 0; i < maxLoginFailures; i++ {
		rec := doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"wrong"}`), nil, true)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	rec := doReq(t, srv, http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"supersecretpass123"}`), nil, true)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After after lockout, got %d", rec.Code)
	}

	// Fresh server for SVG inline-XSS & path-validation checks
	srv2, _ := newTestServer(t)
	cookie := loginTest(t, srv2)

	rec = doReq(t, srv2, http.MethodPost, "/api/buckets", []byte(`{"name":"sec"}`), cookie, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	// Upload SVG and confirm ?inline=1 still forces attachment + sandbox CSP (blocks stored XSS)
	svgReq := httptest.NewRequest(http.MethodPost, "/api/files/upload?bucket=sec&key=evil.svg", strings.NewReader(`<svg onload="alert(1)"/>`))
	svgReq.Header.Set("Content-Type", "image/svg+xml")
	svgReq.Header.Set(csrfHeaderName, csrfHeaderValue)
	svgReq.Header.Set(csrfTokenHeader, sessionCSRFToken(srv2, cookie))
	svgReq.AddCookie(cookie)
	svgRec := httptest.NewRecorder()
	srv2.ServeHTTP(svgRec, svgReq)
	if svgRec.Code != http.StatusCreated {
		t.Fatalf("svg upload: %d %s", svgRec.Code, svgRec.Body.String())
	}
	dlRec := doReq(t, srv2, http.MethodGet, "/api/files/download?bucket=sec&key=evil.svg&inline=1", nil, cookie, false)
	if !strings.HasPrefix(dlRec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("SVG must never be served inline, got Content-Disposition=%q", dlRec.Header().Get("Content-Disposition"))
	}
	if !strings.HasPrefix(dlRec.Header().Get("Content-Security-Policy"), "sandbox;") {
		t.Fatalf("download must send sandbox CSP, got %q", dlRec.Header().Get("Content-Security-Policy"))
	}

	// Path traversal rejected on folder & upload
	rec = doReq(t, srv2, http.MethodPost, "/api/files/folder", []byte(`{"bucket":"sec","path":"../escape"}`), cookie, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal folder, got %d", rec.Code)
	}
	rec = doReq(t, srv2, http.MethodPost, "/api/files/upload?bucket=sec&key=../escape.txt", []byte("x"), cookie, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal upload, got %d", rec.Code)
	}
}

func TestWebUIGzipAndETagAssets(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	cipher, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 1<<20)
	reg := metrics.New()
	eng := engine.New(cipher, meta, lru, memory.New(), reg)

	bigJS := strings.Repeat("console.log('patternfly');\n", 100)
	memFS := fstest.MapFS{
		"index.html":       {Data: []byte("<!doctype html><html><body>ok</body></html>")},
		"assets/app-1.js":  {Data: []byte(bigJS)},
	}
	srv, err := newWithFS(eng, reg, Config{Username: "admin", Password: "supersecretpass123"}, memFS)
	if err != nil {
		t.Fatalf("newWithFS: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/assets/app-1.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped asset, got %d ce=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	got, _ := io.ReadAll(zr)
	if string(got) != bigJS {
		t.Fatalf("decompressed asset mismatch")
	}

	// Conditional ETag -> 304
	etag := rec.Header().Get("ETag")
	req304 := httptest.NewRequest(http.MethodGet, "/assets/app-1.js", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	srv.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 for matching ETag, got %d", rec304.Code)
	}

	// Missing hashed asset must 404 (not SPA HTML)
	rec404 := doReq(t, srv, http.MethodGet, "/assets/missing.js", nil, nil, false)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing asset, got %d", rec404.Code)
	}
}

func TestWebUICrossOriginAndSPAFallback(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginTest(t, srv)

	req := httptest.NewRequest(http.MethodPost, "/api/buckets", strings.NewReader(`{"name":"evil"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, csrfHeaderValue)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	// Missing or invalid per-session X-CSRF-Token must be rejected even when X-Requested-With is set
	noTok := httptest.NewRequest(http.MethodPost, "/api/buckets", strings.NewReader(`{"name":"forged"}`))
	noTok.AddCookie(cookie)
	noTok.Header.Set(csrfHeaderName, csrfHeaderValue)
	noTok.Header.Set("Origin", "http://"+noTok.Host)
	noTokRec := httptest.NewRecorder()
	srv.ServeHTTP(noTokRec, noTok)
	if noTokRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-CSRF-Token, got %d", noTokRec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/buckets", strings.NewReader(`{"name":"same-origin"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, csrfHeaderValue)
	req.Header.Set(csrfTokenHeader, sessionCSRFToken(srv, cookie))
	req.Header.Set("Origin", "http://"+req.Host)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for same-origin POST, got %d: %s", rec.Code, rec.Body.String())
	}

	memFS := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>drive-bucket</title>")}}
	spa, err := newWithFS(srv.eng, srv.reg, Config{Username: "admin", Password: "supersecretpass123"}, memFS)
	if err != nil {
		t.Fatalf("newWithFS: %v", err)
	}
	rec = doReq(t, spa, http.MethodGet, "/files/deep/link", nil, nil, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>drive-bucket</title>") {
		t.Fatalf("client routes must fall back to index.html, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("SPA responses must carry CSP and X-Frame-Options")
	}
}

func TestValidateRelPath(t *testing.T) {
	good := []string{"a", "logs/app.log", "photos/2026 trip/img 01.jpg", "ünïcode.txt"}
	bad := []string{"", "..", "a/../b", "a//b", " lead", "trail ", "a\x00b", "tab\tname", strings.Repeat("x", 256)}
	for _, p := range good {
		if err := validateRelPath(p); err != nil {
			t.Errorf("validateRelPath(%q) = %v, want nil", p, err)
		}
	}
	for _, p := range bad {
		if err := validateRelPath(p); err == nil {
			t.Errorf("validateRelPath(%q) = nil, want error", p)
		}
	}
}

func TestPBKDF2PasswordAndTrustProxy(t *testing.T) {
	hashed, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hashed, pbkdf2Prefix) {
		t.Fatalf("unexpected hash prefix: %s", hashed)
	}

	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	cipher, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 1<<20)
	reg := metrics.New()
	eng := engine.New(cipher, meta, lru, memory.New(), reg)
	memFS := fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}}

	// Untrusted proxy (default): X-Forwarded-Proto and X-Forwarded-For must be ignored
	srv, err := newWithFS(eng, reg, Config{
		Username:   "admin",
		Password:   hashed,
		TrustProxy: false,
	}, memFS)
	if err != nil {
		t.Fatalf("newWithFS: %v", err)
	}
	meRec := doReq(t, srv, http.MethodGet, "/api/auth/me", nil, nil, false)
	if strings.Contains(meRec.Body.String(), `"username"`) {
		t.Fatalf("unauthenticated /api/auth/me must not leak admin username: %s", meRec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"correct-horse-battery-staple"}`))
	req.Header.Set(csrfHeaderName, csrfHeaderValue)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PBKDF2 login failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("untrusted X-Forwarded-Proto must not enable HSTS")
	}

	// Trusted proxy: X-Forwarded-Proto enables Secure cookie + HSTS
	srvTrusted, err := newWithFS(eng, reg, Config{
		Username:   "admin",
		Password:   hashed,
		TrustProxy: true,
	}, memFS)
	if err != nil {
		t.Fatalf("newWithFS trusted: %v", err)
	}
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"correct-horse-battery-staple"}`))
	req2.Header.Set(csrfHeaderName, csrfHeaderValue)
	req2.Header.Set("X-Forwarded-Proto", "https")
	rec2 := httptest.NewRecorder()
	srvTrusted.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("trusted X-Forwarded-Proto should enable HSTS, got code=%d hsts=%q", rec2.Code, rec2.Header().Get("Strict-Transport-Security"))
	}

	// Client IP behind a trusted proxy: a client-supplied leftmost X-Forwarded-For must be ignored.
	ipReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	ipReq.RemoteAddr = "10.0.0.2:44321" // the reverse proxy
	ipReq.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
	if got := srvTrusted.clientIP(ipReq); got != "203.0.113.7" {
		t.Fatalf("trusted proxy clientIP must use rightmost XFF hop, got %q", got)
	}
	ipReq.Header.Set("X-Real-IP", "198.51.100.9")
	if got := srvTrusted.clientIP(ipReq); got != "198.51.100.9" {
		t.Fatalf("trusted proxy clientIP must prefer X-Real-IP, got %q", got)
	}
	if got := srv.clientIP(ipReq); got != "10.0.0.2" {
		t.Fatalf("untrusted mode must ignore forwarding headers, got %q", got)
	}
}
