package webui

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/kms"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/s3"
)

func TestWebUIEnterpriseS3KeysRestoreAndKMSOverview(t *testing.T) {
	dir := t.TempDir()
	k1, _ := crypto.GenerateMasterKey()
	k2, _ := crypto.GenerateMasterKey()
	kr, err := kms.NewLocalKeyring("local-v2", k2, map[string][]byte{"local-v1": k1})
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.NewWithKMS(kr, k1)
	if err != nil {
		t.Fatal(err)
	}

	metaPath := filepath.Join(dir, "catalog.json")
	meta, _ := metadata.Open(metaPath)
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 16*1024*1024)
	memBackend := memory.New()
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memBackend, reg)

	s3Auth := s3.NewAuthenticator("root_ak_1234", "root_sk_1234567890abcdef", "us-east-1")
	s3Srv := s3.NewServer(eng, s3Auth, reg, nil, 0)
	s3KeysPath := filepath.Join(dir, "s3-keys.enc")

	fsys := fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}}
	uiSrv, err := newWithFS(eng, reg, Config{
		Username:     "admin",
		Password:     "super-secure-pass-123",
		Version:      "0.2.0",
		Commit:       "test",
		Backend:      "memory",
		S3ListenAddr: "127.0.0.1:9000",
		S3Region:     "us-east-1",
		S3AccessKey:  "root_ak_1234",
		S3SecretKey:  "root_sk_1234567890abcdef",
		S3Auth:       s3Auth,
		S3KeysPath:   s3KeysPath,
		S3TLSEnabled: true,
		UITLSEnabled: true,
	}, fsys)
	if err != nil {
		t.Fatal(err)
	}

	// Sign in over simulated TLS to verify Secure cookie + HSTS
	loginReq := httptest.NewRequest(http.MethodPost, "https://console.local/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"super-secure-pass-123"}`))
	loginReq.TLS = &tls.ConnectionState{}
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set(csrfHeaderName, csrfHeaderValue)
	loginRec := httptest.NewRecorder()
	uiSrv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	if hsts := loginRec.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("expected HSTS header on TLS request, got %q", hsts)
	}
	var cookie *http.Cookie
	for _, ck := range loginRec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("expected Secure+HttpOnly session cookie over TLS, got %+v", cookie)
	}

	apiDo := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://console.local"+path, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{}
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfHeaderValue)
		req.Header.Set(csrfTokenHeader, sessionCSRFToken(uiSrv, cookie))
		rec := httptest.NewRecorder()
		uiSrv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Overview reports KMS provider, active_key_id, envelope_mode, and TLS flags
	ovRec := apiDo(http.MethodGet, "/api/overview", "")
	if ovRec.Code != http.StatusOK {
		t.Fatalf("overview: %d", ovRec.Code)
	}
	var ov map[string]any
	_ = json.Unmarshal(ovRec.Body.Bytes(), &ov)
	if ov["kms_provider"] != "local" || ov["active_key_id"] != "local-v2" || ov["envelope_mode"] != true {
		t.Fatalf("unexpected KMS overview fields: %+v", ov)
	}
	if ov["s3_tls_enabled"] != true || ov["ui_tls_enabled"] != true {
		t.Fatalf("unexpected TLS overview fields: %+v", ov)
	}

	// 2. Seed a bucket + object, back up catalog, then test DR restore!
	if err := eng.CreateBucket("dr-bucket"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(t.Context(), "dr-bucket", "important.txt", "text/plain", strings.NewReader("disaster-recovery-payload")); err != nil {
		t.Fatal(err)
	}
	if rec := apiDo(http.MethodPost, "/api/actions/backup-catalog", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("backup-catalog: %d %s", rec.Code, rec.Body.String())
	}

	// Simulate fresh server with empty local metadata catalog (same remote backend + cipher)
	freshMeta, _ := metadata.Open(filepath.Join(t.TempDir(), "fresh-catalog.json"))
	t.Cleanup(func() { _ = freshMeta.Close() })
	freshLRU, _ := cache.NewDiskLRU(filepath.Join(t.TempDir(), "fresh-cache"), 16*1024*1024)
	freshEng := engine.New(c, freshMeta, freshLRU, memBackend, reg)
	if len(freshEng.ListBuckets()) != 0 {
		t.Fatalf("expected 0 buckets before restore")
	}
	freshUI, err := newWithFS(freshEng, reg, Config{
		Username: "admin",
		Password: "super-secure-pass-123",
	}, fsys)
	if err != nil {
		t.Fatal(err)
	}
	// Login on freshUI
	lReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"super-secure-pass-123"}`))
	lReq.Header.Set("Content-Type", "application/json")
	lReq.Header.Set(csrfHeaderName, csrfHeaderValue)
	lRec := httptest.NewRecorder()
	freshUI.ServeHTTP(lRec, lReq)
	freshCookie := lRec.Result().Cookies()[0]

	rstReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/actions/restore-catalog", strings.NewReader("{}"))
	rstReq.AddCookie(freshCookie)
	rstReq.Header.Set(csrfHeaderName, csrfHeaderValue)
	rstReq.Header.Set(csrfTokenHeader, sessionCSRFToken(freshUI, freshCookie))
	rstRec := httptest.NewRecorder()
	freshUI.ServeHTTP(rstRec, rstReq)
	if rstRec.Code != http.StatusOK {
		t.Fatalf("restore-catalog failed: %d %s", rstRec.Code, rstRec.Body.String())
	}
	var rstResp struct {
		OK      bool `json:"ok"`
		Buckets int  `json:"buckets"`
		Objects int  `json:"objects"`
	}
	_ = json.Unmarshal(rstRec.Body.Bytes(), &rstResp)
	if !rstResp.OK || rstResp.Buckets != 1 || rstResp.Objects != 1 {
		t.Fatalf("unexpected restore response: %+v", rstResp)
	}
	var restoredPlain bytes.Buffer
	if _, err := freshEng.GetObject(t.Context(), "dr-bucket", "important.txt", &restoredPlain); err != nil {
		t.Fatalf("read restored object failed: %v", err)
	}
	if restoredPlain.String() != "disaster-recovery-payload" {
		t.Fatalf("restored object content mismatch: %q", restoredPlain.String())
	}

	// 3. Create scoped S3 key via Web UI API
	createRec := apiDo(http.MethodPost, "/api/s3-keys", `{"name":"CI Reader","role":"readonly","buckets":["dr-bucket"]}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create s3 key: %d %s", createRec.Code, createRec.Body.String())
	}
	var created s3.Credential
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if !strings.HasPrefix(created.AccessKey, "dbkt_") || len(created.SecretKey) < 32 {
		t.Fatalf("unexpected created credential: %+v", created)
	}

	// Verify encrypted s3-keys.enc file exists, does NOT contain plaintext secret, and reloads cleanly
	rawFile, err := os.ReadFile(s3KeysPath)
	if err != nil {
		t.Fatalf("expected encrypted s3-keys.enc file: %v", err)
	}
	if bytes.Contains(rawFile, []byte(created.SecretKey)) {
		t.Fatal("s3-keys.enc must be encrypted at rest and not contain plaintext secret key")
	}
	reloaded, err := LoadManagedS3Keys(s3KeysPath, c)
	if err != nil || len(reloaded) != 1 || reloaded[0].SecretKey != created.SecretKey {
		t.Fatalf("LoadManagedS3Keys failed: err=%v reloaded=%+v", err, reloaded)
	}

	// Verify newly created key works on live S3 server (GET allowed, PUT denied)
	s3Get := httptest.NewRequest(http.MethodGet, "http://s3.local/dr-bucket/important.txt", nil)
	s3Get.Host = "s3.local"
	s3.SignRequest(s3Get, created.AccessKey, created.SecretKey, "us-east-1", "UNSIGNED-PAYLOAD", time.Now().UTC())
	s3GetRec := httptest.NewRecorder()
	s3Srv.ServeHTTP(s3GetRec, s3Get)
	if s3GetRec.Code != http.StatusOK || s3GetRec.Body.String() != "disaster-recovery-payload" {
		t.Fatalf("managed RO key GET failed: %d %q", s3GetRec.Code, s3GetRec.Body.String())
	}

	s3Put := httptest.NewRequest(http.MethodPut, "http://s3.local/dr-bucket/blocked.txt", io.NopCloser(strings.NewReader("no")))
	s3Put.Host = "s3.local"
	s3.SignRequest(s3Put, created.AccessKey, created.SecretKey, "us-east-1", "UNSIGNED-PAYLOAD", time.Now().UTC())
	s3PutRec := httptest.NewRecorder()
	s3Srv.ServeHTTP(s3PutRec, s3Put)
	if s3PutRec.Code != http.StatusForbidden {
		t.Fatalf("managed RO key PUT should be 403, got %d", s3PutRec.Code)
	}

	// List keys redacts secrets
	listRec := apiDo(http.MethodGet, "/api/s3-keys", "")
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), created.SecretKey) {
		t.Fatalf("list s3 keys leaked secret or failed: %d", listRec.Code)
	}

	// Delete managed key revokes access
	delRec := apiDo(http.MethodDelete, "/api/s3-keys/"+created.AccessKey, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete s3 key: %d %s", delRec.Code, delRec.Body.String())
	}
	s3Get2 := httptest.NewRequest(http.MethodGet, "http://s3.local/dr-bucket/important.txt", nil)
	s3Get2.Host = "s3.local"
	s3.SignRequest(s3Get2, created.AccessKey, created.SecretKey, "us-east-1", "UNSIGNED-PAYLOAD", time.Now().UTC())
	s3GetRec2 := httptest.NewRecorder()
	s3Srv.ServeHTTP(s3GetRec2, s3Get2)
	if s3GetRec2.Code != http.StatusForbidden {
		t.Fatalf("deleted key should be 403, got %d", s3GetRec2.Code)
	}
}
