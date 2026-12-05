package s3

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

func TestScopedS3CredentialsRBACAndBucketIsolation(t *testing.T) {
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 16*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)

	const (
		rootAK = "root_access_key_1"
		rootSK = "root_secret_key_1234567890"
		roAK   = "readonly_key_1"
		roSK   = "readonly_secret_key_123456"
		rwAK   = "app_rw_key_1"
		rwSK   = "app_rw_secret_key_12345678"
	)

	auth := NewAuthenticator(rootAK, rootSK, "us-east-1")
	if err := auth.AddCredential(Credential{
		Name:      "Backup Reader",
		AccessKey: roAK,
		SecretKey: roSK,
		Role:      RoleReadOnly,
		Buckets:   []string{"public-data"},
		Managed:   true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := auth.AddCredential(Credential{
		Name:      "App Writer",
		AccessKey: rwAK,
		SecretKey: rwSK,
		Role:      RoleReadWrite,
		Buckets:   []string{"app-uploads"},
		Managed:   true,
	}); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(eng, auth, reg, nil, 0)
	now := time.Now().UTC()

	doReq := func(ak, sk, method, path string, body string, extraHdrs map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://s3.local"+path, strings.NewReader(body))
		req.Host = "s3.local"
		for k, v := range extraHdrs {
			req.Header.Set(k, v)
		}
		SignRequest(req, ak, sk, "us-east-1", "UNSIGNED-PAYLOAD", now)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Root admin creates two buckets and seeds objects
	if rec := doReq(rootAK, rootSK, http.MethodPut, "/public-data", "", nil); rec.Code != 200 {
		t.Fatalf("root create public-data: %d", rec.Code)
	}
	if rec := doReq(rootAK, rootSK, http.MethodPut, "/app-uploads", "", nil); rec.Code != 200 {
		t.Fatalf("root create app-uploads: %d", rec.Code)
	}
	if rec := doReq(rootAK, rootSK, http.MethodPut, "/public-data/readme.txt", "hello-public", nil); rec.Code != 200 {
		t.Fatalf("root put public-data/readme.txt: %d", rec.Code)
	}
	if rec := doReq(rootAK, rootSK, http.MethodPut, "/app-uploads/secret.txt", "top-secret", nil); rec.Code != 200 {
		t.Fatalf("root put app-uploads/secret.txt: %d", rec.Code)
	}

	// 2. ReadOnly key scoped to public-data:
	// ListBuckets only returns public-data (app-uploads is hidden!)
	rec := doReq(roAK, roSK, http.MethodGet, "/", "", nil)
	if rec.Code != 200 {
		t.Fatalf("ro ListBuckets: %d", rec.Code)
	}
	var listRes listAllMyBucketsResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Buckets) != 1 || listRes.Buckets[0].Name != "public-data" {
		t.Fatalf("expected only public-data in ro ListBuckets, got %+v", listRes.Buckets)
	}
	// Can GET/HEAD/List in public-data
	if rec := doReq(roAK, roSK, http.MethodGet, "/public-data/readme.txt", "", nil); rec.Code != 200 || rec.Body.String() != "hello-public" {
		t.Fatalf("ro GET allowed object: %d %q", rec.Code, rec.Body.String())
	}
	if rec := doReq(roAK, roSK, http.MethodHead, "/public-data/readme.txt", "", nil); rec.Code != 200 {
		t.Fatalf("ro HEAD allowed object: %d", rec.Code)
	}
	// Cannot PUT, DELETE, BatchDelete, InitiateMultipart, CreateBucket, or read other bucket
	for _, tc := range []struct {
		name, method, path, body string
	}{
		{"put-own-bucket", http.MethodPut, "/public-data/new.txt", "nope"},
		{"del-own-bucket", http.MethodDelete, "/public-data/readme.txt", ""},
		{"batch-del", http.MethodPost, "/public-data?delete", "<Delete><Object><Key>readme.txt</Key></Object></Delete>"},
		{"multipart", http.MethodPost, "/public-data/mp.bin?uploads", ""},
		{"create-bucket", http.MethodPut, "/new-bucket", ""},
		{"delete-bucket", http.MethodDelete, "/public-data", ""},
		{"read-other-bucket", http.MethodGet, "/app-uploads/secret.txt", ""},
		{"list-other-bucket", http.MethodGet, "/app-uploads", ""},
	} {
		if rec := doReq(roAK, roSK, tc.method, tc.path, tc.body, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("ro %s: expected 403, got %d", tc.name, rec.Code)
		}
	}

	// 3. ReadWrite key scoped to app-uploads:
	// Can PUT, GET, DELETE inside app-uploads
	if rec := doReq(rwAK, rwSK, http.MethodPut, "/app-uploads/item.txt", "rw-ok", nil); rec.Code != 200 {
		t.Fatalf("rw PUT allowed bucket: %d", rec.Code)
	}
	if rec := doReq(rwAK, rwSK, http.MethodGet, "/app-uploads/item.txt", "", nil); rec.Code != 200 || rec.Body.String() != "rw-ok" {
		t.Fatalf("rw GET allowed bucket: %d", rec.Code)
	}
	// Cannot create/delete buckets (requires admin)
	if rec := doReq(rwAK, rwSK, http.MethodPut, "/another-bucket", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("rw create bucket: expected 403, got %d", rec.Code)
	}
	// Cannot CopyObject FROM unauthorized source bucket (public-data -> app-uploads)!
	if rec := doReq(rwAK, rwSK, http.MethodPut, "/app-uploads/stolen.txt", "", map[string]string{
		"X-Amz-Copy-Source": "/public-data/readme.txt",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("rw cross-bucket copy from unauthorized source: expected 403, got %d", rec.Code)
	}
	// Can CopyObject within its own allowed bucket
	if rec := doReq(rwAK, rwSK, http.MethodPut, "/app-uploads/copy.txt", "", map[string]string{
		"X-Amz-Copy-Source": "/app-uploads/item.txt",
	}); rec.Code != 200 {
		t.Fatalf("rw intra-bucket copy: expected 200, got %d", rec.Code)
	}
	// Can DELETE inside app-uploads
	if rec := doReq(rwAK, rwSK, http.MethodDelete, "/app-uploads/item.txt", "", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("rw DELETE allowed bucket: %d", rec.Code)
	}

	// 4. Presigned URL with scoped RO key respects bucket scope
	goodPresign, err := PresignURL("http://s3.local/public-data/readme.txt", http.MethodGet, roAK, roSK, "us-east-1", 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, goodPresign, nil)
	req.Host = "s3.local"
	pRec := httptest.NewRecorder()
	srv.ServeHTTP(pRec, req)
	if pRec.Code != 200 || !bytes.Equal(pRec.Body.Bytes(), []byte("hello-public")) {
		t.Fatalf("presigned RO allowed object failed: %d", pRec.Code)
	}

	badPresign, err := PresignURL("http://s3.local/app-uploads/secret.txt", http.MethodGet, roAK, roSK, "us-east-1", 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodGet, badPresign, nil)
	req2.Host = "s3.local"
	pRec2 := httptest.NewRecorder()
	srv.ServeHTTP(pRec2, req2)
	if pRec2.Code != http.StatusForbidden {
		t.Fatalf("presigned RO unauthorized bucket: expected 403, got %d", pRec2.Code)
	}

	// 5. Removing managed key immediately revokes access; root key cannot be removed
	if err := auth.RemoveCredential(rootAK); err == nil {
		t.Fatal("expected error when removing primary root key")
	}
	if err := auth.RemoveCredential(roAK); err != nil {
		t.Fatalf("RemoveCredential(roAK): %v", err)
	}
	if rec := doReq(roAK, roSK, http.MethodGet, "/public-data/readme.txt", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("revoked key should get 403, got %d", rec.Code)
	}
}
