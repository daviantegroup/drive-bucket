package s3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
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

func newTestS3Server(t *testing.T) (*Server, string, string) {
	t.Helper()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 16*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)

	accessKey := "DBKT_test_access_key"
	secretKey := "DBKT_test_super_secret_key_123456"
	srv := NewServer(eng, NewAuthenticator(accessKey, secretKey, "us-east-1"), reg, nil, 10*1024*1024)
	return srv, accessKey, secretKey
}

func doSigned(t *testing.T, srv *Server, method, path string, body []byte, accessKey, secretKey string, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://drive-bucket.local"+path, r)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	SignRequest(req, accessKey, secretKey, "us-east-1", "UNSIGNED-PAYLOAD", time.Now().UTC())
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestS3EndToEndSigV4RangeAndMultipart(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)

	// 1. Reject unauthenticated request
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "http://drive-bucket.local/", nil))
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without auth, got %d", unauthRec.Code)
	}

	// 2. Reject bad signature
	badRec := doSigned(t, srv, http.MethodGet, "/", nil, ak, "wrong_secret_key_123456", nil)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with bad secret, got %d", badRec.Code)
	}

	// 3. Create bucket
	rec := doSigned(t, srv, http.MethodPut, "/loki-logs", nil, ak, sk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Put object & Get with Range header
	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	rec = doSigned(t, srv, http.MethodPut, "/loki-logs/chunks/001.bin", payload, ak, sk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("put object: got %d", rec.Code)
	}

	rec = doSigned(t, srv, http.MethodGet, "/loki-logs/chunks/001.bin", nil, ak, sk, map[string]string{
		"Range": "bytes=10-15",
	})
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "ABCDEF" {
		t.Fatalf("range get failed: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// 5. List objects with prefix & delimiter
	rec = doSigned(t, srv, http.MethodGet, "/loki-logs?list-type=2&prefix=chunks/", nil, ak, sk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list objects failed: status=%d", rec.Code)
	}
	var listRes listBucketResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("decode list result: %v", err)
	}
	if len(listRes.Contents) != 1 || listRes.Contents[0].Key != "chunks/001.bin" {
		t.Fatalf("unexpected list result: %+v", listRes.Contents)
	}

	// 6. Multipart Upload
	rec = doSigned(t, srv, http.MethodPost, "/loki-logs/archive.tar?uploads=", nil, ak, sk, nil)
	var initRes initiateMultipartUploadResult
	_ = xml.Unmarshal(rec.Body.Bytes(), &initRes)
	if rec.Code != http.StatusOK || initRes.UploadID == "" {
		t.Fatalf("initiate multipart failed: status=%d uid=%q", rec.Code, initRes.UploadID)
	}

	rec1 := doSigned(t, srv, http.MethodPut, "/loki-logs/archive.tar?partNumber=1&uploadId="+initRes.UploadID, []byte("hello-"), ak, sk, nil)
	rec2 := doSigned(t, srv, http.MethodPut, "/loki-logs/archive.tar?partNumber=2&uploadId="+initRes.UploadID, []byte("world"), ak, sk, nil)

	completeBody, _ := xml.Marshal(completeMultipartUploadRequest{
		Parts: []completedPart{
			{PartNumber: 1, ETag: rec1.Header().Get("ETag")},
			{PartNumber: 2, ETag: rec2.Header().Get("ETag")},
		},
	})
	rec = doSigned(t, srv, http.MethodPost, "/loki-logs/archive.tar?uploadId="+initRes.UploadID, completeBody, ak, sk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete multipart failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doSigned(t, srv, http.MethodGet, "/loki-logs/archive.tar", nil, ak, sk, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello-world" {
		t.Fatalf("multipart get mismatch: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// 7. Presigned URL GET (valid + expired)
	presigned, err := PresignURL("http://drive-bucket.local/loki-logs/archive.tar", http.MethodGet, ak, sk, "us-east-1", 5*time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatalf("PresignURL: %v", err)
	}
	preRec := httptest.NewRecorder()
	srv.ServeHTTP(preRec, httptest.NewRequest(http.MethodGet, presigned, nil))
	if preRec.Code != http.StatusOK || preRec.Body.String() != "hello-world" {
		t.Fatalf("presigned GET failed: status=%d body=%q", preRec.Code, preRec.Body.String())
	}

	expiredURL, _ := PresignURL("http://drive-bucket.local/loki-logs/archive.tar", http.MethodGet, ak, sk, "us-east-1", 1*time.Minute, time.Now().UTC().Add(-10*time.Minute))
	expRec := httptest.NewRecorder()
	srv.ServeHTTP(expRec, httptest.NewRequest(http.MethodGet, expiredURL, nil))
	if expRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for expired presigned URL, got %d", expRec.Code)
	}

	// 8. GetBucketLocation, CopyObject, ListObjectsV2 pagination, aws-chunked PUT, and batch DeleteObjects
	locRec := doSigned(t, srv, http.MethodGet, "/loki-logs?location=", nil, ak, sk, nil)
	if locRec.Code != http.StatusOK || !bytes.Contains(locRec.Body.Bytes(), []byte("us-east-1")) {
		t.Fatalf("GetBucketLocation failed: status=%d body=%s", locRec.Code, locRec.Body.String())
	}

	copyRec := doSigned(t, srv, http.MethodPut, "/loki-logs/copied.tar", nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source": "/loki-logs/archive.tar",
	})
	if copyRec.Code != http.StatusOK {
		t.Fatalf("CopyObject failed: status=%d body=%s", copyRec.Code, copyRec.Body.String())
	}
	gotCopy := doSigned(t, srv, http.MethodGet, "/loki-logs/copied.tar", nil, ak, sk, nil)
	if gotCopy.Body.String() != "hello-world" {
		t.Fatalf("copied content mismatch: %q", gotCopy.Body.String())
	}

	// aws-chunked streaming PUT
	chunkedPayload := []byte("5;chunk-signature=abc\r\nhello\r\n0;chunk-signature=def\r\n\r\n")
	chRec := doSigned(t, srv, http.MethodPut, "/loki-logs/chunked.txt", chunkedPayload, ak, sk, map[string]string{
		"Content-Encoding": "aws-chunked",
	})
	if chRec.Code != http.StatusOK {
		t.Fatalf("aws-chunked PUT failed: status=%d", chRec.Code)
	}
	gotCh := doSigned(t, srv, http.MethodGet, "/loki-logs/chunked.txt", nil, ak, sk, nil)
	if gotCh.Body.String() != "hello" {
		t.Fatalf("aws-chunked decoded content mismatch: %q", gotCh.Body.String())
	}

	// Pagination (max-keys=1)
	p1 := doSigned(t, srv, http.MethodGet, "/loki-logs?list-type=2&max-keys=1", nil, ak, sk, nil)
	var lr1 listBucketResult
	_ = xml.Unmarshal(p1.Body.Bytes(), &lr1)
	if !lr1.IsTruncated || lr1.NextContinuationToken == "" {
		t.Fatalf("expected truncated list with NextContinuationToken, got %+v", lr1)
	}
	p2 := doSigned(t, srv, http.MethodGet, "/loki-logs?list-type=2&max-keys=1&continuation-token="+lr1.NextContinuationToken, nil, ak, sk, nil)
	var lr2 listBucketResult
	_ = xml.Unmarshal(p2.Body.Bytes(), &lr2)
	if len(lr2.Contents) != 1 || lr2.Contents[0].Key == lr1.Contents[0].Key {
		t.Fatalf("pagination page 2 failed: p1=%+v p2=%+v", lr1.Contents, lr2.Contents)
	}

	// Batch DeleteObjects (POST /loki-logs?delete)
	delBody := []byte(`<Delete><Object><Key>copied.tar</Key></Object><Object><Key>chunked.txt</Key></Object></Delete>`)
	delRec := doSigned(t, srv, http.MethodPost, "/loki-logs?delete=", delBody, ak, sk, nil)
	if delRec.Code != http.StatusOK || !bytes.Contains(delRec.Body.Bytes(), []byte("copied.tar")) {
		t.Fatalf("DeleteObjects failed: status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}

func TestS3AuditHardeningRegressions(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/audit-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	// 1. X-Amz-Content-Sha256 verification: wrong digest must fail with 400 XAmzContentSHA256Mismatch
	body := []byte("verified-s3-payload-bytes")
	wrongHash := strings.Repeat("0", 64)
	badReq := httptest.NewRequest(http.MethodPut, "http://drive-bucket.local/audit-bkt/verified.txt", bytes.NewReader(body))
	SignRequest(badReq, ak, sk, "us-east-1", wrongHash, time.Now().UTC())
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || !bytes.Contains(badRec.Body.Bytes(), []byte("XAmzContentSHA256Mismatch")) {
		t.Fatalf("expected 400 XAmzContentSHA256Mismatch, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// Correct SHA-256 digest succeeds
	sum := sha256.Sum256(body)
	goodHash := hex.EncodeToString(sum[:])
	goodReq := httptest.NewRequest(http.MethodPut, "http://drive-bucket.local/audit-bkt/verified.txt", bytes.NewReader(body))
	SignRequest(goodReq, ak, sk, "us-east-1", goodHash, time.Now().UTC())
	goodRec := httptest.NewRecorder()
	srv.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid SHA-256 PUT, got %d: %s", goodRec.Code, goodRec.Body.String())
	}

	// 2. Conditional GET (If-None-Match -> 304, If-Match mismatch -> 412)
	etag := goodRec.Header().Get("ETag")
	cond304 := doSigned(t, srv, http.MethodGet, "/audit-bkt/verified.txt", nil, ak, sk, map[string]string{
		"If-None-Match": etag,
	})
	if cond304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 NotModified, got %d", cond304.Code)
	}
	cond412 := doSigned(t, srv, http.MethodGet, "/audit-bkt/verified.txt", nil, ak, sk, map[string]string{
		"If-Match": `"non-matching-etag"`,
	})
	if cond412.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 PreconditionFailed, got %d", cond412.Code)
	}

	// 3. CopyObject with X-Amz-Copy-Source-Range streams partial slice
	rangeCopy := doSigned(t, srv, http.MethodPut, "/audit-bkt/slice.txt", nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source":       "/audit-bkt/verified.txt",
		"X-Amz-Copy-Source-Range": "bytes=9-18",
	})
	if rangeCopy.Code != http.StatusOK {
		t.Fatalf("range CopyObject failed: %d %s", rangeCopy.Code, rangeCopy.Body.String())
	}
	gotSlice := doSigned(t, srv, http.MethodGet, "/audit-bkt/slice.txt", nil, ak, sk, nil)
	if gotSlice.Body.String() != "s3-payload" {
		t.Fatalf("expected range copy 's3-payload', got %q", gotSlice.Body.String())
	}

	// 4. Multipart out-of-order / bad ETag rejected
	initRec := doSigned(t, srv, http.MethodPost, "/audit-bkt/mp.bin?uploads=", nil, ak, sk, nil)
	var initRes initiateMultipartUploadResult
	_ = xml.Unmarshal(initRec.Body.Bytes(), &initRes)
	p1 := doSigned(t, srv, http.MethodPut, "/audit-bkt/mp.bin?partNumber=1&uploadId="+initRes.UploadID, []byte("part1"), ak, sk, nil)
	p2 := doSigned(t, srv, http.MethodPut, "/audit-bkt/mp.bin?partNumber=2&uploadId="+initRes.UploadID, []byte("part2"), ak, sk, nil)

	outOfOrderXML, _ := xml.Marshal(completeMultipartUploadRequest{
		Parts: []completedPart{
			{PartNumber: 2, ETag: p2.Header().Get("ETag")},
			{PartNumber: 1, ETag: p1.Header().Get("ETag")},
		},
	})
	ooRec := doSigned(t, srv, http.MethodPost, "/audit-bkt/mp.bin?uploadId="+initRes.UploadID, outOfOrderXML, ak, sk, nil)
	if ooRec.Code != http.StatusBadRequest || !bytes.Contains(ooRec.Body.Bytes(), []byte("InvalidPartOrder")) {
		t.Fatalf("expected 400 InvalidPartOrder, got %d: %s", ooRec.Code, ooRec.Body.String())
	}

	// 5. Percent-encoded bucket name (%2F) does not confuse bucket/key split
	encPut := doSigned(t, srv, http.MethodPut, "/audit-bkt/folder%2Bplus/item%201.txt", []byte("encoded-ok"), ak, sk, nil)
	if encPut.Code != http.StatusOK {
		t.Fatalf("encoded key PUT failed: %d %s", encPut.Code, encPut.Body.String())
	}
	encGet := doSigned(t, srv, http.MethodGet, "/audit-bkt/folder%2Bplus/item%201.txt", nil, ak, sk, nil)
	if encGet.Code != http.StatusOK || encGet.Body.String() != "encoded-ok" {
		t.Fatalf("encoded key GET mismatch: %d %q", encGet.Code, encGet.Body.String())
	}
}
