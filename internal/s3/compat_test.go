package s3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha256B64(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func rawMetaHeader(h http.Header, lowerKey string) string {
	vals := h["x-amz-meta-"+lowerKey]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func TestS3SubresourceDestructionGuardsAndVersioning(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)

	rec := doSigned(t, srv, http.MethodPut, "/safe-bkt", nil, ak, sk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("x-amz-request-id") == "" {
		t.Fatal("expected x-amz-request-id header on S3 response")
	}

	payload := []byte("precious-immutable-payload")
	if rec := doSigned(t, srv, http.MethodPut, "/safe-bkt/important.bin", payload, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("put object: %d", rec.Code)
	}

	// 1. Bucket subresource calls must NEVER fall through to DeleteBucket or CreateBucket
	for _, tc := range []struct {
		method string
		query  string
		body   []byte
		want   int
	}{
		{http.MethodDelete, "?lifecycle", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?policy", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?cors", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?tagging", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?encryption", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?publicAccessBlock", nil, http.StatusNotImplemented},
		{http.MethodPut, "?lifecycle", []byte("<LifecycleConfiguration/>"), http.StatusNotImplemented},
		{http.MethodPut, "?versioning", []byte("<VersioningConfiguration/>"), http.StatusNotImplemented},
		{http.MethodGet, "?lifecycle", nil, http.StatusNotImplemented},
		{http.MethodGet, "?tagging", nil, http.StatusNotImplemented},
		{http.MethodDelete, "?delete", nil, http.StatusMethodNotAllowed},
	} {
		rec := doSigned(t, srv, tc.method, "/safe-bkt"+tc.query, tc.body, ak, sk, nil)
		if rec.Code != tc.want {
			t.Fatalf("bucket %s %s: want %d, got %d (%s)", tc.method, tc.query, tc.want, rec.Code, rec.Body.String())
		}
		var errXML xmlError
		if err := xml.Unmarshal(rec.Body.Bytes(), &errXML); err != nil {
			t.Fatalf("bucket %s %s invalid error XML: %v", tc.method, tc.query, err)
		}
		if errXML.RequestID == "" || errXML.RequestID != rec.Header().Get("x-amz-request-id") {
			t.Fatalf("error RequestId %q != header %q", errXML.RequestID, rec.Header().Get("x-amz-request-id"))
		}
	}

	// 2. GetBucketVersioning returns valid empty VersioningConfiguration (needed by Terraform/rclone/AWS CLI)
	verRec := doSigned(t, srv, http.MethodGet, "/safe-bkt?versioning", nil, ak, sk, nil)
	if verRec.Code != http.StatusOK || !strings.Contains(verRec.Body.String(), "VersioningConfiguration") {
		t.Fatalf("GET ?versioning: %d %s", verRec.Code, verRec.Body.String())
	}

	// 3. Object subresource calls must NEVER delete or overwrite the object payload
	for _, tc := range []struct {
		method string
		query  string
		body   []byte
	}{
		{http.MethodDelete, "?tagging", nil},
		{http.MethodDelete, "?acl", nil},
		{http.MethodPut, "?acl", []byte("<AccessControlPolicy/>")},
		{http.MethodPut, "?tagging", []byte("<Tagging/>")},
		{http.MethodPut, "?retention", []byte("<Retention/>")},
		{http.MethodPut, "?legal-hold", []byte("<LegalHold/>")},
		{http.MethodGet, "?tagging", nil},
		{http.MethodGet, "?acl", nil},
		{http.MethodGet, "?attributes", nil},
	} {
		rec := doSigned(t, srv, tc.method, "/safe-bkt/important.bin"+tc.query, tc.body, ak, sk, nil)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("object %s %s: want 501, got %d (%s)", tc.method, tc.query, rec.Code, rec.Body.String())
		}
	}

	// Confirm bucket and object bytes are 100% intact!
	if headBkt := doSigned(t, srv, http.MethodHead, "/safe-bkt", nil, ak, sk, nil); headBkt.Code != http.StatusOK {
		t.Fatalf("bucket vanished after subresource calls: %d", headBkt.Code)
	}
	gotObj := doSigned(t, srv, http.MethodGet, "/safe-bkt/important.bin", nil, ak, sk, nil)
	if gotObj.Code != http.StatusOK || !bytes.Equal(gotObj.Body.Bytes(), payload) {
		t.Fatalf("object corrupted/deleted after subresource calls: %d %q", gotObj.Code, gotObj.Body.String())
	}
}

func TestS3MultipartUploadPartCopyListUploadsAndListParts(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/mp-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	// Seed source object for UploadPartCopy
	if rec := doSigned(t, srv, http.MethodPut, "/mp-bkt/source.bin", []byte("0123456789ABCDEF"), ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("put source: %d", rec.Code)
	}
	// Also seed an existing target object to prove UploadPartCopy does NOT clobber it prematurely!
	if rec := doSigned(t, srv, http.MethodPut, "/mp-bkt/dir/assembled.bin", []byte("existing-v1"), ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("put existing target: %d", rec.Code)
	}

	// Initiate two multipart uploads (one with x-amz-meta-* and Content-Type)
	init1 := doSigned(t, srv, http.MethodPost, "/mp-bkt/dir/assembled.bin?uploads", nil, ak, sk, map[string]string{
		"Content-Type":      "application/x-tar",
		"X-Amz-Meta-Origin": "multipart-init",
	})
	var up1 initiateMultipartUploadResult
	if err := xml.Unmarshal(init1.Body.Bytes(), &up1); err != nil || init1.Code != http.StatusOK {
		t.Fatalf("init1 failed: %d %v", init1.Code, err)
	}

	init2 := doSigned(t, srv, http.MethodPost, "/mp-bkt/other/pending.bin?uploads", nil, ak, sk, nil)
	var up2 initiateMultipartUploadResult
	if err := xml.Unmarshal(init2.Body.Bytes(), &up2); err != nil || init2.Code != http.StatusOK {
		t.Fatalf("init2 failed: %d %v", init2.Code, err)
	}

	// ListMultipartUploads with delimiter & pagination
	lmuRec := doSigned(t, srv, http.MethodGet, "/mp-bkt?uploads&delimiter=/&max-uploads=1", nil, ak, sk, nil)
	if lmuRec.Code != http.StatusOK {
		t.Fatalf("ListMultipartUploads p1: %d %s", lmuRec.Code, lmuRec.Body.String())
	}
	var lmu1 listMultipartUploadsResult
	if err := xml.Unmarshal(lmuRec.Body.Bytes(), &lmu1); err != nil {
		t.Fatal(err)
	}
	if !lmu1.IsTruncated || len(lmu1.CommonPrefixes) != 1 || lmu1.CommonPrefixes[0].Prefix != "dir/" {
		t.Fatalf("unexpected ListMultipartUploads p1: %+v", lmu1)
	}
	lmuRec2 := doSigned(t, srv, http.MethodGet, "/mp-bkt?uploads&delimiter=/&key-marker="+lmu1.NextKeyMarker, nil, ak, sk, nil)
	var lmu2 listMultipartUploadsResult
	_ = xml.Unmarshal(lmuRec2.Body.Bytes(), &lmu2)
	if lmu2.IsTruncated || len(lmu2.CommonPrefixes) != 1 || lmu2.CommonPrefixes[0].Prefix != "other/" {
		t.Fatalf("unexpected ListMultipartUploads p2: %+v", lmu2)
	}

	// Stage Part 1 via UploadPart and Part 2 via UploadPartCopy (range bytes=4-9 -> "456789")
	p1 := doSigned(t, srv, http.MethodPut, "/mp-bkt/dir/assembled.bin?partNumber=1&uploadId="+up1.UploadID, []byte("HEAD-"), ak, sk, nil)
	if p1.Code != http.StatusOK {
		t.Fatalf("UploadPart 1: %d %s", p1.Code, p1.Body.String())
	}
	p2 := doSigned(t, srv, http.MethodPut, "/mp-bkt/dir/assembled.bin?partNumber=2&uploadId="+up1.UploadID, nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source":       "/mp-bkt/source.bin",
		"X-Amz-Copy-Source-Range": "bytes=4-9",
	})
	if p2.Code != http.StatusOK {
		t.Fatalf("UploadPartCopy 2: %d %s", p2.Code, p2.Body.String())
	}
	var cpRes copyPartResult
	if err := xml.Unmarshal(p2.Body.Bytes(), &cpRes); err != nil || cpRes.ETag == "" {
		t.Fatalf("decode CopyPartResult: %v %+v", err, cpRes)
	}

	// Verify existing-v1 object was NOT overwritten before CompleteMultipartUpload!
	liveBeforeComplete := doSigned(t, srv, http.MethodGet, "/mp-bkt/dir/assembled.bin", nil, ak, sk, nil)
	if liveBeforeComplete.Body.String() != "existing-v1" {
		t.Fatalf("UploadPartCopy clobbered live object prematurely: got %q", liveBeforeComplete.Body.String())
	}

	// ListParts pagination (max-parts=1, then part-number-marker=1)
	lp1Rec := doSigned(t, srv, http.MethodGet, "/mp-bkt/dir/assembled.bin?uploadId="+up1.UploadID+"&max-parts=1", nil, ak, sk, nil)
	var lp1 listPartsResult
	if err := xml.Unmarshal(lp1Rec.Body.Bytes(), &lp1); err != nil || lp1Rec.Code != http.StatusOK {
		t.Fatalf("ListParts p1: %d %v", lp1Rec.Code, err)
	}
	if !lp1.IsTruncated || len(lp1.Parts) != 1 || lp1.Parts[0].PartNumber != 1 || lp1.Parts[0].Size != 5 {
		t.Fatalf("unexpected ListParts p1: %+v", lp1)
	}
	lp2Rec := doSigned(t, srv, http.MethodGet, fmt.Sprintf("/mp-bkt/dir/assembled.bin?uploadId=%s&part-number-marker=%d", up1.UploadID, lp1.NextPartNumberMarker), nil, ak, sk, nil)
	var lp2 listPartsResult
	_ = xml.Unmarshal(lp2Rec.Body.Bytes(), &lp2)
	if lp2.IsTruncated || len(lp2.Parts) != 1 || lp2.Parts[0].PartNumber != 2 || lp2.Parts[0].Size != 6 {
		t.Fatalf("unexpected ListParts p2: %+v", lp2)
	}

	// Aborting with mismatched key must return 404 NoSuchUpload and leave up1 intact!
	wrongAbort := doSigned(t, srv, http.MethodDelete, "/mp-bkt/wrong-key?uploadId="+up1.UploadID, nil, ak, sk, nil)
	if wrongAbort.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wrong-key AbortMultipart, got %d", wrongAbort.Code)
	}

	// CompleteMultipartUpload preserves Content-Type and x-amz-meta-*
	compXML, _ := xml.Marshal(completeMultipartUploadRequest{
		Parts: []completedPart{
			{PartNumber: 1, ETag: p1.Header().Get("ETag")},
			{PartNumber: 2, ETag: cpRes.ETag},
		},
	})
	compRec := doSigned(t, srv, http.MethodPost, "/mp-bkt/dir/assembled.bin?uploadId="+up1.UploadID, compXML, ak, sk, nil)
	if compRec.Code != http.StatusOK {
		t.Fatalf("CompleteMultipartUpload: %d %s", compRec.Code, compRec.Body.String())
	}

	finalGet := doSigned(t, srv, http.MethodGet, "/mp-bkt/dir/assembled.bin", nil, ak, sk, nil)
	if finalGet.Code != http.StatusOK || finalGet.Body.String() != "HEAD-456789" {
		t.Fatalf("assembled body mismatch: %d %q", finalGet.Code, finalGet.Body.String())
	}
	if finalGet.Header().Get("Content-Type") != "application/x-tar" || rawMetaHeader(finalGet.Header(), "origin") != "multipart-init" {
		t.Fatalf("multipart metadata lost: CT=%q Origin=%q", finalGet.Header().Get("Content-Type"), rawMetaHeader(finalGet.Header(), "origin"))
	}

	// Clean up up2
	if ab := doSigned(t, srv, http.MethodDelete, "/mp-bkt/other/pending.bin?uploadId="+up2.UploadID, nil, ak, sk, nil); ab.Code != http.StatusNoContent {
		t.Fatalf("abort up2: %d", ab.Code)
	}
}

func TestS3UserMetadataCopyDirectivesAndSizeCap(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/meta-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	putRec := doSigned(t, srv, http.MethodPut, "/meta-bkt/doc.txt", []byte("notes"), ak, sk, map[string]string{
		"Content-Type":       "text/plain; charset=utf-8",
		"X-Amz-Meta-Author":  "Ada Lovelace",
		"X-Amz-Meta-Project": "analytical-engine",
	})
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT with x-amz-meta-*: %d %s", putRec.Code, putRec.Body.String())
	}

	headRec := doSigned(t, srv, http.MethodHead, "/meta-bkt/doc.txt", nil, ak, sk, nil)
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD: %d", headRec.Code)
	}
	if headRec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("expected Accept-Ranges: bytes on HEAD, got %q", headRec.Header().Get("Accept-Ranges"))
	}
	if rawMetaHeader(headRec.Header(), "author") != "Ada Lovelace" || rawMetaHeader(headRec.Header(), "project") != "analytical-engine" {
		t.Fatalf("HEAD missing lowercase wire user metadata: %+v", headRec.Header())
	}

	// CopyObject with default directive (COPY) preserves user metadata & Content-Type
	cpCopy := doSigned(t, srv, http.MethodPut, "/meta-bkt/doc-copy.txt", nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source": "/meta-bkt/doc.txt",
	})
	if cpCopy.Code != http.StatusOK {
		t.Fatalf("CopyObject COPY: %d %s", cpCopy.Code, cpCopy.Body.String())
	}
	getCopy := doSigned(t, srv, http.MethodGet, "/meta-bkt/doc-copy.txt", nil, ak, sk, nil)
	if rawMetaHeader(getCopy.Header(), "author") != "Ada Lovelace" || getCopy.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("CopyObject COPY did not preserve metadata: %+v", getCopy.Header())
	}

	// Self-copy with COPY must fail with 400 InvalidRequest, whereas self-copy with REPLACE updates metadata in place!
	illegalSelf := doSigned(t, srv, http.MethodPut, "/meta-bkt/doc-copy.txt", nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source": "/meta-bkt/doc-copy.txt",
	})
	if illegalSelf.Code != http.StatusBadRequest {
		t.Fatalf("self-copy without REPLACE: want 400, got %d", illegalSelf.Code)
	}

	replaceSelf := doSigned(t, srv, http.MethodPut, "/meta-bkt/doc-copy.txt", nil, ak, sk, map[string]string{
		"X-Amz-Copy-Source":        "/meta-bkt/doc-copy.txt",
		"X-Amz-Metadata-Directive": "REPLACE",
		"Content-Type":             "text/markdown",
		"X-Amz-Meta-Author":        "Charles Babbage",
	})
	if replaceSelf.Code != http.StatusOK {
		t.Fatalf("self-copy REPLACE failed: %d %s", replaceSelf.Code, replaceSelf.Body.String())
	}
	afterReplace := doSigned(t, srv, http.MethodGet, "/meta-bkt/doc-copy.txt", nil, ak, sk, nil)
	if afterReplace.Body.String() != "notes" ||
		rawMetaHeader(afterReplace.Header(), "author") != "Charles Babbage" ||
		rawMetaHeader(afterReplace.Header(), "project") != "" ||
		afterReplace.Header().Get("Content-Type") != "text/markdown" {
		t.Fatalf("after REPLACE mismatch: body=%q hdr=%+v", afterReplace.Body.String(), afterReplace.Header())
	}

	// >2 KiB user metadata rejected with 400 MetadataTooLarge
	tooBig := doSigned(t, srv, http.MethodPut, "/meta-bkt/huge-meta.txt", []byte("x"), ak, sk, map[string]string{
		"X-Amz-Meta-Blob": strings.Repeat("a", 2100),
	})
	if tooBig.Code != http.StatusBadRequest || !strings.Contains(tooBig.Body.String(), "MetadataTooLarge") {
		t.Fatalf("expected 400 MetadataTooLarge, got %d %s", tooBig.Code, tooBig.Body.String())
	}
}

func TestS3ListObjectsV1EncodingURLAndIfRange(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/v1-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	for _, k := range []string{"a/file 1+2.txt", "a/file 3.txt", "b/next.txt"} {
		escaped := "/" + "v1-bkt/" + encodeS3KeyField(k, true)
		if rec := doSigned(t, srv, http.MethodPut, escaped, []byte("0123456789"), ak, sk, nil); rec.Code != http.StatusOK {
			t.Fatalf("put %s: %d", k, rec.Code)
		}
	}

	// 1. ListObjects v1 (no list-type=2) with marker & NextMarker & encoding-type=url
	p1 := doSigned(t, srv, http.MethodGet, "/v1-bkt?max-keys=1&encoding-type=url", nil, ak, sk, nil)
	if p1.Code != http.StatusOK {
		t.Fatalf("ListObjects v1 p1: %d %s", p1.Code, p1.Body.String())
	}
	if strings.Contains(p1.Body.String(), "<KeyCount>") {
		t.Fatalf("ListObjects v1 must not emit <KeyCount>: %s", p1.Body.String())
	}
	var lr1 listBucketResult
	if err := xml.Unmarshal(p1.Body.Bytes(), &lr1); err != nil {
		t.Fatal(err)
	}
	if !lr1.IsTruncated || lr1.EncodingType != "url" || len(lr1.Contents) != 1 ||
		lr1.Contents[0].Key != "a/file%201%2B2.txt" || lr1.NextMarker != "a/file%201%2B2.txt" {
		t.Fatalf("unexpected v1 p1: %+v", lr1)
	}

	p2 := doSigned(t, srv, http.MethodGet, "/v1-bkt?max-keys=2&marker=a/file%201%2B2.txt", nil, ak, sk, nil)
	var lr2 listBucketResult
	_ = xml.Unmarshal(p2.Body.Bytes(), &lr2)
	if lr2.IsTruncated || len(lr2.Contents) != 2 || lr2.Contents[0].Key != "a/file 3.txt" || lr2.Contents[1].Key != "b/next.txt" {
		t.Fatalf("unexpected v1 p2: %+v", lr2)
	}

	// 2. If-Range behavior (matching ETag -> 206, mismatched ETag -> 200 full body, weak ETag -> 200 full body, matching Last-Modified -> 206)
	head := doSigned(t, srv, http.MethodHead, "/v1-bkt/b/next.txt", nil, ak, sk, nil)
	etag := head.Header().Get("ETag")
	lastMod := head.Header().Get("Last-Modified")

	matchETag := doSigned(t, srv, http.MethodGet, "/v1-bkt/b/next.txt", nil, ak, sk, map[string]string{
		"Range":    "bytes=0-3",
		"If-Range": etag,
	})
	if matchETag.Code != http.StatusPartialContent || matchETag.Body.String() != "0123" {
		t.Fatalf("If-Range matching ETag: want 206 '0123', got %d %q", matchETag.Code, matchETag.Body.String())
	}

	mismatchETag := doSigned(t, srv, http.MethodGet, "/v1-bkt/b/next.txt", nil, ak, sk, map[string]string{
		"Range":    "bytes=0-3",
		"If-Range": `"stale-etag"`,
	})
	if mismatchETag.Code != http.StatusOK || mismatchETag.Body.String() != "0123456789" {
		t.Fatalf("If-Range mismatched ETag: want 200 full body, got %d %q", mismatchETag.Code, mismatchETag.Body.String())
	}

	weakETag := doSigned(t, srv, http.MethodGet, "/v1-bkt/b/next.txt", nil, ak, sk, map[string]string{
		"Range":    "bytes=0-3",
		"If-Range": "W/" + etag,
	})
	if weakETag.Code != http.StatusOK || weakETag.Body.String() != "0123456789" {
		t.Fatalf("If-Range weak ETag: want 200 full body, got %d %q", weakETag.Code, weakETag.Body.String())
	}

	matchDate := doSigned(t, srv, http.MethodGet, "/v1-bkt/b/next.txt", nil, ak, sk, map[string]string{
		"Range":    "bytes=4-7",
		"If-Range": lastMod,
	})
	if matchDate.Code != http.StatusPartialContent || matchDate.Body.String() != "4567" {
		t.Fatalf("If-Range matching Last-Modified: want 206 '4567', got %d %q", matchDate.Code, matchDate.Body.String())
	}
}

func TestSigV4StrictCanonicalizationHeaderCoverageDateFallbackAndSortedTrailers(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/sig-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}

	now := time.Now().UTC()

	// 1. Post-encoding query sort order: raw "a." (0x2E) < "a/" (0x2F), but encoded "a%2F" (0x25) < "a." (0x2E)!
	reqQuery := httptest.NewRequest(http.MethodGet, "http://drive-bucket.local/sig-bkt?a.=1&a%2F=2&list-type=2", nil)
	SignRequest(reqQuery, ak, sk, "us-east-1", "UNSIGNED-PAYLOAD", now)
	recQuery := httptest.NewRecorder()
	srv.ServeHTTP(recQuery, reqQuery)
	if recQuery.Code != http.StatusOK {
		t.Fatalf("post-encoding query sort failed: %d %s", recQuery.Code, recQuery.Body.String())
	}
	if got := buildCanonicalQuery(reqQuery.URL.Query()); !strings.HasPrefix(got, "a%2F=2&a.=1") {
		t.Fatalf("buildCanonicalQuery wrong order: got %q, want prefix 'a%%2F=2&a.=1'", got)
	}

	// 2. Path-segment RFC 3986 normalization (%7e -> ~, unescaped * -> %2A, lowercase %2b -> %2B)
	normCanon := buildCanonicalURI("/sig-bkt/tilde%7eitem/%2bplus/*star")
	if normCanon != "/sig-bkt/tilde~item/%2Bplus/%2Astar" {
		t.Fatalf("buildCanonicalURI = %q, want '/sig-bkt/tilde~item/%%2Bplus/%%2Astar'", normCanon)
	}
	reqNorm := httptest.NewRequest(http.MethodPut, "http://drive-bucket.local/sig-bkt/tilde%7eitem/%2bplus/*star", strings.NewReader("norm-ok"))
	SignRequest(reqNorm, ak, sk, "us-east-1", "UNSIGNED-PAYLOAD", now)
	recNorm := httptest.NewRecorder()
	srv.ServeHTTP(recNorm, reqNorm)
	if recNorm.Code != http.StatusOK {
		t.Fatalf("normalized URI PUT failed: %d %s", recNorm.Code, recNorm.Body.String())
	}

	// 3. Unsigned x-amz-* header injection onto header-signed request MUST be rejected!
	reqInject := httptest.NewRequest(http.MethodPut, "http://drive-bucket.local/sig-bkt/victim.txt", strings.NewReader("clean"))
	SignRequest(reqInject, ak, sk, "us-east-1", "UNSIGNED-PAYLOAD", now)
	reqInject.Header.Set("X-Amz-Meta-Injected", "evil-unsigned-metadata")
	recInject := httptest.NewRecorder()
	srv.ServeHTTP(recInject, reqInject)
	if recInject.Code != http.StatusForbidden {
		t.Fatalf("unsigned x-amz-meta-* header injection must fail with 403, got %d", recInject.Code)
	}

	// Unsigned x-amz-* header injection onto presigned URL MUST also be rejected!
	presigned, err := PresignURL("http://drive-bucket.local/sig-bkt/victim.txt", http.MethodPut, ak, sk, "us-east-1", 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	reqPreInject := httptest.NewRequest(http.MethodPut, presigned, strings.NewReader("clean"))
	reqPreInject.Header.Set("X-Amz-Meta-Injected", "evil-presign-meta")
	recPreInject := httptest.NewRecorder()
	srv.ServeHTTP(recPreInject, reqPreInject)
	if recPreInject.Code != http.StatusForbidden {
		t.Fatalf("unsigned x-amz-* header on presigned PUT must fail with 403, got %d", recPreInject.Code)
	}

	// 4. Standard HTTP Date header fallback (when X-Amz-Date is omitted)
	httpDate := now.UTC().Format(http.TimeFormat)
	amzDate := now.UTC().Format(amzDateFormat)
	dateStamp := amzDate[:8]
	scope := dateStamp + "/us-east-1/s3/aws4_request"
	reqDate := httptest.NewRequest(http.MethodGet, "http://drive-bucket.local/sig-bkt?list-type=2", nil)
	reqDate.Host = "drive-bucket.local"
	reqDate.Header.Set("Date", httpDate)
	reqDate.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signedHdrs := []string{"date", "host", "x-amz-content-sha256"}
	canonReq := buildCanonicalRequest(reqDate, signedHdrs, "UNSIGNED-PAYLOAD")
	sts := fmt.Sprintf("%s\n%s\n%s\n%s", sigV4Algorithm, amzDate, scope, sha256Hex([]byte(canonReq)))
	sKey := deriveSigningKey(sk, dateStamp, "us-east-1", "s3")
	sig := hex.EncodeToString(hmacSHA256(sKey, []byte(sts)))
	reqDate.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, ak, scope, strings.Join(signedHdrs, ";"), sig))
	recDate := httptest.NewRecorder()
	srv.ServeHTTP(recDate, reqDate)
	if recDate.Code != http.StatusOK {
		t.Fatalf("HTTP Date fallback auth failed: %d %s", recDate.Code, recDate.Body.String())
	}

	// 5. Multi-trailer AWS4-HMAC-SHA256-TRAILER arriving out of lexicographical order on the wire
	payload := []byte("multi-trailer-out-of-order-wire-test")
	crcVal := crc32B64(payload)
	shaVal := sha256B64(payload)
	seed := strings.Repeat("cd", 32)
	ctx := &StreamingSigContext{SigningKey: sKey, AmzDate: amzDate, Scope: scope, SeedSignature: seed}
	prev := seed
	signChunk := func(chunk []byte) string {
		h := emptySHA256Hex
		if len(chunk) > 0 {
			h = sha256Hex(chunk)
		}
		cSts := fmt.Sprintf("AWS4-HMAC-SHA256-PAYLOAD\n%s\n%s\n%s\n%s\n%s", amzDate, scope, prev, emptySHA256Hex, h)
		prev = hex.EncodeToString(hmacSHA256(sKey, []byte(cSts)))
		return prev
	}
	var wire bytes.Buffer
	fmt.Fprintf(&wire, "%x;chunk-signature=%s\r\n%s\r\n", len(payload), signChunk(payload), payload)
	fmt.Fprintf(&wire, "0;chunk-signature=%s\r\n", signChunk(nil))
	// Canonical trailer string MUST be sorted ("x-amz-checksum-crc32" before "x-amz-checksum-sha256"),
	// even when wire sends sha256 before crc32!
	sortedCanonical := fmt.Sprintf("x-amz-checksum-crc32:%s\nx-amz-checksum-sha256:%s\n", crcVal, shaVal)
	trSts := fmt.Sprintf("AWS4-HMAC-SHA256-TRAILER\n%s\n%s\n%s\n%s", amzDate, scope, prev, sha256Hex([]byte(sortedCanonical)))
	trSig := hex.EncodeToString(hmacSHA256(sKey, []byte(trSts)))
	fmt.Fprintf(&wire, "x-amz-checksum-sha256:%s\r\nx-amz-checksum-crc32:%s\r\nx-amz-trailer-signature:%s\r\n\r\n",
		shaVal, crcVal, trSig)

	opts := chunkedOptions{
		trailerNames:  []string{"x-amz-checksum-sha256", "x-amz-checksum-crc32"},
		decodedLen:    int64(len(payload)),
		signedTrailer: true,
	}
	cr, err := newAWSChunkedReader(bytes.NewReader(wire.Bytes()), ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	var decoded bytes.Buffer
	if _, err := decoded.ReadFrom(cr); err != nil {
		t.Fatalf("multi-trailer out-of-order wire stream rejected: %v", err)
	}
	if !bytes.Equal(decoded.Bytes(), payload) {
		t.Fatalf("decoded mismatch: %q", decoded.String())
	}
}

func TestS3ConcurrentEcosystemClientsAndLibcurlSigV4Interop(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	curlBin := "curl"
	if runtime.GOOS == "windows" {
		curlBin = "curl.exe"
	}
	if _, err := exec.LookPath(curlBin); err == nil {
		runCurl := func(args ...string) (string, error) {
			base := []string{
				"-sS",
				"--noproxy", "*",
				"--aws-sigv4", "aws:amz:us-east-1:s3",
				"--user", ak + ":" + sk,
			}
			cmd := exec.Command(curlBin, append(base, args...)...)
			out, cerr := cmd.CombinedOutput()
			return string(out), cerr
		}

		// 1. Create bucket via independent C libcurl SigV4 implementation
		if out, err := runCurl("-f", "-X", "PUT", ts.URL+"/curl-interop"); err != nil {
			t.Fatalf("libcurl CreateBucket failed: %v (%s)", err, out)
		}
		// 2. PutObject with x-amz-meta-* header signed by libcurl
		if out, err := runCurl("-f", "-X", "PUT",
			"-H", "Content-Type: text/plain",
			"-H", "x-amz-meta-client: libcurl-sigv4",
			"--data-binary", "hello-from-libcurl",
			ts.URL+"/curl-interop/folder/test%20file.txt"); err != nil {
			t.Fatalf("libcurl PutObject failed: %v (%s)", err, out)
		}
		// 3. GetObject & verify payload + user metadata via libcurl
		hdrAndBody, err := runCurl("-f", "-i", ts.URL+"/curl-interop/folder/test%20file.txt")
		if err != nil {
			t.Fatalf("libcurl GetObject failed: %v (%s)", err, hdrAndBody)
		}
		lowerResp := strings.ToLower(hdrAndBody)
		if !strings.Contains(lowerResp, "x-amz-meta-client: libcurl-sigv4") || !strings.HasSuffix(hdrAndBody, "hello-from-libcurl") {
			t.Fatalf("libcurl GetObject unexpected response:\n%s", hdrAndBody)
		}
		// 4. Query-param post-encoding sort order verified against libcurl ("a." vs "a%2F")
		if out, err := runCurl("-f", ts.URL+"/curl-interop?a.=1&a%2F=2&list-type=2"); err != nil {
			t.Fatalf("libcurl post-encoding query sort failed: %v (%s)", err, out)
		}
		// 5. GetBucketVersioning via libcurl
		verOut, err := runCurl("-f", ts.URL+"/curl-interop?versioning")
		if err != nil || !strings.Contains(verOut, "VersioningConfiguration") {
			t.Fatalf("libcurl GetBucketVersioning failed: %v (%s)", err, verOut)
		}
		// 6. Destructive subresource via libcurl returns 501 without deleting bucket or object
		statusOut, err := runCurl("-o", "NUL", "-w", "%{http_code}", "-X", "DELETE", ts.URL+"/curl-interop?lifecycle")
		if runtime.GOOS != "windows" {
			statusOut, err = runCurl("-o", "/dev/null", "-w", "%{http_code}", "-X", "DELETE", ts.URL+"/curl-interop?lifecycle")
		}
		if err != nil || strings.TrimSpace(statusOut) != "501" {
			t.Fatalf("libcurl DELETE ?lifecycle: want 501, got %q (err=%v)", statusOut, err)
		}
		bodyAfter, err := runCurl("-f", ts.URL+"/curl-interop/folder/test%20file.txt")
		if err != nil || bodyAfter != "hello-from-libcurl" {
			t.Fatalf("object lost after libcurl DELETE ?lifecycle: err=%v body=%q", err, bodyAfter)
		}
	}

	// 7. 24-goroutine concurrent S3 workload (multipart + UploadPartCopy + CopyObject + List v1/v2 + subresource probes)
	if rec := doSigned(t, srv, http.MethodPut, "/chaos-s3", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create chaos-s3: %d", rec.Code)
	}
	if rec := doSigned(t, srv, http.MethodPut, "/chaos-s3/seed.bin", []byte("SEED-0123456789-ABCDEF"), ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("seed chaos-s3: %d", rec.Code)
	}

	const workers = 24
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("worker-%02d/obj.bin", id)
			initRec := doSigned(t, srv, http.MethodPost, "/chaos-s3/"+key+"?uploads", nil, ak, sk, map[string]string{
				"X-Amz-Meta-Worker": fmt.Sprintf("w-%02d", id),
			})
			var initRes initiateMultipartUploadResult
			if err := xml.Unmarshal(initRec.Body.Bytes(), &initRes); err != nil || initRec.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d init: %d %v", id, initRec.Code, err)
				return
			}

			part1Data := []byte(fmt.Sprintf("P1-%02d-", id))
			p1 := doSigned(t, srv, http.MethodPut, fmt.Sprintf("/chaos-s3/%s?partNumber=1&uploadId=%s", key, initRes.UploadID), part1Data, ak, sk, nil)
			if p1.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d part1: %d", id, p1.Code)
				return
			}

			p2 := doSigned(t, srv, http.MethodPut, fmt.Sprintf("/chaos-s3/%s?partNumber=2&uploadId=%s", key, initRes.UploadID), nil, ak, sk, map[string]string{
				"X-Amz-Copy-Source":       "/chaos-s3/seed.bin",
				"X-Amz-Copy-Source-Range": "bytes=5-14",
			})
			var cpRes copyPartResult
			if err := xml.Unmarshal(p2.Body.Bytes(), &cpRes); err != nil || p2.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d part2 copy: %d %v", id, p2.Code, err)
				return
			}

			// Concurrent ListMultipartUploads + ListParts + negative subresource calls
			if lmu := doSigned(t, srv, http.MethodGet, "/chaos-s3?uploads", nil, ak, sk, nil); lmu.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d ListMultipartUploads: %d", id, lmu.Code)
				return
			}
			if lp := doSigned(t, srv, http.MethodGet, fmt.Sprintf("/chaos-s3/%s?uploadId=%s", key, initRes.UploadID), nil, ak, sk, nil); lp.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d ListParts: %d", id, lp.Code)
				return
			}
			if sub := doSigned(t, srv, http.MethodDelete, "/chaos-s3?lifecycle", nil, ak, sk, nil); sub.Code != http.StatusNotImplemented {
				errCh <- fmt.Errorf("w%d DELETE ?lifecycle: %d", id, sub.Code)
				return
			}

			compXML, _ := xml.Marshal(completeMultipartUploadRequest{
				Parts: []completedPart{
					{PartNumber: 1, ETag: p1.Header().Get("ETag")},
					{PartNumber: 2, ETag: cpRes.ETag},
				},
			})
			if comp := doSigned(t, srv, http.MethodPost, fmt.Sprintf("/chaos-s3/%s?uploadId=%s", key, initRes.UploadID), compXML, ak, sk, nil); comp.Code != http.StatusOK {
				errCh <- fmt.Errorf("w%d complete: %d %s", id, comp.Code, comp.Body.String())
				return
			}

			if subObj := doSigned(t, srv, http.MethodDelete, "/chaos-s3/"+key+"?tagging", nil, ak, sk, nil); subObj.Code != http.StatusNotImplemented {
				errCh <- fmt.Errorf("w%d DELETE obj?tagging: %d", id, subObj.Code)
				return
			}

			got := doSigned(t, srv, http.MethodGet, "/chaos-s3/"+key, nil, ak, sk, nil)
			want := fmt.Sprintf("P1-%02d-0123456789", id)
			if got.Code != http.StatusOK || got.Body.String() != want || rawMetaHeader(got.Header(), "worker") != fmt.Sprintf("w-%02d", id) {
				errCh <- fmt.Errorf("w%d get mismatch: code=%d body=%q meta=%q", id, got.Code, got.Body.String(), rawMetaHeader(got.Header(), "worker"))
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

