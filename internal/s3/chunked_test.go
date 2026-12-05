package s3

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func crc32B64(b []byte) string {
	sum := crc32.ChecksumIEEE(b)
	return base64.StdEncoding.EncodeToString([]byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)})
}

// buildSignedTrailerBody produces a STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER body per the AWS
// SigV4 streaming-trailer specification, returning the body and the seed context used to sign it.
func buildSignedTrailerBody(t *testing.T, chunks [][]byte, trailerName, trailerValue string) ([]byte, *StreamingSigContext) {
	t.Helper()
	date := time.Now().UTC()
	amzDate := date.Format(amzDateFormat)
	scope := date.Format("20060102") + "/us-east-1/s3/aws4_request"
	key := deriveSigningKey("test-secret-key-1234567890", date.Format("20060102"), "us-east-1", "s3")
	seed := strings.Repeat("ab", 32)
	ctx := &StreamingSigContext{SigningKey: key, AmzDate: amzDate, Scope: scope, SeedSignature: seed}

	prev := seed
	sign := func(chunk []byte) string {
		h := emptySHA256Hex
		if len(chunk) > 0 {
			h = sha256Hex(chunk)
		}
		sts := fmt.Sprintf("AWS4-HMAC-SHA256-PAYLOAD\n%s\n%s\n%s\n%s\n%s", amzDate, scope, prev, emptySHA256Hex, h)
		prev = hex.EncodeToString(hmacSHA256(key, []byte(sts)))
		return prev
	}
	var body bytes.Buffer
	for _, c := range chunks {
		fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n", len(c), sign(c))
		body.Write(c)
		body.WriteString("\r\n")
	}
	fmt.Fprintf(&body, "0;chunk-signature=%s\r\n", sign(nil))
	canonical := trailerName + ":" + trailerValue + "\n"
	sts := fmt.Sprintf("AWS4-HMAC-SHA256-TRAILER\n%s\n%s\n%s\n%s", amzDate, scope, prev, sha256Hex([]byte(canonical)))
	trailerSig := hex.EncodeToString(hmacSHA256(key, []byte(sts)))
	fmt.Fprintf(&body, "%s:%s\r\nx-amz-trailer-signature:%s\r\n\r\n", trailerName, trailerValue, trailerSig)
	return body.Bytes(), ctx
}

func TestSignedStreamingTrailerVerification(t *testing.T) {
	payload := []byte("signed-streaming-trailer-payload-0123456789")
	chunks := [][]byte{payload[:20], payload[20:]}
	opts := chunkedOptions{trailerNames: []string{"x-amz-checksum-crc32"}, decodedLen: int64(len(payload)), signedTrailer: true}

	body, ctx := buildSignedTrailerBody(t, chunks, "x-amz-checksum-crc32", crc32B64(payload))
	r, err := newAWSChunkedReader(bytes.NewReader(body), ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("valid signed trailer rejected: err=%v got=%q", err, got)
	}

	// Tampered trailer value (signature computed over a different checksum) must be rejected.
	tampered := bytes.Replace(body, []byte(crc32B64(payload)), []byte("AAAAAA=="), 1)
	r, _ = newAWSChunkedReader(bytes.NewReader(tampered), ctx, opts)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrChunkSignatureInvalid) {
		t.Fatalf("tampered trailer: want ErrChunkSignatureInvalid, got %v", err)
	}

	// Correctly signed but wrong checksum must be rejected as BadDigest.
	badSum, ctx2 := buildSignedTrailerBody(t, chunks, "x-amz-checksum-crc32", "AAAAAA==")
	r, _ = newAWSChunkedReader(bytes.NewReader(badSum), ctx2, opts)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrBadDigest) {
		t.Fatalf("wrong checksum: want ErrBadDigest, got %v", err)
	}

	// Final zero-length chunk without signature must be rejected in signed mode.
	noFinalSig := bytes.Replace(body, []byte("\r\n0;chunk-signature="), []byte("\r\n0;x-ignored="), 1)
	r, _ = newAWSChunkedReader(bytes.NewReader(noFinalSig), ctx, opts)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrChunkSignatureInvalid) {
		t.Fatalf("missing final chunk signature: want ErrChunkSignatureInvalid, got %v", err)
	}
}

func TestUnsignedTrailerChecksumAndDecodedLength(t *testing.T) {
	payload := []byte("hello unsigned trailer")
	mk := func(sum string) []byte {
		return []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\nx-amz-checksum-crc32:%s\r\n\r\n", len(payload), payload, sum))
	}
	opts := chunkedOptions{trailerNames: []string{"x-amz-checksum-crc32"}, decodedLen: int64(len(payload))}

	r, _ := newAWSChunkedReader(bytes.NewReader(mk(crc32B64(payload))), nil, opts)
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("valid unsigned trailer rejected: %v", err)
	}
	r, _ = newAWSChunkedReader(bytes.NewReader(mk("AAAAAA==")), nil, opts)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrBadDigest) {
		t.Fatalf("bad crc32 trailer: want ErrBadDigest, got %v", err)
	}
	short := opts
	short.decodedLen = int64(len(payload)) + 5
	r, _ = newAWSChunkedReader(bytes.NewReader(mk(crc32B64(payload))), nil, short)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrIncompleteBody) {
		t.Fatalf("decoded length mismatch: want ErrIncompleteBody, got %v", err)
	}
	if _, err := newAWSChunkedReader(bytes.NewReader(nil), nil, chunkedOptions{trailerNames: []string{"x-amz-checksum-md4"}, decodedLen: -1}); !errors.Is(err, ErrInvalidChecksumAlgo) {
		t.Fatalf("unknown trailer algorithm: want ErrInvalidChecksumAlgo, got %v", err)
	}
}

// CRC-64/NVME catalogue check value for "123456789" is 0xae8b14860a799888.
func TestCRC64NVMEKnownAnswer(t *testing.T) {
	if got := crc64.Checksum([]byte("123456789"), crc64NVMETable); got != 0xae8b14860a799888 {
		t.Fatalf("CRC-64/NVME check value = %#x, want 0xae8b14860a799888", got)
	}
}

func TestPlainPutChecksumHeaderVerified(t *testing.T) {
	srv, ak, sk := newTestS3Server(t)
	if rec := doSigned(t, srv, http.MethodPut, "/ck-bkt", nil, ak, sk, nil); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d", rec.Code)
	}
	body := []byte("checksum-header-body")
	ok := doSigned(t, srv, http.MethodPut, "/ck-bkt/good.txt", body, ak, sk, map[string]string{"x-amz-checksum-crc32": crc32B64(body)})
	if ok.Code != http.StatusOK {
		t.Fatalf("valid x-amz-checksum-crc32 rejected: %d %s", ok.Code, ok.Body.String())
	}
	bad := doSigned(t, srv, http.MethodPut, "/ck-bkt/bad.txt", body, ak, sk, map[string]string{"x-amz-checksum-crc32": "AAAAAA=="})
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "BadDigest") {
		t.Fatalf("bad x-amz-checksum-crc32: want 400 BadDigest, got %d %s", bad.Code, bad.Body.String())
	}
	if miss := doSigned(t, srv, http.MethodHead, "/ck-bkt/bad.txt", nil, ak, sk, nil); miss.Code != http.StatusNotFound {
		t.Fatalf("object with bad checksum must not be committed, HEAD=%d", miss.Code)
	}
}
