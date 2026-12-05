package s3

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

var (
	ErrContentSHA256Mismatch = errors.New("s3: X-Amz-Content-Sha256 digest mismatch")
	ErrBadDigest             = errors.New("s3: payload digest/checksum mismatch")
	ErrChunkSignatureInvalid = errors.New("s3: invalid aws-chunked signature")
	ErrIncompleteBody        = errors.New("s3: decoded body length does not match X-Amz-Decoded-Content-Length")
	ErrInvalidChecksumAlgo   = errors.New("s3: unsupported checksum algorithm")
)

const (
	emptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	payloadStreamingSigned          = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	payloadStreamingSignedTrailer   = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	payloadStreamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
)

// isSignedStreamingPayload reports whether the X-Amz-Content-Sha256 value requires per-chunk signatures.
func isSignedStreamingPayload(v string) bool {
	return v == payloadStreamingSigned || v == payloadStreamingSignedTrailer
}

// crc64NVMETable implements CRC-64/NVME (reflected poly 0x9a6c9329ac4bc9b5, init/xorout all-ones),
// the default flexible checksum of recent AWS SDKs. Go's crc64 applies the all-ones init/xorout.
var crc64NVMETable = crc64.MakeTable(0x9a6c9329ac4bc9b5)

// newChecksumHash returns a hasher for an AWS flexible checksum header name (x-amz-checksum-*).
func newChecksumHash(headerName string) (hash.Hash, bool) {
	switch strings.ToLower(strings.TrimSpace(headerName)) {
	case "x-amz-checksum-crc32":
		return crc32.NewIEEE(), true
	case "x-amz-checksum-crc32c":
		return crc32.New(crc32.MakeTable(crc32.Castagnoli)), true
	case "x-amz-checksum-crc64nvme":
		return crc64.New(crc64NVMETable), true
	case "x-amz-checksum-sha1":
		return sha1.New(), true
	case "x-amz-checksum-sha256":
		return sha256.New(), true
	}
	return nil, false
}

var checksumHeaderNames = []string{
	"x-amz-checksum-crc32", "x-amz-checksum-crc32c", "x-amz-checksum-crc64nvme",
	"x-amz-checksum-sha1", "x-amz-checksum-sha256",
}

// chunkedOptions carries request headers that govern aws-chunked decoding and verification.
type chunkedOptions struct {
	trailerNames  []string // lowercased x-amz-trailer entries, e.g. "x-amz-checksum-crc32"
	decodedLen    int64    // X-Amz-Decoded-Content-Length, or -1 when absent
	signedTrailer bool     // STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER: trailer carries x-amz-trailer-signature
}

func chunkedOptionsFromHeaders(h http.Header) (chunkedOptions, error) {
	opts := chunkedOptions{decodedLen: -1}
	opts.signedTrailer = h.Get("X-Amz-Content-Sha256") == payloadStreamingSignedTrailer
	for _, t := range strings.Split(h.Get("X-Amz-Trailer"), ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			opts.trailerNames = append(opts.trailerNames, t)
		}
	}
	if v := strings.TrimSpace(h.Get("X-Amz-Decoded-Content-Length")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return opts, ErrIncompleteBody
		}
		opts.decodedLen = n
	}
	return opts, nil
}

// awsChunkedReader strips aws-chunked framing (STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER] and
// STREAMING-UNSIGNED-PAYLOAD-TRAILER). When sigCtx is set every chunk signature (including the final
// zero-length chunk) and the trailer signature are verified. Announced trailer checksums and
// X-Amz-Decoded-Content-Length are verified before EOF is reported, so a tampered or truncated body
// surfaces as a read error and is never committed.
type awsChunkedReader struct {
	br        *bufio.Reader
	sigCtx    *StreamingSigContext
	opts      chunkedOptions
	checksums map[string]hash.Hash
	prevSig   string
	chunkBuf  []byte
	chunkPos  int
	decoded   int64
	done      bool
}

func newAWSChunkedReader(r io.Reader, sigCtx *StreamingSigContext, opts chunkedOptions) (io.Reader, error) {
	c := &awsChunkedReader{
		br:     bufio.NewReaderSize(r, 64*1024),
		sigCtx: sigCtx,
		opts:   opts,
	}
	if sigCtx != nil {
		c.prevSig = sigCtx.SeedSignature
	}
	for _, name := range opts.trailerNames {
		h, ok := newChecksumHash(name)
		if !ok {
			return nil, fmt.Errorf("%w: trailer %q", ErrInvalidChecksumAlgo, name)
		}
		if c.checksums == nil {
			c.checksums = make(map[string]hash.Hash)
		}
		c.checksums[name] = h
	}
	return c, nil
}

func (c *awsChunkedReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	for c.chunkPos >= len(c.chunkBuf) {
		line, err := c.br.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		// Header format: "<hex-size>[;chunk-signature=<sig>]"
		sizeHex, rest, hasExt := strings.Cut(line, ";")
		sz, err := strconv.ParseInt(strings.TrimSpace(sizeHex), 16, 64)
		if err != nil || sz < 0 || sz > 64*1024*1024 {
			return 0, fmt.Errorf("s3: invalid aws-chunked size %q", sizeHex)
		}
		var chunkSig string
		if hasExt {
			for _, param := range strings.Split(rest, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "chunk-signature") {
					chunkSig = strings.ToLower(strings.TrimSpace(v))
				}
			}
		}

		if sz == 0 {
			if c.sigCtx != nil {
				if chunkSig == "" || !c.verifyChunkSig(nil, chunkSig) {
					return 0, ErrChunkSignatureInvalid
				}
			}
			if err := c.finish(); err != nil {
				return 0, err
			}
			c.done = true
			return 0, io.EOF
		}

		buf := make([]byte, int(sz))
		if _, err := io.ReadFull(c.br, buf); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		// Consume mandatory CRLF after chunk body
		if _, err := c.br.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}

		if c.sigCtx != nil {
			if chunkSig == "" || !c.verifyChunkSig(buf, chunkSig) {
				return 0, ErrChunkSignatureInvalid
			}
		}
		c.decoded += sz
		if c.opts.decodedLen >= 0 && c.decoded > c.opts.decodedLen {
			return 0, ErrIncompleteBody
		}
		for _, h := range c.checksums {
			_, _ = h.Write(buf)
		}
		c.chunkBuf = buf
		c.chunkPos = 0
	}

	n := copy(p, c.chunkBuf[c.chunkPos:])
	c.chunkPos += n
	return n, nil
}

// finish parses trailing headers after the zero-length chunk and verifies the trailer signature,
// announced checksums, and the decoded length.
func (c *awsChunkedReader) finish() error {
	values := make(map[string]string)
	var trailerSig string
	for {
		tr, terr := c.br.ReadString('\n')
		line := strings.TrimRight(tr, "\r\n")
		if line != "" {
			name, val, ok := strings.Cut(line, ":")
			if ok {
				name = strings.ToLower(strings.TrimSpace(name))
				val = strings.Join(strings.Fields(strings.TrimSpace(val)), " ")
				if name == "x-amz-trailer-signature" {
					trailerSig = strings.ToLower(val)
				} else {
					values[name] = val
				}
			}
		}
		if terr != nil || line == "" {
			break
		}
	}

	if c.opts.signedTrailer && c.sigCtx != nil {
		names := make([]string, 0, len(values))
		for name := range values {
			names = append(names, name)
		}
		sort.Strings(names)
		var canonical strings.Builder
		for _, name := range names {
			canonical.WriteString(name)
			canonical.WriteByte(':')
			canonical.WriteString(values[name])
			canonical.WriteByte('\n')
		}
		sts := fmt.Sprintf("AWS4-HMAC-SHA256-TRAILER\n%s\n%s\n%s\n%s",
			c.sigCtx.AmzDate, c.sigCtx.Scope, c.prevSig, sha256Hex([]byte(canonical.String())))
		expected := hex.EncodeToString(hmacSHA256(c.sigCtx.SigningKey, []byte(sts)))
		if trailerSig == "" || subtle.ConstantTimeCompare([]byte(trailerSig), []byte(expected)) != 1 {
			return ErrChunkSignatureInvalid
		}
	}

	for name := range values {
		if len(c.checksums) > 0 {
			if _, ok := c.checksums[name]; !ok {
				return fmt.Errorf("%w: unexpected trailer %s", ErrInvalidChecksumAlgo, name)
			}
		}
	}

	for name, h := range c.checksums {
		want, ok := values[name]
		if !ok {
			return fmt.Errorf("%w: announced trailer %s missing", ErrBadDigest, name)
		}
		got := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return fmt.Errorf("%w: %s", ErrBadDigest, name)
		}
	}

	if c.opts.decodedLen >= 0 && c.decoded != c.opts.decodedLen {
		return ErrIncompleteBody
	}
	return nil
}

func (c *awsChunkedReader) verifyChunkSig(chunk []byte, provided string) bool {
	chunkHash := emptySHA256Hex
	if len(chunk) > 0 {
		chunkHash = sha256Hex(chunk)
	}
	sts := fmt.Sprintf("AWS4-HMAC-SHA256-PAYLOAD\n%s\n%s\n%s\n%s\n%s",
		c.sigCtx.AmzDate,
		c.sigCtx.Scope,
		c.prevSig,
		emptySHA256Hex,
		chunkHash,
	)
	expected := hex.EncodeToString(hmacSHA256(c.sigCtx.SigningKey, []byte(sts)))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		return false
	}
	c.prevSig = expected
	return true
}

// payloadDigestReader verifies X-Amz-Content-Sha256, Content-MD5, and any x-amz-checksum-* header
// upon reaching EOF, so a mismatching body is reported as a read error and never committed.
type payloadDigestReader struct {
	r          io.Reader
	sha256Want string
	sha256Hash hash.Hash
	md5Want    []byte
	md5Hash    hash.Hash
	ckName     string
	ckWant     string
	ckHash     hash.Hash
	verified   bool
}

func wrapPayloadVerifiers(r io.Reader, h http.Header) (io.Reader, error) {
	var shaWant string
	amzSHA256 := strings.TrimSpace(h.Get("X-Amz-Content-Sha256"))
	if amzSHA256 != "" &&
		amzSHA256 != "UNSIGNED-PAYLOAD" &&
		!strings.HasPrefix(amzSHA256, "STREAMING-") {
		if len(amzSHA256) != 64 {
			return nil, ErrContentSHA256Mismatch
		}
		if _, err := hex.DecodeString(amzSHA256); err != nil {
			return nil, ErrContentSHA256Mismatch
		}
		shaWant = strings.ToLower(amzSHA256)
	}

	var md5Bytes []byte
	if contentMD5 := strings.TrimSpace(h.Get("Content-MD5")); contentMD5 != "" {
		decoded, err := base64.StdEncoding.DecodeString(contentMD5)
		if err != nil || len(decoded) != md5.Size {
			return nil, ErrBadDigest
		}
		md5Bytes = decoded
	}

	pr := &payloadDigestReader{r: r, sha256Want: shaWant, md5Want: md5Bytes}
	for _, name := range checksumHeaderNames {
		if v := strings.TrimSpace(h.Get(name)); v != "" {
			ch, _ := newChecksumHash(name)
			pr.ckName, pr.ckWant, pr.ckHash = name, v, ch
			break
		}
	}

	if shaWant == "" && len(md5Bytes) == 0 && pr.ckHash == nil {
		return r, nil
	}
	if shaWant != "" {
		pr.sha256Hash = sha256.New()
	}
	if len(md5Bytes) > 0 {
		pr.md5Hash = md5.New()
	}
	return pr, nil
}

func (p *payloadDigestReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		if p.sha256Hash != nil {
			_, _ = p.sha256Hash.Write(buf[:n])
		}
		if p.md5Hash != nil {
			_, _ = p.md5Hash.Write(buf[:n])
		}
		if p.ckHash != nil {
			_, _ = p.ckHash.Write(buf[:n])
		}
	}
	if errors.Is(err, io.EOF) && !p.verified {
		p.verified = true
		if p.sha256Hash != nil {
			got := hex.EncodeToString(p.sha256Hash.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(got), []byte(p.sha256Want)) != 1 {
				return n, ErrContentSHA256Mismatch
			}
		}
		if p.md5Hash != nil {
			got := p.md5Hash.Sum(nil)
			if subtle.ConstantTimeCompare(got, p.md5Want) != 1 {
				return n, ErrBadDigest
			}
		}
		if p.ckHash != nil {
			got := base64.StdEncoding.EncodeToString(p.ckHash.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(got), []byte(p.ckWant)) != 1 {
				return n, fmt.Errorf("%w: %s", ErrBadDigest, p.ckName)
			}
		}
	}
	return n, err
}
