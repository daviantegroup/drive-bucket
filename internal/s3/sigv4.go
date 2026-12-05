package s3

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	amzDateFormat  = "20060102T150405Z"
	maxClockSkew   = 15 * time.Minute

	RoleReadOnly  = "readonly"
	RoleReadWrite = "readwrite"
	RoleAdmin     = "admin"
)

var (
	ErrMissingAuth     = errors.New("sigv4: missing authorization header")
	ErrInvalidAuth     = errors.New("sigv4: malformed authorization header")
	ErrAccessDenied    = errors.New("sigv4: invalid credentials or signature")
	ErrRequestTimeSkew = errors.New("sigv4: request timestamp outside allowed skew")
)

// Credential represents an S3 access key pair with optional bucket scoping and role enforcement.
type Credential struct {
	Name      string   `json:"name"`
	AccessKey string   `json:"access_key"`
	SecretKey string   `json:"secret_key,omitempty"`
	Role      string   `json:"role"`              // "readonly", "readwrite", "admin"
	Buckets   []string `json:"buckets,omitempty"` // empty or ["*"] = all buckets
	Managed   bool     `json:"managed,omitempty"` // true for keys created dynamically via UI
}

// CanAdmin reports whether the credential can create/delete buckets.
func (c Credential) CanAdmin() bool {
	return strings.EqualFold(c.Role, RoleAdmin)
}

// AllowsBucket reports whether the credential is permitted to access bucket.
func (c Credential) AllowsBucket(bucket string) bool {
	if len(c.Buckets) == 0 {
		return true
	}
	for _, b := range c.Buckets {
		if b == "*" || b == bucket {
			return true
		}
	}
	return false
}

// CanRead reports whether the credential can read/list objects in bucket.
func (c Credential) CanRead(bucket string) bool {
	return c.AllowsBucket(bucket)
}

// CanWrite reports whether the credential can put/copy/delete objects in bucket.
func (c Credential) CanWrite(bucket string) bool {
	if strings.EqualFold(c.Role, RoleReadOnly) {
		return false
	}
	return c.AllowsBucket(bucket)
}

// StreamingSigContext holds verified SigV4 seed parameters for validating aws-chunked chunk signatures.
type StreamingSigContext struct {
	SigningKey    []byte
	AmzDate       string
	Scope         string
	SeedSignature string
}

// Authenticator verifies AWS Signature Version 4 requests using constant-time comparisons
// across the primary admin credential and any scoped S3 credentials.
type Authenticator struct {
	mu         sync.RWMutex
	primary    Credential
	internalRO Credential
	creds      []Credential
	region     string
	nowFunc    func() time.Time
}

// NewAuthenticator creates an AWS SigV4 verifier with a primary admin key pair and an internal
// read-only key pair used to sign Web Console presigned GET URLs.
//
// The read-only pair is derived deterministically from the root secret with HKDF-SHA256, so:
//   - presigned links keep working across daemon restarts and upgrades (up to their 7-day expiry);
//   - rotating the root S3 secret revokes every outstanding presigned link;
//   - the root admin key never appears in, or signs, any shareable URL;
//   - the derivation is one-way: a leaked link reveals neither the root secret nor the RO secret.
func NewAuthenticator(accessKey, secretKey, region string) *Authenticator {
	primary := Credential{
		Name:      "Root Admin Key",
		AccessKey: accessKey,
		SecretKey: secretKey,
		Role:      RoleAdmin,
		Buckets:   []string{"*"},
	}
	return &Authenticator{
		primary:    primary,
		internalRO: derivePresignReadOnlyCredential(accessKey, secretKey),
		creds:      []Credential{primary},
		region:     region,
		nowFunc:    func() time.Time { return time.Now().UTC() },
	}
}

const presignKDFInfo = "drive-bucket/presign-readonly/v1"

func derivePresignReadOnlyCredential(rootAccessKey, rootSecretKey string) Credential {
	okm, err := hkdf.Key(sha256.New, []byte(rootSecretKey), []byte(rootAccessKey), presignKDFInfo, 36)
	if err != nil || rootSecretKey == "" {
		// Fallback (empty root secret / KDF failure): random per-process key, links do not survive restarts.
		okm = make([]byte, 36)
		_, _ = rand.Read(okm)
	}
	return Credential{
		Name:      "Internal Presign ReadOnly",
		AccessKey: "dbkt_ro_" + hex.EncodeToString(okm[:12]),
		SecretKey: hex.EncodeToString(okm[12:36]),
		Role:      RoleReadOnly,
		Buckets:   []string{"*"},
	}
}

// PresignReadOnlyCredentials returns the derived read-only key pair used to sign download links
// so presigned URLs never expose or use the root admin key.
func (a *Authenticator) PresignReadOnlyCredentials() (accessKey, secretKey string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.internalRO.AccessKey, a.internalRO.SecretKey
}

// SetScopedCredentials replaces all non-primary credentials with extra.
func (a *Authenticator) SetScopedCredentials(extra []Credential) {
	a.mu.Lock()
	defer a.mu.Unlock()
	list := make([]Credential, 0, 1+len(extra))
	list = append(list, a.primary)
	for _, c := range extra {
		if c.AccessKey == "" || c.SecretKey == "" || c.AccessKey == a.primary.AccessKey || c.AccessKey == a.internalRO.AccessKey {
			continue
		}
		if c.Role == "" {
			c.Role = RoleReadOnly
		}
		list = append(list, c)
	}
	a.creds = list
}

// ReplaceManagedCredentials replaces dynamically managed credentials (e.g. after catalog restore)
// while preserving the primary key and any static config-defined credentials.
func (a *Authenticator) ReplaceManagedCredentials(managed []Credential) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var next []Credential
	for _, c := range a.creds {
		if !c.Managed {
			next = append(next, c)
		}
	}
	seen := make(map[string]bool, len(next))
	for _, c := range next {
		seen[c.AccessKey] = true
	}
	seen[a.internalRO.AccessKey] = true
	for _, c := range managed {
		if c.AccessKey == "" || c.SecretKey == "" || seen[c.AccessKey] {
			continue
		}
		c.Managed = true
		if c.Role == "" {
			c.Role = RoleReadOnly
		}
		seen[c.AccessKey] = true
		next = append(next, c)
	}
	a.creds = next
}

// AddCredential adds a scoped S3 credential (rejecting duplicate access keys).
func (a *Authenticator) AddCredential(c Credential) error {
	if len(c.AccessKey) < 8 || len(c.SecretKey) < 16 {
		return errors.New("access_key (>=8 chars) and secret_key (>=16 chars) are required")
	}
	role := strings.ToLower(strings.TrimSpace(c.Role))
	if role != RoleReadOnly && role != RoleReadWrite && role != RoleAdmin {
		return fmt.Errorf("invalid role %q (want readonly, readwrite, or admin)", c.Role)
	}
	c.Role = role

	a.mu.Lock()
	defer a.mu.Unlock()
	if c.AccessKey == a.internalRO.AccessKey {
		return errors.New("access_key already exists")
	}
	for _, existing := range a.creds {
		if existing.AccessKey == c.AccessKey {
			return errors.New("access_key already exists")
		}
	}
	a.creds = append(a.creds, c)
	return nil
}

// RemoveCredential removes a managed scoped credential by access key.
// The primary root credential cannot be removed at runtime.
func (a *Authenticator) RemoveCredential(accessKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if accessKey == a.primary.AccessKey {
		return errors.New("cannot remove primary root S3 credential")
	}
	for i, c := range a.creds {
		if c.AccessKey == accessKey {
			if !c.Managed {
				return errors.New("cannot remove static config credential at runtime")
			}
			a.creds = append(a.creds[:i], a.creds[i+1:]...)
			return nil
		}
	}
	return errors.New("credential not found")
}

// ListCredentials returns all configured credentials with SecretKey redacted.
func (a *Authenticator) ListCredentials() []Credential {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]Credential, 0, len(a.creds))
	for _, c := range a.creds {
		cp := c
		cp.SecretKey = ""
		if len(c.Buckets) > 0 {
			cp.Buckets = append([]string(nil), c.Buckets...)
		}
		out = append(out, cp)
	}
	return out
}

// ManagedCredentials returns a full copy (including SecretKey) of dynamically managed keys for encrypted persistence.
func (a *Authenticator) ManagedCredentials() []Credential {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []Credential
	for _, c := range a.creds {
		if c.Managed {
			cp := c
			if len(c.Buckets) > 0 {
				cp.Buckets = append([]string(nil), c.Buckets...)
			}
			out = append(out, cp)
		}
	}
	return out
}

func (a *Authenticator) lookup(accessKey string) (Credential, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.internalRO.AccessKey != "" && subtle.ConstantTimeCompare([]byte(accessKey), []byte(a.internalRO.AccessKey)) == 1 {
		return a.internalRO, true
	}
	for _, c := range a.creds {
		if subtle.ConstantTimeCompare([]byte(accessKey), []byte(c.AccessKey)) == 1 {
			return c, true
		}
	}
	return Credential{}, false
}

// Verify checks either AWS4-HMAC-SHA256 Authorization header or query-string presigned URL on r.
func (a *Authenticator) Verify(r *http.Request) error {
	_, err := a.Authenticate(r)
	return err
}

// Authenticate verifies SigV4 authentication and returns the matched Credential principal.
func (a *Authenticator) Authenticate(r *http.Request) (Credential, error) {
	cred, _, err := a.AuthenticateWithStream(r)
	return cred, err
}

// AuthenticateWithStream verifies SigV4 authentication and also returns StreamingSigContext
// when STREAMING-AWS4-HMAC-SHA256-PAYLOAD is negotiated so chunk signatures can be verified.
func (a *Authenticator) AuthenticateWithStream(r *http.Request) (Credential, *StreamingSigContext, error) {
	if r.URL.Query().Get("X-Amz-Signature") != "" {
		cred, err := a.verifyPresigned(r)
		return cred, nil, err
	}
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return Credential{}, nil, ErrMissingAuth
	}
	if !strings.HasPrefix(authHeader, sigV4Algorithm+" ") {
		return Credential{}, nil, ErrInvalidAuth
	}

	params, ok := parseAuthParams(strings.TrimPrefix(authHeader, sigV4Algorithm+" "))
	if !ok {
		return Credential{}, nil, ErrInvalidAuth
	}
	credParts := strings.Split(params["Credential"], "/")
	if len(credParts) != 5 || credParts[3] != "s3" || credParts[4] != "aws4_request" {
		return Credential{}, nil, ErrInvalidAuth
	}

	accessKey, dateStamp, region := credParts[0], credParts[1], credParts[2]
	if a.region != "" && region != a.region {
		return Credential{}, nil, ErrAccessDenied
	}
	signedHeaders := strings.Split(params["SignedHeaders"], ";")
	providedSig := params["Signature"]
	if len(signedHeaders) == 0 || providedSig == "" {
		return Credential{}, nil, ErrInvalidAuth
	}
	signedSet, ok := validateSignedHeaders(r, signedHeaders)
	if !ok {
		return Credential{}, nil, ErrAccessDenied
	}

	cred, ok := a.lookup(accessKey)
	if !ok {
		return Credential{}, nil, ErrAccessDenied
	}

	var reqTime time.Time
	var stsTimestamp string
	if amzDate := strings.TrimSpace(r.Header.Get("X-Amz-Date")); amzDate != "" {
		var err error
		reqTime, err = time.Parse(amzDateFormat, amzDate)
		if err != nil {
			return Credential{}, nil, ErrInvalidAuth
		}
		stsTimestamp = amzDate
	} else if dateHdr := strings.TrimSpace(r.Header.Get("Date")); dateHdr != "" {
		if !signedSet["date"] {
			return Credential{}, nil, ErrAccessDenied
		}
		t, err := http.ParseTime(dateHdr)
		if err != nil {
			t, err = time.Parse(amzDateFormat, dateHdr)
			if err != nil {
				return Credential{}, nil, ErrInvalidAuth
			}
		}
		reqTime = t.UTC()
		stsTimestamp = reqTime.Format(amzDateFormat)
	} else {
		return Credential{}, nil, ErrInvalidAuth
	}

	skew := a.nowFunc().Sub(reqTime)
	if skew < 0 {
		skew = -skew
	}
	if skew > maxClockSkew {
		return Credential{}, nil, ErrRequestTimeSkew
	}
	if !strings.HasPrefix(stsTimestamp, dateStamp) {
		return Credential{}, nil, ErrInvalidAuth
	}

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	canonicalReq := buildCanonicalRequest(r, signedHeaders, payloadHash)
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s",
		sigV4Algorithm,
		stsTimestamp,
		scope,
		sha256Hex([]byte(canonicalReq)),
	)

	signingKey := deriveSigningKey(cred.SecretKey, dateStamp, region, "s3")
	expectedSig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	if subtle.ConstantTimeCompare([]byte(strings.ToLower(providedSig)), []byte(expectedSig)) != 1 {
		return Credential{}, nil, ErrAccessDenied
	}

	var streamCtx *StreamingSigContext
	if isSignedStreamingPayload(payloadHash) {
		streamCtx = &StreamingSigContext{
			SigningKey:    signingKey,
			AmzDate:       stsTimestamp,
			Scope:         scope,
			SeedSignature: expectedSig,
		}
	}
	return cred, streamCtx, nil
}

func (a *Authenticator) verifyPresigned(r *http.Request) (Credential, error) {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != sigV4Algorithm {
		return Credential{}, ErrInvalidAuth
	}
	credParts := strings.Split(q.Get("X-Amz-Credential"), "/")
	if len(credParts) != 5 || credParts[3] != "s3" || credParts[4] != "aws4_request" {
		return Credential{}, ErrInvalidAuth
	}
	accessKey, dateStamp, region := credParts[0], credParts[1], credParts[2]
	if a.region != "" && region != a.region {
		return Credential{}, ErrAccessDenied
	}
	cred, ok := a.lookup(accessKey)
	if !ok {
		return Credential{}, ErrAccessDenied
	}

	amzDate := q.Get("X-Amz-Date")
	reqTime, err := time.Parse(amzDateFormat, amzDate)
	if err != nil || !strings.HasPrefix(amzDate, dateStamp) {
		return Credential{}, ErrInvalidAuth
	}
	expSec, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if err != nil || expSec < 1 || expSec > 604800 {
		return Credential{}, ErrInvalidAuth
	}
	now := a.nowFunc()
	if now.After(reqTime.Add(time.Duration(expSec)*time.Second)) || reqTime.After(now.Add(maxClockSkew)) {
		return Credential{}, ErrRequestTimeSkew
	}

	signedHeaders := strings.Split(q.Get("X-Amz-SignedHeaders"), ";")
	providedSig := q.Get("X-Amz-Signature")
	if len(signedHeaders) == 0 || providedSig == "" {
		return Credential{}, ErrInvalidAuth
	}
	if _, ok := validateSignedHeaders(r, signedHeaders); !ok {
		return Credential{}, ErrAccessDenied
	}

	// Build canonical query excluding X-Amz-Signature
	qWithoutSig := make(url.Values, len(q))
	for k, v := range q {
		if k == "X-Amz-Signature" {
			continue
		}
		qWithoutSig[k] = v
	}

	reqCopy := r.Clone(r.Context())
	reqCopy.URL.RawQuery = qWithoutSig.Encode()
	canonicalReq := buildCanonicalRequest(reqCopy, signedHeaders, "UNSIGNED-PAYLOAD")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s",
		sigV4Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	)
	signingKey := deriveSigningKey(cred.SecretKey, dateStamp, region, "s3")
	expectedSig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	if subtle.ConstantTimeCompare([]byte(strings.ToLower(providedSig)), []byte(expectedSig)) != 1 {
		return Credential{}, ErrAccessDenied
	}
	return cred, nil
}

// PresignURL generates a query-string AWS SigV4 presigned URL valid for expires (max 7 days).
func PresignURL(rawURL, method, accessKey, secretKey, region string, expires time.Duration, now time.Time) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	expSec := int64(expires.Seconds())
	if expSec < 1 || expSec > 604800 {
		return "", errors.New("sigv4: presign expiry must be between 1s and 7d")
	}
	amzDate := now.UTC().Format(amzDateFormat)
	dateStamp := amzDate[:8]
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)

	q := u.Query()
	q.Set("X-Amz-Algorithm", sigV4Algorithm)
	q.Set("X-Amz-Credential", accessKey+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.FormatInt(expSec, 10))
	q.Set("X-Amz-SignedHeaders", "host")
	u.RawQuery = q.Encode()

	req, err := http.NewRequest(method, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Host = u.Host
	canonicalReq := buildCanonicalRequest(req, []string{"host"}, "UNSIGNED-PAYLOAD")
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s",
		sigV4Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	)
	signingKey := deriveSigningKey(secretKey, dateStamp, region, "s3")
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	q.Set("X-Amz-Signature", sig)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SignRequest signs an outbound http.Request with AWS SigV4 (used by tests & CLI probes).
func SignRequest(r *http.Request, accessKey, secretKey, region string, payloadHash string, now time.Time) {
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}
	amzDate := now.UTC().Format(amzDateFormat)
	dateStamp := amzDate[:8]

	r.Header.Set("X-Amz-Date", amzDate)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if r.Host == "" {
		r.Host = r.URL.Host
	}

	headerSet := map[string]bool{
		"host":                 true,
		"x-amz-content-sha256": true,
		"x-amz-date":           true,
	}
	for k := range r.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-md5" {
			headerSet[lk] = true
		}
	}
	signedHeaders := make([]string, 0, len(headerSet))
	for k := range headerSet {
		signedHeaders = append(signedHeaders, k)
	}
	sort.Strings(signedHeaders)
	canonicalReq := buildCanonicalRequest(r, signedHeaders, payloadHash)
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s",
		sigV4Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	)
	signingKey := deriveSigningKey(secretKey, dateStamp, region, "s3")
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	r.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, accessKey, scope, strings.Join(signedHeaders, ";"), sig,
	))
}

func parseAuthParams(s string) (map[string]string, bool) {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, false
		}
		k = strings.TrimSpace(k)
		if _, dup := out[k]; dup {
			return nil, false
		}
		out[k] = strings.TrimSpace(v)
	}
	return out, true
}

// validateSignedHeaders enforces AWS SigV4 header coverage: "host" must be signed,
// and every x-amz-* HTTP header present on r must be covered by SignedHeaders.
func validateSignedHeaders(r *http.Request, signedHeaders []string) (map[string]bool, bool) {
	signedSet := make(map[string]bool, len(signedHeaders))
	for _, sh := range signedHeaders {
		lh := strings.ToLower(strings.TrimSpace(sh))
		if lh == "" {
			return nil, false
		}
		signedSet[lh] = true
	}
	if !signedSet["host"] {
		return nil, false
	}
	for k := range r.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(lk, "x-amz-") && !signedSet[lk] {
			return nil, false
		}
	}
	return signedSet, true
}

func buildCanonicalURI(escapedPath string) string {
	if escapedPath == "" || escapedPath == "/" {
		return "/"
	}
	if !strings.HasPrefix(escapedPath, "/") {
		escapedPath = "/" + escapedPath
	}
	parts := strings.Split(escapedPath, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if unescaped, err := url.PathUnescape(seg); err == nil {
			parts[i] = awsURIEncode(unescaped)
		}
	}
	return strings.Join(parts, "/")
}

func buildCanonicalRequest(r *http.Request, signedHeaders []string, payloadHash string) string {
	canonicalURI := buildCanonicalURI(r.URL.EscapedPath())

	canonicalQuery := buildCanonicalQuery(r.URL.Query())

	var headerLines strings.Builder
	lowerSigned := make([]string, 0, len(signedHeaders))
	for _, h := range signedHeaders {
		lh := strings.ToLower(strings.TrimSpace(h))
		lowerSigned = append(lowerSigned, lh)
		var val string
		if lh == "host" {
			val = strings.TrimSpace(r.Host)
			if val == "" && r.URL != nil {
				val = strings.TrimSpace(r.URL.Host)
			}
		} else {
			vals := r.Header.Values(lh)
			trimmed := make([]string, len(vals))
			for i, v := range vals {
				trimmed[i] = strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
			}
			val = strings.Join(trimmed, ",")
		}
		headerLines.WriteString(lh)
		headerLines.WriteByte(':')
		headerLines.WriteString(val)
		headerLines.WriteByte('\n')
	}

	return fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		r.Method,
		canonicalURI,
		canonicalQuery,
		headerLines.String(),
		strings.Join(lowerSigned, ";"),
		payloadHash,
	)
}

type encodedQueryKV struct {
	k string
	v string
}

func buildCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	pairs := make([]encodedQueryKV, 0, len(q))
	for k, vals := range q {
		ek := awsURIEncode(k)
		if len(vals) == 0 {
			pairs = append(pairs, encodedQueryKV{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, encodedQueryKV{k: ek, v: awsURIEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&0x0F])
		}
	}
	return b.String()
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
