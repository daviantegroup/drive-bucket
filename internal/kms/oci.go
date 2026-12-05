package kms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// OCIConfig configures the native zero-dependency Oracle Cloud Infrastructure (OCI)
// Vault KMS client. The master KEK stays permanently inside OCI Vault HSM; drive-bucket
// calls the Vault Crypto Endpoint (/20180608/encrypt and /20180608/decrypt) with
// OCI HTTP Request Signing v1 (RSA-SHA256).
type OCIConfig struct {
	CryptoEndpoint string // e.g. "https://<vault-id>-crypto.kms.ap-mumbai-1.oraclecloud.com"
	KeyOCID        string // Master encryption key OCID (ocid1.key.oc1...)
	TenancyOCID    string // Tenancy OCID (ocid1.tenancy.oc1...)
	UserOCID       string // User OCID (ocid1.user.oc1...)
	Fingerprint    string // API key fingerprint (aa:bb:cc:...)
	PrivateKeyPath string // Path to PEM-encoded RSA private key file
	PrivateKeyPEM  string // Optional inline PEM-encoded RSA private key (takes precedence if set)
	CACertPath     string // Optional custom CA certificate PEM
	HTTPClient     *http.Client
	NowFunc        func() time.Time
}

// OCIKMSWrapper implements KeyWrapper backed directly by OCI Vault KMS / HSM.
type OCIKMSWrapper struct {
	endpoint    string
	keyOCID     string
	keyIDHeader string // tenancy/user/fingerprint
	privateKey  *rsa.PrivateKey
	httpClient  *http.Client
	nowFunc     func() time.Time
}

func validateOCIEndpoint(raw string) (string, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(raw), "/")
	if endpoint == "" {
		return "", fmt.Errorf("%w: oci crypto_endpoint is required", ErrInvalidConfig)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: invalid oci crypto_endpoint: %v", ErrInvalidConfig, err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: oci crypto_endpoint must not contain credentials, query, or fragment", ErrInvalidConfig)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		h := u.Hostname()
		ip := net.ParseIP(h)
		if !strings.EqualFold(h, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("%w: https:// is required for non-loopback oci crypto_endpoint %q", ErrInvalidConfig, raw)
		}
	default:
		return "", fmt.Errorf("%w: unsupported oci crypto_endpoint scheme %q", ErrInvalidConfig, u.Scheme)
	}
	return endpoint, nil
}

func isValidOCIIdentifier(s string) bool {
	if s == "" || len(s) > 256 || strings.Contains(s, "..") && strings.ContainsAny(s, "/\\") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func cloneDefaultTransport(tlsCfg *tls.Config) *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	tr.TLSClientConfig = tlsCfg
	if tr.MaxIdleConnsPerHost < 16 {
		tr.MaxIdleConnsPerHost = 16
	}
	return tr
}

// NewOCIKMSWrapper creates a zero-dependency OCI Vault KMS KeyWrapper.
func NewOCIKMSWrapper(cfg OCIConfig) (*OCIKMSWrapper, error) {
	endpoint, err := validateOCIEndpoint(cfg.CryptoEndpoint)
	if err != nil {
		return nil, err
	}
	keyOCID := strings.TrimSpace(cfg.KeyOCID)
	tenancy := strings.TrimSpace(cfg.TenancyOCID)
	user := strings.TrimSpace(cfg.UserOCID)
	fingerprint := strings.TrimSpace(cfg.Fingerprint)
	if keyOCID == "" || tenancy == "" || user == "" || fingerprint == "" {
		return nil, fmt.Errorf("%w: oci key_ocid, tenancy_ocid, user_ocid, and fingerprint are required", ErrInvalidConfig)
	}
	if !isValidOCIIdentifier(keyOCID) {
		return nil, fmt.Errorf("%w: invalid oci key_ocid %q", ErrInvalidConfig, keyOCID)
	}

	pemBytes := []byte(cfg.PrivateKeyPEM)
	if len(bytes.TrimSpace(pemBytes)) == 0 {
		if strings.TrimSpace(cfg.PrivateKeyPath) == "" {
			return nil, fmt.Errorf("%w: oci private_key_path or private_key_pem is required", ErrInvalidConfig)
		}
		var err error
		pemBytes, err = os.ReadFile(cfg.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("kms: read oci private key: %w", err)
		}
	}
	privKey, err := parseRSAPrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CACertPath != "" {
			caBytes, err := os.ReadFile(cfg.CACertPath)
			if err != nil {
				return nil, fmt.Errorf("kms: read oci ca_cert_path: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(caBytes) {
				return nil, errors.New("kms: failed to parse OCI CA certificate PEM")
			}
			tlsCfg.RootCAs = pool
		}
		httpClient = &http.Client{
			Timeout:   20 * time.Second,
			Transport: cloneDefaultTransport(tlsCfg),
		}
	}

	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &OCIKMSWrapper{
		endpoint:    endpoint,
		keyOCID:     keyOCID,
		keyIDHeader: fmt.Sprintf("%s/%s/%s", tenancy, user, fingerprint),
		privateKey:  privKey,
		httpClient:  httpClient,
		nowFunc:     nowFn,
	}, nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode RSA private key PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if kAny, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if k, ok := kAny.(*rsa.PrivateKey); ok {
			return k, nil
		}
		return nil, errors.New("PKCS8 private key is not RSA")
	}
	return nil, errors.New("unsupported RSA private key format (expected unencrypted PKCS1 or PKCS8 PEM)")
}

func (o *OCIKMSWrapper) Provider() string { return "oci-kms" }

func (o *OCIKMSWrapper) ActiveKeyID() string {
	return "oci:" + o.keyOCID
}

// WrapDEK calls OCI Vault KMS POST /20180608/encrypt to wrap the 32-byte DEK inside OCI HSM.
func (o *OCIKMSWrapper) WrapDEK(ctx context.Context, plaintextDEK []byte) (string, []byte, error) {
	kid, _, wrapped, err := o.WrapDEKVersioned(ctx, plaintextDEK)
	return kid, wrapped, err
}

// WrapDEKVersioned wraps plaintextDEK inside OCI HSM and returns both ActiveKeyID() and OCI's keyVersionId.
func (o *OCIKMSWrapper) WrapDEKVersioned(ctx context.Context, plaintextDEK []byte) (string, string, []byte, error) {
	reqBody, err := json.Marshal(map[string]string{
		"keyId":               o.keyOCID,
		"plaintext":           base64.StdEncoding.EncodeToString(plaintextDEK),
		"encryptionAlgorithm": "AES_256_GCM",
	})
	if err != nil {
		return "", "", nil, err
	}
	raw, err := o.doSignedPOST(ctx, "/20180608/encrypt", reqBody)
	if err != nil {
		return "", "", nil, fmt.Errorf("oci-kms encrypt: %w", err)
	}
	var parsed struct {
		Ciphertext   string `json:"ciphertext"`
		KeyVersionID string `json:"keyVersionId"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", "", nil, fmt.Errorf("oci-kms decode encrypt response: %w", err)
	}
	if parsed.Ciphertext == "" {
		return "", "", nil, errors.New("oci-kms encrypt returned empty ciphertext")
	}
	return o.ActiveKeyID(), strings.TrimSpace(parsed.KeyVersionID), []byte(parsed.Ciphertext), nil
}

// UnwrapDEK calls OCI Vault KMS POST /20180608/decrypt to unwrap the DEK inside OCI HSM.
func (o *OCIKMSWrapper) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if !strings.HasPrefix(keyID, "oci:") {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, keyID)
	}
	keyOCID := strings.TrimPrefix(keyID, "oci:")
	if !isValidOCIIdentifier(keyOCID) {
		return nil, fmt.Errorf("%w: untrusted oci key id %q", ErrUnwrapFailed, keyID)
	}
	reqBody, err := json.Marshal(map[string]string{
		"keyId":               keyOCID,
		"ciphertext":          string(wrappedDEK),
		"encryptionAlgorithm": "AES_256_GCM",
	})
	if err != nil {
		return nil, err
	}
	raw, err := o.doSignedPOST(ctx, "/20180608/decrypt", reqBody)
	if err != nil {
		if isTransientRemoteErr(ctx, err) {
			return nil, fmt.Errorf("%w: oci-kms decrypt: %w", ErrUnavailable, err)
		}
		return nil, fmt.Errorf("%w: oci-kms decrypt: %v", ErrUnwrapFailed, err)
	}
	var parsed struct {
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("%w: oci-kms decode decrypt response: %v", ErrUnwrapFailed, err)
	}
	plain, err := base64.StdEncoding.DecodeString(parsed.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: oci-kms invalid base64 plaintext", ErrUnwrapFailed)
	}
	return plain, nil
}

// RewrapDEK decrypts the DEK via OCI KMS and re-encrypts it under the latest key version.
func (o *OCIKMSWrapper) RewrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) (string, []byte, error) {
	plain, err := o.UnwrapDEK(ctx, keyID, wrappedDEK)
	if err != nil {
		return "", nil, err
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	return o.WrapDEK(ctx, plain)
}

func (o *OCIKMSWrapper) doSignedPOST(ctx context.Context, path string, body []byte) ([]byte, error) {
	fullURL := o.endpoint + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if err := SignOCIRequest(req, body, o.keyIDHeader, o.privateKey, o.nowFunc()); err != nil {
		return nil, err
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// SignOCIRequest signs an outbound HTTP POST/PUT request according to the OCI HTTP Signature v1
// specification (version="1", algorithm="rsa-sha256") using Go stdlib only.
func SignOCIRequest(req *http.Request, body []byte, keyID string, privKey *rsa.PrivateKey, now time.Time) error {
	dateStr := now.UTC().Format(http.TimeFormat)
	host := req.URL.Host
	if req.Host != "" {
		host = req.Host
	}
	sum := sha256.Sum256(body)
	contentSHA256 := base64.StdEncoding.EncodeToString(sum[:])
	contentLen := strconv.Itoa(len(body))
	contentType := "application/json"

	req.Header.Set("Date", dateStr)
	req.Header.Set("Host", host)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Content-Length", contentLen)
	req.Header.Set("x-content-sha256", contentSHA256)

	target := strings.ToLower(req.Method) + " " + req.URL.RequestURI()
	headersList := "(request-target) date host x-content-sha256 content-type content-length"
	signingString := strings.Join([]string{
		"(request-target): " + target,
		"date: " + dateStr,
		"host: " + host,
		"x-content-sha256: " + contentSHA256,
		"content-type: " + contentType,
		"content-length: " + contentLen,
	}, "\n")

	digest := sha256.Sum256([]byte(signingString))
	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
	if err != nil {
		return fmt.Errorf("oci sign: %w", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	authHeader := fmt.Sprintf(
		`Signature version="1",keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"`,
		keyID, headersList, sigB64,
	)
	req.Header.Set("Authorization", authHeader)
	return nil
}
