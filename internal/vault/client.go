package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrNotFound is returned when a secret path does not exist in Vault KV v2.
var ErrNotFound = errors.New("vault: secret not found")

// Config configures the native HashiCorp Vault KV v2 and Transit HTTP client.
type Config struct {
	Address    string
	Namespace  string
	Mount      string // KV v2 mount point (default: "secret")
	Token      string // Direct Vault token (optional if AppRole is configured)
	RoleID     string // AppRole role_id (recommended for production daemons)
	SecretID   string // AppRole secret_id
	CACertPath string // Optional custom CA PEM for homelab TLS
	HTTPClient *http.Client
	NowFunc    func() time.Time
}

// Client is a zero-dependency HashiCorp Vault KV v2 & Transit client supporting
// periodic token renewal (/v1/auth/token/renew-self) and AppRole fallback.
type Client struct {
	addr       string
	namespace  string
	mount      string
	roleID     string
	secretID   string
	httpClient *http.Client
	nowFunc    func() time.Time

	mu            sync.Mutex
	token         string
	tokenExpiry   time.Time
	tokenLease    time.Duration
	staticChecked bool
	renewStarted  bool
	renewCancel   context.CancelFunc
	lastLoginFail time.Time
	lastLoginErr  error
}

const appRoleLoginFailCooldown = 5 * time.Second

// ValidateEndpointURL ensures rawURL is a clean https:// endpoint (allowing http:// strictly for loopback).
func ValidateEndpointURL(rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return "", errors.New("vault: address is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("vault: invalid address %q", rawURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("vault: address %q must not contain credentials, query, or fragment", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if !isLoopbackHost(host) {
			return "", fmt.Errorf("vault: https:// is required for non-loopback address %q", rawURL)
		}
	default:
		return "", fmt.Errorf("vault: unsupported scheme %q (expected https://)", u.Scheme)
	}
	return trimmed, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// ValidateRelativePath validates a multi-segment Vault mount or secret path, rejecting traversal
// segments, query/fragment characters, percent-encoding tricks, backslashes, and control bytes.
func ValidateRelativePath(raw string) (string, error) {
	clean := strings.Trim(strings.TrimSpace(raw), "/")
	if clean == "" || len(clean) > 512 {
		return "", errors.New("vault: path must be 1..512 characters")
	}
	parts := strings.Split(clean, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("vault: invalid path segment in %q", raw)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !isSafePathByte(c) {
				return "", fmt.Errorf("vault: unsafe character in path %q", raw)
			}
		}
	}
	return clean, nil
}

// ValidateSingleSegment validates a single Vault Transit key name (no slashes or traversal).
func ValidateSingleSegment(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" || len(clean) > 256 || clean == "." || clean == ".." {
		return "", fmt.Errorf("vault: invalid identifier %q", raw)
	}
	for i := 0; i < len(clean); i++ {
		if !isSafePathByte(clean[i]) {
			return "", fmt.Errorf("vault: unsafe character in identifier %q", raw)
		}
	}
	return clean, nil
}

func isSafePathByte(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.'
}

func newPooledTransport(tlsCfg *tls.Config) *http.Transport {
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

// New creates a native HashiCorp Vault client.
func New(cfg Config) (*Client, error) {
	addr, err := ValidateEndpointURL(cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.Token == "" && (cfg.RoleID == "" || cfg.SecretID == "") {
		return nil, errors.New("vault: either token or approle (role_id + secret_id) is required")
	}
	rawMount := strings.Trim(strings.TrimSpace(cfg.Mount), "/")
	if rawMount == "" {
		rawMount = "secret"
	}
	mount, err := ValidateRelativePath(rawMount)
	if err != nil {
		return nil, fmt.Errorf("vault: invalid mount: %w", err)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CACertPath != "" {
			pemBytes, err := os.ReadFile(cfg.CACertPath)
			if err != nil {
				return nil, fmt.Errorf("vault: read ca_cert_path: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, errors.New("vault: failed to parse CA certificate PEM")
			}
			tlsCfg.RootCAs = pool
		}
		httpClient = &http.Client{
			Timeout:   20 * time.Second,
			Transport: newPooledTransport(tlsCfg),
		}
	}

	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &Client{
		addr:       addr,
		namespace:  strings.TrimSpace(cfg.Namespace),
		mount:      mount,
		roleID:     strings.TrimSpace(cfg.RoleID),
		secretID:   strings.TrimSpace(cfg.SecretID),
		httpClient: httpClient,
		nowFunc:    nowFn,
		token:      strings.TrimSpace(cfg.Token),
	}, nil
}

func renewLeadMargin(lease time.Duration) time.Duration {
	lead := 2 * time.Minute
	if lease > 0 && lease/3 < lead {
		lead = lease / 3
	}
	return lead
}

// StartAutoRenew launches a single background goroutine that proactively renews leased Vault
// tokens (/v1/auth/token/renew-self) before expiry even during idle periods without traffic,
// keeping periodic tokens and single-use AppRole secret_ids alive across multi-day idle windows.
func (c *Client) StartAutoRenew(ctx context.Context) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.renewStarted {
		c.mu.Unlock()
		return
	}
	rctx, cancel := context.WithCancel(ctx)
	c.renewStarted = true
	c.renewCancel = cancel
	c.mu.Unlock()

	go func() {
		// Prime initial token / discover periodic static token lease immediately.
		ictx, icancel := context.WithTimeout(rctx, 15*time.Second)
		_, _ = c.ensureToken(ictx)
		icancel()

		for {
			wait := c.nextRenewSleep()
			timer := time.NewTimer(wait)
			select {
			case <-rctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				tctx, tcancel := context.WithTimeout(rctx, 15*time.Second)
				_, _ = c.ensureToken(tctx)
				tcancel()
			}
		}
	}()
}

// Close stops any background token auto-renewal goroutine started by StartAutoRenew.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	cancel := c.renewCancel
	c.renewCancel = nil
	c.renewStarted = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) nextRenewSleep() time.Duration {
	c.mu.Lock()
	exp := c.tokenExpiry
	lease := c.tokenLease
	c.mu.Unlock()

	if exp.IsZero() {
		return 1 * time.Minute
	}
	target := exp.Add(-renewLeadMargin(lease))
	d := target.Sub(c.nowFunc().UTC())
	if d <= 0 {
		if lease > 0 && lease < 5*time.Second {
			return max(20*time.Millisecond, lease/3)
		}
		return 5 * time.Second
	}
	return d
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFunc().UTC()

	// Initial static token: attempt renew-self once to discover & extend periodic token TTLs
	// while remaining compatible with non-renewable root tokens and minimal mocks.
	if c.token != "" && c.tokenExpiry.IsZero() && !c.staticChecked {
		c.staticChecked = true
		_ = c.renewSelfLocked(ctx, now)
		return c.token, nil
	}

	// Non-expiring static token (e.g. root token)
	if c.token != "" && c.tokenExpiry.IsZero() {
		return c.token, nil
	}

	// Active leased token with comfortable remaining TTL
	if c.token != "" && now.Add(renewLeadMargin(c.tokenLease)).Before(c.tokenExpiry) {
		return c.token, nil
	}

	// Leased token nearing/past expiry: always prefer /v1/auth/token/renew-self first so
	// periodic static tokens and single-use AppRole secret_ids stay alive without re-login.
	if c.token != "" {
		renewErr := c.renewSelfLocked(ctx, now)
		if renewErr == nil {
			return c.token, nil
		}
		if c.roleID == "" || c.secretID == "" {
			return "", fmt.Errorf("vault: token renewal failed and no AppRole credentials configured: %w", renewErr)
		}
	}

	if c.roleID == "" || c.secretID == "" {
		return "", errors.New("vault: token expired and no AppRole credentials configured")
	}
	return c.loginAppRoleLocked(ctx, now)
}

func (c *Client) renewSelfLocked(ctx context.Context, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addr+"/v1/auth/token/renew-self", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", c.token)
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("vault: token renew-self request: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vault: token renew-self failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var parsed struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("vault: decode renew-self response: %w", err)
	}
	if parsed.Auth.ClientToken != "" {
		c.token = parsed.Auth.ClientToken
	}
	if parsed.Auth.LeaseDuration > 0 {
		lease := time.Duration(parsed.Auth.LeaseDuration) * time.Second
		c.tokenLease = lease
		c.tokenExpiry = now.Add(lease)
	}
	return nil
}

func (c *Client) loginAppRoleLocked(ctx context.Context, now time.Time) (string, error) {
	if c.lastLoginErr != nil && !c.lastLoginFail.IsZero() {
		if elapsed := now.Sub(c.lastLoginFail); elapsed >= 0 && elapsed < appRoleLoginFailCooldown {
			return "", c.lastLoginErr
		}
	}

	body, _ := json.Marshal(map[string]string{
		"role_id":   c.roleID,
		"secret_id": c.secretID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addr+"/v1/auth/approle/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("vault: approle login request: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		loginErr := fmt.Errorf("vault: approle login failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		switch resp.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			// Negative-cache credential/lockout rejections briefly so concurrent workers never
			// hammer /v1/auth/approle/login and trip Vault's 25-attempt role_id brute-force lockout.
			c.lastLoginFail = now
			c.lastLoginErr = loginErr
		}
		return "", loginErr
	}

	var parsed struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("vault: decode approle response: %w", err)
	}
	if parsed.Auth.ClientToken == "" {
		return "", errors.New("vault: approle login returned empty client_token")
	}

	c.lastLoginFail = time.Time{}
	c.lastLoginErr = nil
	c.token = parsed.Auth.ClientToken
	if parsed.Auth.LeaseDuration > 0 {
		lease := time.Duration(parsed.Auth.LeaseDuration) * time.Second
		c.tokenLease = lease
		c.tokenExpiry = now.Add(lease)
	} else {
		c.tokenLease = 0
		c.tokenExpiry = time.Time{}
	}
	return c.token, nil
}

func (c *Client) refreshTokenOnForbidden(ctx context.Context, failedToken string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Another goroutine already refreshed the token concurrently.
	if c.token != "" && c.token != failedToken {
		return c.token, true
	}
	if c.roleID == "" || c.secretID == "" {
		return "", false
	}
	newTok, err := c.loginAppRoleLocked(ctx, c.nowFunc().UTC())
	if err != nil || newTok == "" || newTok == failedToken {
		return "", false
	}
	return newTok, true
}

func (c *Client) doAuthed(ctx context.Context, method, fullURL string, payload []byte, maxRead int64) (int, []byte, error) {
	tok, err := c.ensureToken(ctx)
	if err != nil {
		return 0, nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
		if err != nil {
			return 0, nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Vault-Token", tok)
		if c.namespace != "" {
			req.Header.Set("X-Vault-Namespace", c.namespace)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusForbidden && attempt == 0 {
			if refreshed, ok := c.refreshTokenOnForbidden(ctx, tok); ok {
				tok = refreshed
				continue
			}
		}
		return resp.StatusCode, raw, nil
	}
	return http.StatusForbidden, nil, nil
}

func (c *Client) kvURL(secretPath string) (string, error) {
	clean, err := ValidateRelativePath(secretPath)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/v1/%s/data/%s", c.addr, c.mount, clean), nil
}

func (c *Client) kvMetadataURL(secretPath string) (string, error) {
	clean, err := ValidateRelativePath(secretPath)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/v1/%s/metadata/%s", c.addr, c.mount, clean), nil
}

// DeleteKV permanently deletes a KV v2 secret (all versions and metadata) at secretPath.
// Missing secrets (404) are treated as already deleted.
func (c *Client) DeleteKV(ctx context.Context, secretPath string) error {
	u, err := c.kvMetadataURL(secretPath)
	if err != nil {
		return err
	}
	status, raw, err := c.doAuthed(ctx, http.MethodDelete, u, nil, 64*1024)
	if err != nil {
		return fmt.Errorf("vault: delete %q: %w", secretPath, err)
	}
	if status == http.StatusOK || status == http.StatusNoContent || status == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("vault: delete %q (%d): %s", secretPath, status, strings.TrimSpace(string(raw)))
}

// ReadKV fetches a KV v2 secret at secretPath and returns string key-value pairs.
func (c *Client) ReadKV(ctx context.Context, secretPath string) (map[string]string, error) {
	u, err := c.kvURL(secretPath)
	if err != nil {
		return nil, err
	}
	status, raw, err := c.doAuthed(ctx, http.MethodGet, u, nil, 256*1024)
	if err != nil {
		return nil, fmt.Errorf("vault: read %q: %w", secretPath, err)
	}
	if status == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("vault: read %q (%d): %s", secretPath, status, strings.TrimSpace(string(raw)))
	}

	var parsed struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("vault: decode %q: %w", secretPath, err)
	}
	out := make(map[string]string, len(parsed.Data.Data))
	for k, v := range parsed.Data.Data {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out, nil
}

// WriteKV writes string key-value pairs to Vault KV v2 at secretPath.
func (c *Client) WriteKV(ctx context.Context, secretPath string, data map[string]string) error {
	u, err := c.kvURL(secretPath)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return err
	}
	status, raw, err := c.doAuthed(ctx, http.MethodPost, u, payload, 64*1024)
	if err != nil {
		return fmt.Errorf("vault: write %q: %w", secretPath, err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("vault: write %q (%d): %s", secretPath, status, strings.TrimSpace(string(raw)))
	}
	return nil
}

func validateTransitTarget(mount, keyName string) (string, string, error) {
	if strings.TrimSpace(mount) == "" {
		mount = "transit"
	}
	cleanMount, err := ValidateRelativePath(mount)
	if err != nil {
		return "", "", fmt.Errorf("vault: invalid transit mount: %w", err)
	}
	cleanKey, err := ValidateSingleSegment(keyName)
	if err != nil {
		return "", "", fmt.Errorf("vault: invalid transit key name: %w", err)
	}
	return cleanMount, cleanKey, nil
}

// TransitEncrypt encrypts base64-encoded plaintext using the Vault Transit secrets engine.
// Returns the Vault ciphertext token (e.g. "vault:v1:...").
func (c *Client) TransitEncrypt(ctx context.Context, mount, keyName, plaintextB64 string) (string, error) {
	cleanMount, cleanKey, err := validateTransitTarget(mount, keyName)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]string{"plaintext": plaintextB64})
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/v1/%s/encrypt/%s", c.addr, cleanMount, cleanKey)
	status, raw, err := c.doAuthed(ctx, http.MethodPost, endpoint, payload, 64*1024)
	if err != nil {
		return "", fmt.Errorf("vault: transit encrypt: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("vault: transit encrypt (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("vault: decode transit encrypt response: %w", err)
	}
	if parsed.Data.Ciphertext == "" {
		return "", errors.New("vault: transit encrypt returned empty ciphertext")
	}
	return parsed.Data.Ciphertext, nil
}

// TransitDecrypt decrypts a Vault Transit ciphertext token and returns base64-encoded plaintext.
func (c *Client) TransitDecrypt(ctx context.Context, mount, keyName, ciphertext string) (string, error) {
	cleanMount, cleanKey, err := validateTransitTarget(mount, keyName)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]string{"ciphertext": ciphertext})
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/v1/%s/decrypt/%s", c.addr, cleanMount, cleanKey)
	status, raw, err := c.doAuthed(ctx, http.MethodPost, endpoint, payload, 64*1024)
	if err != nil {
		return "", fmt.Errorf("vault: transit decrypt: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("vault: transit decrypt (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("vault: decode transit decrypt response: %w", err)
	}
	if parsed.Data.Plaintext == "" {
		return "", errors.New("vault: transit decrypt returned empty plaintext")
	}
	return parsed.Data.Plaintext, nil
}

// TransitRewrap re-wraps an existing Vault Transit ciphertext under the latest key version
// without exposing plaintext outside Vault.
func (c *Client) TransitRewrap(ctx context.Context, mount, keyName, ciphertext string) (string, error) {
	cleanMount, cleanKey, err := validateTransitTarget(mount, keyName)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]string{"ciphertext": ciphertext})
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/v1/%s/rewrap/%s", c.addr, cleanMount, cleanKey)
	status, raw, err := c.doAuthed(ctx, http.MethodPost, endpoint, payload, 64*1024)
	if err != nil {
		return "", fmt.Errorf("vault: transit rewrap: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("vault: transit rewrap (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("vault: decode transit rewrap response: %w", err)
	}
	if parsed.Data.Ciphertext == "" {
		return "", errors.New("vault: transit rewrap returned empty ciphertext")
	}
	return parsed.Data.Ciphertext, nil
}

// TransitRotate rotates the named Transit encryption key inside Vault so future
// encrypt/rewrap calls use the new key version.
func (c *Client) TransitRotate(ctx context.Context, mount, keyName string) error {
	cleanMount, cleanKey, err := validateTransitTarget(mount, keyName)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/v1/%s/keys/%s/rotate", c.addr, cleanMount, cleanKey)
	status, raw, err := c.doAuthed(ctx, http.MethodPost, endpoint, nil, 64*1024)
	if err != nil {
		return fmt.Errorf("vault: transit rotate: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("vault: transit rotate (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	return nil
}
