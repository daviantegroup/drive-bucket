package gdrive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/vault"
)

const (
	googleAuthURL  = "https://accounts.google.com/o/oauth2/v2/auth"
	googleTokenURL = "https://oauth2.googleapis.com/token"
	driveScope     = "https://www.googleapis.com/auth/drive.file"
)

// Token represents a persisted Google OAuth2 token set.
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	Expiry       time.Time `json:"expiry"`
}

// TokenPersistence abstracts loading and saving OAuth2 tokens (local 0600 file or HashiCorp Vault).
type TokenPersistence interface {
	Load(ctx context.Context) (*Token, error)
	Save(ctx context.Context, tok *Token) error
}

// TokenDeleter is an optional extension implemented by TokenPersistence stores that support explicit deletion.
type TokenDeleter interface {
	Delete(ctx context.Context) error
}

// FileTokenStore persists OAuth2 tokens atomically on disk with 0600 permissions.
type FileTokenStore struct {
	Path string
}

func (f FileTokenStore) Load(_ context.Context) (*Token, error) {
	raw, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, fmt.Errorf("gdrive oauth: read token %q (run 'drive-bucket auth' first): %w", f.Path, err)
	}
	var tok Token
	if err := json.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("gdrive oauth: parse token: %w", err)
	}
	if tok.RefreshToken == "" && tok.AccessToken == "" {
		return nil, errors.New("gdrive oauth: token file contains neither access_token nor refresh_token")
	}
	return &tok, nil
}

func (f FileTokenStore) Save(_ context.Context, tok *Token) error {
	return SaveToken(f.Path, tok)
}

func (f FileTokenStore) Delete(_ context.Context) error {
	if f.Path == "" {
		return nil
	}
	err := os.Remove(f.Path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// Single-file container bind mounts cannot be unlinked (EBUSY/EROFS on parent dir);
	// overwrite in place with an empty JSON object so Load() treats the token as cleared.
	if fi, serr := os.Stat(f.Path); serr == nil && fi.Mode().IsRegular() {
		if wf, oerr := os.OpenFile(f.Path, os.O_WRONLY|os.O_TRUNC, 0o600); oerr == nil {
			_, werr := wf.Write([]byte("{}\n"))
			_ = wf.Sync()
			cerr := wf.Close()
			if werr == nil && cerr == nil {
				return nil
			}
		}
	}
	return err
}

// VaultTokenStore persists OAuth2 tokens directly in HashiCorp Vault KV v2 (zero token files on disk).
type VaultTokenStore struct {
	Client *vault.Client
	Path   string
}

func (v VaultTokenStore) Load(ctx context.Context) (*Token, error) {
	data, err := v.Client.ReadKV(ctx, v.Path)
	if err != nil {
		return nil, fmt.Errorf("gdrive oauth: read token from vault %q: %w", v.Path, err)
	}
	var expiry time.Time
	if data["expiry"] != "" {
		expiry, _ = time.Parse(time.RFC3339, data["expiry"])
	}
	tok := &Token{
		AccessToken:  data["access_token"],
		RefreshToken: data["refresh_token"],
		TokenType:    data["token_type"],
		Expiry:       expiry,
	}
	if tok.RefreshToken == "" && tok.AccessToken == "" {
		return nil, errors.New("gdrive oauth: vault secret contains neither access_token nor refresh_token")
	}
	return tok, nil
}

func (v VaultTokenStore) Save(ctx context.Context, tok *Token) error {
	return v.Client.WriteKV(ctx, v.Path, map[string]string{
		"access_token":  tok.AccessToken,
		"refresh_token": tok.RefreshToken,
		"token_type":    tok.TokenType,
		"expiry":        tok.Expiry.UTC().Format(time.RFC3339),
	})
}

func (v VaultTokenStore) Delete(ctx context.Context) error {
	if v.Client == nil || strings.TrimSpace(v.Path) == "" {
		return nil
	}
	return v.Client.DeleteKV(ctx, v.Path)
}

// TokenSource manages loading, refreshing, and persisting OAuth2 tokens.
type TokenSource struct {
	mu           sync.Mutex
	clientID     string
	clientSecret string
	tokenURL     string
	store        TokenPersistence
	httpClient   *http.Client
	token        *Token
}

// NewTokenSource loads an existing OAuth2 token from a local file path.
func NewTokenSource(clientID, clientSecret, tokenPath string, httpClient *http.Client) (*TokenSource, error) {
	return NewTokenSourceWithStore(context.Background(), clientID, clientSecret, FileTokenStore{Path: tokenPath}, httpClient)
}

// NewTokenSourceWithStore loads an existing OAuth2 token from any TokenPersistence (file or HashiCorp Vault).
func NewTokenSourceWithStore(ctx context.Context, clientID, clientSecret string, store TokenPersistence, httpClient *http.Client) (*TokenSource, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	tok, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	return &TokenSource{
		clientID:     strings.TrimSpace(clientID),
		clientSecret: strings.TrimSpace(clientSecret),
		tokenURL:     googleTokenURL,
		store:        store,
		httpClient:   httpClient,
		token:        tok,
	}, nil
}

// NewPendingTokenSource creates a TokenSource that loads an existing token if present,
// or starts unauthenticated so the Web Console can complete OAuth2 PKCE setup without a restart.
func NewPendingTokenSource(ctx context.Context, clientID, clientSecret string, store TokenPersistence, httpClient *http.Client) *TokenSource {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	var tok *Token
	if store != nil {
		if loaded, err := store.Load(ctx); err == nil {
			tok = loaded
		}
	}
	return &TokenSource{
		clientID:     strings.TrimSpace(clientID),
		clientSecret: strings.TrimSpace(clientSecret),
		tokenURL:     googleTokenURL,
		store:        store,
		httpClient:   httpClient,
		token:        tok,
	}
}

// SetTokenURL overrides the OAuth2 token endpoint (used in tests).
func (ts *TokenSource) SetTokenURL(u string) {
	ts.mu.Lock()
	if strings.TrimSpace(u) == "" {
		ts.tokenURL = googleTokenURL
	} else {
		ts.tokenURL = strings.TrimSpace(u)
	}
	ts.mu.Unlock()
}

func (ts *TokenSource) effectiveTokenURL() string {
	if ts.tokenURL == "" {
		return googleTokenURL
	}
	return ts.tokenURL
}

// SetCredentials updates the OAuth2 client ID and secret in memory.
func (ts *TokenSource) SetCredentials(clientID, clientSecret string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.clientID = strings.TrimSpace(clientID)
	ts.clientSecret = strings.TrimSpace(clientSecret)
}

// Credentials returns the configured OAuth2 client ID and secret.
func (ts *TokenSource) Credentials() (clientID, clientSecret string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.clientID, ts.clientSecret
}

// HasCredentials reports whether both client ID and client secret are configured.
func (ts *TokenSource) HasCredentials() bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.clientID != "" && ts.clientSecret != ""
}

// HasToken reports whether an OAuth2 access or refresh token is currently loaded.
func (ts *TokenSource) HasToken() bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.token != nil && (ts.token.RefreshToken != "" || ts.token.AccessToken != "")
}

// ApplyToken persists tok to the backing store (0600 file or Vault) and activates it immediately.
func (ts *TokenSource) ApplyToken(ctx context.Context, tok *Token) error {
	if tok == nil || (tok.AccessToken == "" && tok.RefreshToken == "") {
		return errors.New("gdrive oauth: empty token")
	}
	cp := *tok
	ts.mu.Lock()
	defer ts.mu.Unlock()
	// Preserve existing refresh_token if a subsequent OAuth exchange omitted refresh_token
	if cp.RefreshToken == "" && ts.token != nil && ts.token.RefreshToken != "" {
		cp.RefreshToken = ts.token.RefreshToken
	}
	if ts.store != nil {
		if err := ts.store.Save(ctx, &cp); err != nil {
			return fmt.Errorf("gdrive oauth: persist token: %w", err)
		}
	}
	ts.token = &cp
	return nil
}

// ClearToken removes the active OAuth2 token from memory and deletes it from the backing store
// (both local FileTokenStore and HashiCorp Vault VaultTokenStore).
func (ts *TokenSource) ClearToken(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.token = nil
	if del, ok := ts.store.(TokenDeleter); ok {
		return del.Delete(ctx)
	}
	return nil
}

// InvalidateAccessToken marks staleToken expired so the next AccessToken call forces a refresh
// (used when Google Drive returns HTTP 401 on an early-revoked access token).
func (ts *TokenSource) InvalidateAccessToken(staleToken string) {
	if staleToken == "" {
		return
	}
	ts.mu.Lock()
	if ts.token != nil && ts.token.AccessToken == staleToken {
		ts.token.AccessToken = ""
		ts.token.Expiry = time.Time{}
	}
	ts.mu.Unlock()
}

// ExchangeWithClient exchanges an authorization code using the TokenSource's configured credentials and HTTP client.
func (ts *TokenSource) ExchangeWithClient(ctx context.Context, redirectURI, code, codeVerifier string) (*Token, error) {
	ts.mu.Lock()
	cid, csec := ts.clientID, ts.clientSecret
	tokURL := ts.effectiveTokenURL()
	hc := ts.httpClient
	ts.mu.Unlock()

	if cid == "" || csec == "" {
		return nil, errors.New("gdrive oauth: client credentials not configured")
	}
	return exchangeCodeWithEndpoint(ctx, hc, tokURL, cid, csec, redirectURI, code, codeVerifier)
}

// SaveToken atomically fsyncs and persists tok to path with 0600 permissions.
// If path is a single-file container bind mount (where creating sibling temp files in a
// --read-only parent directory returns EROFS or os.Rename onto the mountpoint returns EBUSY/EXDEV),
// SaveToken safely falls back to an fsynced 0600 in-place write on the existing regular file.
func SaveToken(path string, tok *Token) error {
	raw, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	mkdirErr := os.MkdirAll(dir, 0o700)
	if tmp, terr := os.CreateTemp(dir, ".token-*.tmp"); terr == nil {
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if _, err := tmp.Write(raw); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if rerr := os.Rename(tmpName, path); rerr == nil {
			return nil
		} else {
			_ = os.Remove(tmpName)
			if wfErr := overwriteExistingRegularFile0600(path, raw); wfErr == nil {
				return nil
			}
			return rerr
		}
	} else {
		if wfErr := overwriteExistingRegularFile0600(path, raw); wfErr == nil {
			return nil
		}
		if mkdirErr != nil {
			return mkdirErr
		}
		return terr
	}
}

func overwriteExistingRegularFile0600(path string, raw []byte) error {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		if err != nil {
			return err
		}
		return fmt.Errorf("target %q is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// AccessToken returns a valid bearer token, automatically refreshing if within 2 minutes of expiry
// and persisting rotated refresh_tokens returned by Google's OAuth2 server.
func (ts *TokenSource) AccessToken(ctx context.Context) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if ts.token != nil && ts.token.AccessToken != "" && time.Now().Add(2*time.Minute).Before(ts.token.Expiry) {
		return ts.token.AccessToken, nil
	}
	if ts.token == nil || ts.token.RefreshToken == "" {
		return "", errors.New("gdrive oauth: no refresh token available; re-run 'drive-bucket auth'")
	}

	form := url.Values{
		"client_id":     {ts.clientID},
		"client_secret": {ts.clientSecret},
		"refresh_token": {ts.token.RefreshToken},
		"grant_type":    {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.effectiveTokenURL(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := ts.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("gdrive oauth: refresh request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gdrive oauth: refresh failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("gdrive oauth: decode refresh response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", errors.New("gdrive oauth: refresh response missing access_token")
	}

	prevTok := *ts.token
	rotatedRefresh := parsed.RefreshToken != "" && parsed.RefreshToken != ts.token.RefreshToken
	ts.token.AccessToken = parsed.AccessToken
	if parsed.RefreshToken != "" {
		ts.token.RefreshToken = parsed.RefreshToken
	}
	if parsed.TokenType != "" {
		ts.token.TokenType = parsed.TokenType
	}
	expiresIn := parsed.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	ts.token.Expiry = time.Now().UTC().Add(time.Duration(expiresIn) * time.Second)

	if ts.store != nil {
		saveCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		saveErr := ts.store.Save(saveCtx, ts.token)
		cancel()
		if saveErr != nil && rotatedRefresh {
			// Never drop a rotated refresh token silently without alerting the caller
			*ts.token = prevTok
			return "", fmt.Errorf("gdrive oauth: persist rotated refresh_token: %w", saveErr)
		}
	}
	return ts.token.AccessToken, nil
}

// ClientCredentials holds a user's BYO Google Cloud OAuth Desktop App client ID and secret.
type ClientCredentials struct {
	ClientID     string
	ClientSecret string
}

// ParseClientCredentialsJSON parses raw Google Cloud Console OAuth JSON bytes
// (supports both "installed" Desktop App and "web" JSON shapes).
func ParseClientCredentialsJSON(raw []byte) (ClientCredentials, error) {
	var wrapper struct {
		Installed *struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"installed"`
		Web *struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"web"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return ClientCredentials{}, fmt.Errorf("gdrive oauth: parse credentials json: %w", err)
	}
	src := wrapper.Installed
	if src == nil {
		src = wrapper.Web
	}
	if src == nil || strings.TrimSpace(src.ClientID) == "" || strings.TrimSpace(src.ClientSecret) == "" {
		return ClientCredentials{}, errors.New("gdrive oauth: credentials json missing client_id or client_secret")
	}
	return ClientCredentials{
		ClientID:     strings.TrimSpace(src.ClientID),
		ClientSecret: strings.TrimSpace(src.ClientSecret),
	}, nil
}

// LoadClientCredentials parses a Google Cloud Console downloaded OAuth JSON file
// (supports both "installed" Desktop App and "web" JSON shapes).
func LoadClientCredentials(path string) (ClientCredentials, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ClientCredentials{}, fmt.Errorf("gdrive oauth: read credentials %q: %w", path, err)
	}
	return ParseClientCredentialsJSON(raw)
}

// GeneratePKCE creates a cryptographically secure RFC 7636 PKCE verifier and S256 challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// AuthURL builds the Google OAuth2 authorization URL with PKCE S256 for interactive CLI login.
func AuthURL(clientID, redirectURI, state, codeChallenge string) string {
	v := url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"response_type": {"code"},
		"scope":         {driveScope},
		"access_type":   {"offline"},
		"prompt":        {"consent"},
		"state":         {state},
	}
	if codeChallenge != "" {
		v.Set("code_challenge", codeChallenge)
		v.Set("code_challenge_method", "S256")
	}
	return googleAuthURL + "?" + v.Encode()
}

// ExchangeCode exchanges an authorization code (+ PKCE verifier) for a full OAuth2 token set.
func ExchangeCode(ctx context.Context, clientID, clientSecret, redirectURI, code, codeVerifier string) (*Token, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	return exchangeCodeWithEndpoint(ctx, client, googleTokenURL, clientID, clientSecret, redirectURI, code, codeVerifier)
}

func exchangeCodeWithEndpoint(ctx context.Context, hc *http.Client, tokURL, clientID, clientSecret, redirectURI, code, codeVerifier string) (*Token, error) {
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"redirect_uri":  {redirectURI},
		"code":          {code},
		"grant_type":    {"authorization_code"},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	expiresIn := parsed.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return &Token{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		TokenType:    parsed.TokenType,
		Expiry:       time.Now().UTC().Add(time.Duration(expiresIn) * time.Second),
	}, nil
}
