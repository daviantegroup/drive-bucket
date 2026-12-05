package webui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/gdrive"
)

const oauthPendingTTL = 10 * time.Minute

// DriveAuth wires the Web Console's interactive Google Drive OAuth2 PKCE setup flow.
type DriveAuth struct {
	TokenSource    *gdrive.TokenSource
	RootFolder     string
	CredsFilePath  string // optional 0600 local persistence for UI-uploaded OAuth client creds
	PersistCredsFn func(ctx context.Context, clientID, clientSecret string) error
	PingFn         func(ctx context.Context) error
	QuotaFn        func(ctx context.Context) (total, used uint64, err error)

	mu      sync.Mutex
	pending map[string]pendingOAuth
}

type pendingOAuth struct {
	verifier    string
	redirectURI string
	sessionHash [32]byte
	expires     time.Time
}

func requestSessionHash(r *http.Request) ([32]byte, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(c.Value)), true
}

func writeAtomicOrInPlace0600(path, tmpPattern string, raw []byte) error {
	dir := filepath.Dir(path)
	_ = os.MkdirAll(dir, 0o700)
	if tmp, err := os.CreateTemp(dir, tmpPattern); err == nil {
		tmpName := tmp.Name()
		if cerr := tmp.Chmod(0o600); cerr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return cerr
		}
		if _, werr := tmp.Write(raw); werr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return werr
		}
		if serr := tmp.Sync(); serr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return serr
		}
		if clerr := tmp.Close(); clerr != nil {
			_ = os.Remove(tmpName)
			return clerr
		}
		if rerr := os.Rename(tmpName, path); rerr == nil {
			return nil
		}
		_ = os.Remove(tmpName)
	}
	// Fallback for single-file container bind mounts (EBUSY on rename or EROFS on parent dir).
	if fi, serr := os.Stat(path); serr == nil && fi.Mode().IsRegular() {
		f, oerr := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
		if oerr != nil {
			return oerr
		}
		_ = f.Chmod(0o600)
		if _, werr := f.Write(raw); werr != nil {
			_ = f.Close()
			return werr
		}
		if serr := f.Sync(); serr != nil {
			_ = f.Close()
			return serr
		}
		return f.Close()
	}
	return fmt.Errorf("unable to persist %s", path)
}

// SaveClientCredsFile atomically saves OAuth client credentials with 0600 permissions
// (falling back to in-place overwrite on single-file container bind mounts).
func SaveClientCredsFile(path, clientID, clientSecret string) error {
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(map[string]string{
		"client_id":     clientID,
		"client_secret": clientSecret,
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicOrInPlace0600(path, ".oauth-client-*.tmp", raw)
}

// LoadClientCredsFile loads previously saved UI OAuth client credentials if present.
func LoadClientCredsFile(path string) (clientID, clientSecret string) {
	if path == "" {
		return "", ""
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", ""
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", ""
	}
	return strings.TrimSpace(m["client_id"]), strings.TrimSpace(m["client_secret"])
}

func maskClientID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) <= 14 {
		return id
	}
	return id[:8] + "…" + id[len(id)-6:]
}

func (s *Server) callbackURLFor(r *http.Request) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.TrustProxy {
		if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" {
			host = strings.TrimSpace(strings.Split(fwd, ",")[0])
		}
	}
	if host == "" {
		host = "127.0.0.1:8080"
	}
	return fmt.Sprintf("%s://%s/api/gdrive/oauth/callback", scheme, host)
}

func (s *Server) handleGDriveStatus(w http.ResponseWriter, r *http.Request) {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"backend":       s.cfg.Backend,
			"supported":     false,
			"configured":    false,
			"connected":     false,
			"vault_enabled": s.cfg.VaultEnabled,
			"callback_url":  s.callbackURLFor(r),
		})
		return
	}

	cid, _ := da.TokenSource.Credentials()
	configured := da.TokenSource.HasCredentials()
	connected := da.TokenSource.HasToken()

	var total, used uint64
	if connected && da.QuotaFn != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		if t, u, err := da.QuotaFn(ctx); err == nil {
			total, used = t, u
		}
		cancel()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"backend":           s.cfg.Backend,
		"supported":         true,
		"configured":        configured,
		"connected":         connected,
		"client_id_preview": maskClientID(cid),
		"root_folder":       da.RootFolder,
		"vault_enabled":     s.cfg.VaultEnabled,
		"callback_url":      s.callbackURLFor(r),
		"quota_total_bytes": total,
		"quota_used_bytes":  used,
	})
}

func (s *Server) handleGDriveCredentials(w http.ResponseWriter, r *http.Request) {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		writeErr(w, http.StatusBadRequest, "Google Drive backend is not active (currently running memory backend).")
		return
	}

	var req struct {
		ClientSecretJSON string `json:"client_secret_json"`
		ClientID         string `json:"client_id"`
		ClientSecret     string `json:"client_secret"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	var cid, csec string
	if strings.TrimSpace(req.ClientSecretJSON) != "" {
		creds, err := gdrive.ParseClientCredentialsJSON([]byte(req.ClientSecretJSON))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Invalid client_secret.json file. Download a Desktop App or Web OAuth client JSON from Google Cloud Console.")
			return
		}
		cid, csec = creds.ClientID, creds.ClientSecret
	} else {
		cid = strings.TrimSpace(req.ClientID)
		csec = strings.TrimSpace(req.ClientSecret)
		if cid == "" || csec == "" {
			writeErr(w, http.StatusBadRequest, "Provide either client_secret.json or both client_id and client_secret.")
			return
		}
		if len(cid) > 256 || len(csec) > 256 {
			writeErr(w, http.StatusBadRequest, "Credentials exceed maximum length.")
			return
		}
	}

	da.TokenSource.SetCredentials(cid, csec)
	if da.PersistCredsFn != nil {
		if err := da.PersistCredsFn(r.Context(), cid, csec); err != nil {
			s.internalErr(w, r, "failed to persist OAuth credentials", err)
			return
		}
	} else if da.CredsFilePath != "" {
		if err := SaveClientCredsFile(da.CredsFilePath, cid, csec); err != nil {
			s.internalErr(w, r, "failed to save OAuth credentials", err)
			return
		}
	}

	s.audit(r, "gdrive.credentials.save", "client_id_preview", maskClientID(cid))
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":        true,
		"client_id_preview": maskClientID(cid),
	})
}

func (s *Server) handleGDriveOAuthStart(w http.ResponseWriter, r *http.Request) {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		writeErr(w, http.StatusBadRequest, "Google Drive backend is not active.")
		return
	}
	cid, _ := da.TokenSource.Credentials()
	if !da.TokenSource.HasCredentials() {
		writeErr(w, http.StatusBadRequest, "Save your Google OAuth credentials first.")
		return
	}

	var req struct {
		Mode string `json:"mode"` // "auto" (direct callback) or "manual" (localhost redirect for Desktop App over LAN)
	}
	_ = decodeJSON(r, &req)

	redirectURI := s.callbackURLFor(r)
	mode := "auto"
	if req.Mode == "manual" {
		mode = "manual"
		redirectURI = "http://127.0.0.1"
	}

	verifier, challenge, err := gdrive.GeneratePKCE()
	if err != nil {
		s.internalErr(w, r, "failed to generate PKCE challenge", err)
		return
	}
	var stateRaw [16]byte
	if _, err := rand.Read(stateRaw[:]); err != nil {
		s.internalErr(w, r, "failed to generate OAuth state", err)
		return
	}
	state := hex.EncodeToString(stateRaw[:])

	sessHash, hasSess := requestSessionHash(r)
	if !hasSess {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}

	da.mu.Lock()
	if da.pending == nil {
		da.pending = make(map[string]pendingOAuth)
	}
	now := time.Now().UTC()
	for k, v := range da.pending {
		if now.After(v.expires) {
			delete(da.pending, k)
		}
	}
	da.pending[state] = pendingOAuth{
		verifier:    verifier,
		redirectURI: redirectURI,
		sessionHash: sessHash,
		expires:     now.Add(oauthPendingTTL),
	}
	da.mu.Unlock()

	authURL := gdrive.AuthURL(cid, redirectURI, state, challenge)
	s.audit(r, "gdrive.oauth.start", "mode", mode)
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_url":     authURL,
		"redirect_uri": redirectURI,
		"state":        state,
		"mode":         mode,
	})
}

func (s *Server) completeOAuthExchange(ctx context.Context, callerSessionHash [32]byte, state, code string) error {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		return errors.New("Google Drive backend is not active")
	}

	da.mu.Lock()
	var matchedKey string
	var p pendingOAuth
	now := time.Now().UTC()
	if state != "" {
		if cand, ok := da.pending[state]; ok && now.Before(cand.expires) {
			if subtle.ConstantTimeCompare(cand.sessionHash[:], callerSessionHash[:]) == 1 {
				matchedKey = state
				p = cand
			}
		}
	} else {
		// Allow bare authorization code paste when exactly one active pending flow belongs to this session.
		var sessionMatches int
		for k, cand := range da.pending {
			if now.Before(cand.expires) && subtle.ConstantTimeCompare(cand.sessionHash[:], callerSessionHash[:]) == 1 {
				matchedKey = k
				p = cand
				sessionMatches++
			}
		}
		if sessionMatches != 1 {
			matchedKey = ""
		}
	}
	if matchedKey != "" {
		delete(da.pending, matchedKey)
	}
	da.mu.Unlock()

	if matchedKey == "" {
		return errors.New("OAuth session expired or state mismatch. Click Sign in with Google again.")
	}
	if state != "" && subtle.ConstantTimeCompare([]byte(state), []byte(matchedKey)) != 1 {
		return errors.New("OAuth state mismatch")
	}

	tok, err := da.TokenSource.ExchangeWithClient(ctx, p.redirectURI, code, p.verifier)
	if err != nil {
		return fmt.Errorf("Google token exchange failed: %w", err)
	}
	if err := da.TokenSource.ApplyToken(ctx, tok); err != nil {
		return err
	}
	return nil
}

func (s *Server) handleGDriveOAuthCallback(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	sessHash, hasHash := requestSessionHash(r)
	if !ok || !hasHash {
		http.Redirect(w, r, "/?oauth_error=auth_required", http.StatusSeeOther)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, sess))
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		http.Redirect(w, r, "/?tab=settings&oauth_error="+url.QueryEscape(errParam), http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		http.Redirect(w, r, "/?tab=settings&oauth_error=missing_code", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.completeOAuthExchange(ctx, sessHash, state, code); err != nil {
		s.logger.Warn("webui gdrive callback failed", "err", err)
		http.Redirect(w, r, "/?tab=settings&oauth_error=exchange_failed", http.StatusSeeOther)
		return
	}
	s.audit(r, "gdrive.oauth.connected", "via", "callback")
	http.Redirect(w, r, "/?tab=settings&oauth=connected", http.StatusSeeOther)
}

func (s *Server) handleGDriveOAuthComplete(w http.ResponseWriter, r *http.Request) {
	sessHash, ok := requestSessionHash(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		Input string `json:"input"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	raw := strings.TrimSpace(req.Input)
	if raw == "" {
		writeErr(w, http.StatusBadRequest, "Paste the redirected URL or authorization code from Google.")
		return
	}

	var code, state string
	if strings.Contains(raw, "://") || strings.Contains(raw, "code=") {
		u, err := url.Parse(raw)
		if err == nil {
			code = strings.TrimSpace(u.Query().Get("code"))
			state = strings.TrimSpace(u.Query().Get("state"))
			if errParam := u.Query().Get("error"); errParam != "" {
				writeErr(w, http.StatusBadRequest, "Google returned an error: "+errParam)
				return
			}
		}
	}
	if code == "" {
		code = raw
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.completeOAuthExchange(ctx, sessHash, state, code); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.audit(r, "gdrive.oauth.connected", "via", "manual")
	writeJSON(w, http.StatusOK, map[string]any{"connected": true})
}

func (s *Server) handleGDriveTest(w http.ResponseWriter, r *http.Request) {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		writeErr(w, http.StatusBadRequest, "Google Drive backend is not active.")
		return
	}
	if !da.TokenSource.HasToken() {
		writeErr(w, http.StatusBadRequest, "Google Drive is not authorized yet.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if da.PingFn != nil {
		if err := da.PingFn(ctx); err != nil {
			writeErr(w, http.StatusBadGateway, "Connection check failed. Try re-authorizing Google Drive.")
			s.logger.Warn("webui gdrive ping failed", "err", err)
			return
		}
	}
	var total, used uint64
	if da.QuotaFn != nil {
		if t, u, err := da.QuotaFn(ctx); err == nil {
			total, used = t, u
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"quota_total_bytes": total,
		"quota_used_bytes":  used,
	})
}

func (s *Server) handleGDriveDisconnect(w http.ResponseWriter, r *http.Request) {
	da := s.cfg.DriveAuth
	if da == nil || da.TokenSource == nil {
		writeErr(w, http.StatusBadRequest, "Google Drive backend is not active.")
		return
	}
	if err := da.TokenSource.ClearToken(r.Context()); err != nil {
		s.internalErr(w, r, "failed to clear OAuth token", err)
		return
	}
	s.audit(r, "gdrive.oauth.disconnected")
	writeJSON(w, http.StatusOK, map[string]any{"connected": false})
}
