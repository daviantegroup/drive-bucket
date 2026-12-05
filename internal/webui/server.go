package webui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/nbd"
	"github.com/daviantegroup/drive-bucket/internal/s3"
	"github.com/daviantegroup/drive-bucket/internal/volumeplugin"
)

const (
	sessionCookieName = "dbkt_session"
	sessionTTL        = 12 * time.Hour
	maxSessions       = 1024

	csrfHeaderName  = "X-Requested-With"
	csrfHeaderValue = "drive-bucket-ui"
	csrfTokenHeader = "X-CSRF-Token"

	previewMaxBytes = 16 * 1024

	maxRetentionDays  = 3650
	minPresignSeconds = 60
	maxPresignSeconds = 7 * 24 * 3600
	maxStorageCap     = int64(1) << 60 // 1 EiB
	maxNameLen        = 255
	maxKeyLen         = 1024
	maxCredentialLen  = 256
	maxDeleteItems    = 1000

	maxLoginFailures   = 5
	loginFailureWindow = 15 * time.Minute
	loginLockout       = 15 * time.Minute

	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; " +
		"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	downloadContentSecurityPolicy = "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
)

// Raster image types that are safe to render inline in the object inspector.
// SVG, HTML, and other active content are always served as attachments.
var inlineSafeTypes = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/gif":  true,
	"image/webp": true,
	"image/avif": true,
}

// VolumeLister provides live Podman volume status to the Web Console.
type VolumeLister interface {
	ListVolumes() []volumeplugin.VolumeInfo
}

// Config configures the embedded PatternFly Web Console server.
type Config struct {
	Username            string
	Password            string
	Version             string
	Commit              string
	Backend             string
	VaultEnabled        bool
	S3ListenAddr        string
	PublicS3URL         string
	S3Region            string
	S3AccessKey         string
	S3SecretKey         string
	S3Auth              *s3.Authenticator
	S3KeysPath          string
	S3TLSEnabled        bool
	UITLSEnabled        bool
	TrustProxy          bool
	NBDEnabled          bool
	NBDListenAddr       string
	NBDPublicHost       string
	NBDBlockSize        int64
	NBDServer           *nbd.MultiServer
	VolumePluginEnabled bool
	VolumeLister        VolumeLister
	DriveAuth           *DriveAuth
	MaxUploadBytes      int64
	Logger              *slog.Logger
}

type session struct {
	username  string
	csrfToken string
	expires   time.Time
}

type sessionCtxKey struct{}

type staticAsset struct {
	body         []byte
	gzipped      []byte
	contentType  string
	cacheControl string
	etag         string
}

// Server serves the embedded PatternFly v6 Admin Console and its JSON REST API.
type Server struct {
	eng    *engine.Engine
	reg    *metrics.Registry
	cfg    Config
	logger *slog.Logger
	mux    *http.ServeMux
	assets map[string]*staticAsset

	userHash [32]byte
	passVer  passwordVerifier
	limiter  *loginLimiter

	sessMu   sync.RWMutex
	sessions map[string]session
}

// New creates a new Web Console HTTP handler backed by the embedded build output.
func New(eng *engine.Engine, reg *metrics.Registry, cfg Config) (*Server, error) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return nil, fmt.Errorf("webui: embed dist: %w", err)
	}
	return newWithFS(eng, reg, cfg, sub)
}

func newWithFS(eng *engine.Engine, reg *metrics.Registry, cfg Config, fsys fs.FS) (*Server, error) {
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("webui: username and password are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = 5 * 1024 * 1024 * 1024 // 5 GiB
	}
	if cfg.S3Region == "" {
		cfg.S3Region = "us-east-1"
	}

	pv, err := newPasswordVerifier(cfg.Password)
	if err != nil {
		return nil, err
	}

	s := &Server{
		eng:      eng,
		reg:      reg,
		cfg:      cfg,
		logger:   cfg.Logger,
		mux:      http.NewServeMux(),
		userHash: sha256.Sum256([]byte(cfg.Username)),
		passVer:  pv,
		limiter:  &loginLimiter{entries: make(map[string]*loginAttempts)},
		sessions: make(map[string]session),
	}
	if err := s.loadAssets(fsys); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	if s.isHTTPS(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}

	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
		if isUnsafeMethod(r.Method) && !s.sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "cross-origin request blocked")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Auth endpoints (CSRF header required on state-changing calls, including login)
	s.mux.HandleFunc("POST /api/auth/login", s.requireCSRF(s.handleLogin))
	s.mux.HandleFunc("POST /api/auth/logout", s.requireCSRF(s.handleLogout))
	s.mux.HandleFunc("GET /api/auth/me", s.handleMe)

	// Overview & actions
	s.mux.HandleFunc("GET /api/overview", s.requireAuth(s.handleOverview))
	s.mux.HandleFunc("POST /api/storage/cap", s.requireAuth(s.requireCSRF(s.handleSetStorageCap)))
	s.mux.HandleFunc("POST /api/actions/backup-catalog", s.requireAuth(s.requireCSRF(s.handleBackupCatalog)))
	s.mux.HandleFunc("POST /api/actions/restore-catalog", s.requireAuth(s.requireCSRF(s.handleRestoreCatalog)))
	s.mux.HandleFunc("POST /api/actions/sweep-expired", s.requireAuth(s.requireCSRF(s.handleSweepExpired)))

	// Scoped S3 Access Keys
	s.mux.HandleFunc("GET /api/s3-keys", s.requireAuth(s.handleListS3Keys))
	s.mux.HandleFunc("POST /api/s3-keys", s.requireAuth(s.requireCSRF(s.handleCreateS3Key)))
	s.mux.HandleFunc("DELETE /api/s3-keys/{accessKey}", s.requireAuth(s.requireCSRF(s.handleDeleteS3Key)))

	// Buckets
	s.mux.HandleFunc("GET /api/buckets", s.requireAuth(s.handleListBuckets))
	s.mux.HandleFunc("POST /api/buckets", s.requireAuth(s.requireCSRF(s.handleCreateBucket)))
	s.mux.HandleFunc("DELETE /api/buckets/{name}", s.requireAuth(s.requireCSRF(s.handleDeleteBucket)))
	s.mux.HandleFunc("PUT /api/buckets/{name}/retention", s.requireAuth(s.requireCSRF(s.handleSetRetention)))

	// Files
	s.mux.HandleFunc("GET /api/files", s.requireAuth(s.handleListFiles))
	s.mux.HandleFunc("POST /api/files/folder", s.requireAuth(s.requireCSRF(s.handleCreateFolder)))
	s.mux.HandleFunc("POST /api/files/upload", s.requireAuth(s.requireCSRF(s.handleUploadFile)))
	s.mux.HandleFunc("GET /api/files/download", s.requireAuth(s.handleDownloadFile))
	s.mux.HandleFunc("GET /api/files/preview", s.requireAuth(s.handlePreviewFile))
	s.mux.HandleFunc("POST /api/files/rename", s.requireAuth(s.requireCSRF(s.handleRenameFile)))
	s.mux.HandleFunc("POST /api/files/delete", s.requireAuth(s.requireCSRF(s.handleDeleteFiles)))
	s.mux.HandleFunc("POST /api/files/presign", s.requireAuth(s.requireCSRF(s.handlePresignFile)))

	// Volumes
	s.mux.HandleFunc("GET /api/volumes", s.requireAuth(s.handleListVolumes))

	// Virtual Drives (Multi-VM NBD Storage Pool)
	s.mux.HandleFunc("GET /api/drives", s.requireAuth(s.handleListDrives))
	s.mux.HandleFunc("POST /api/drives", s.requireAuth(s.requireCSRF(s.handleCreateDrive)))
	s.mux.HandleFunc("PUT /api/drives/{name}", s.requireAuth(s.requireCSRF(s.handleUpdateDrive)))
	s.mux.HandleFunc("POST /api/drives/{name}/detach", s.requireAuth(s.requireCSRF(s.handleDetachDrive)))
	s.mux.HandleFunc("DELETE /api/drives/{name}", s.requireAuth(s.requireCSRF(s.handleDeleteDrive)))

	// Google Drive OAuth2 PKCE setup
	s.mux.HandleFunc("GET /api/gdrive/status", s.requireAuth(s.handleGDriveStatus))
	s.mux.HandleFunc("POST /api/gdrive/credentials", s.requireAuth(s.requireCSRF(s.handleGDriveCredentials)))
	s.mux.HandleFunc("POST /api/gdrive/oauth/start", s.requireAuth(s.requireCSRF(s.handleGDriveOAuthStart)))
	s.mux.HandleFunc("GET /api/gdrive/oauth/callback", s.handleGDriveOAuthCallback)
	s.mux.HandleFunc("POST /api/gdrive/oauth/complete", s.requireAuth(s.requireCSRF(s.handleGDriveOAuthComplete)))
	s.mux.HandleFunc("POST /api/gdrive/test", s.requireAuth(s.requireCSRF(s.handleGDriveTest)))
	s.mux.HandleFunc("POST /api/gdrive/disconnect", s.requireAuth(s.requireCSRF(s.handleGDriveDisconnect)))

	// Embedded SPA assets with client-route fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

// --- Static assets (precompressed, ETag-aware) ---

func (s *Server) loadAssets(fsys fs.FS) error {
	s.assets = make(map[string]*staticAsset)
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasPrefix(path.Base(p), ".") {
			return nil
		}
		body, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		a := &staticAsset{
			body:         body,
			etag:         `"` + hex.EncodeToString(sum[:12]) + `"`,
			contentType:  mime.TypeByExtension(path.Ext(p)),
			cacheControl: "no-cache",
		}
		if a.contentType == "" {
			a.contentType = http.DetectContentType(body)
		}
		if strings.HasPrefix(p, "assets/") {
			a.cacheControl = "public, max-age=31536000, immutable"
		}
		if isCompressible(p) && len(body) >= 1024 {
			var buf bytes.Buffer
			zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if err != nil {
				return err
			}
			if _, err := zw.Write(body); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			if buf.Len() < len(body) {
				a.gzipped = buf.Bytes()
			}
		}
		s.assets[p] = a
		return nil
	})
	if err != nil {
		return fmt.Errorf("webui: load assets: %w", err)
	}
	if _, ok := s.assets["index.html"]; !ok {
		s.logger.Warn("web console assets are not built; run: cd web && npm ci && npm run build")
	}
	return nil
}

func isCompressible(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".html", ".svg", ".json", ".txt", ".xml", ".map":
		return true
	}
	return false
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "" {
		p = "index.html"
	}
	a, ok := s.assets[p]
	if !ok {
		// Missing hashed assets or files must 404 (never return HTML for a .js request).
		if strings.HasPrefix(p, "assets/") || path.Ext(p) != "" {
			http.NotFound(w, r)
			return
		}
		if a, ok = s.assets["index.html"]; !ok {
			http.Error(w, "web console assets are not built", http.StatusServiceUnavailable)
			return
		}
	}

	h := w.Header()
	h.Set("Content-Type", a.contentType)
	h.Set("Cache-Control", a.cacheControl)
	h.Set("ETag", a.etag)
	h.Add("Vary", "Accept-Encoding")

	if inm := r.Header.Get("If-None-Match"); inm != "" && spaETagMatches(inm, a.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	body := a.body
	if a.gzipped != nil && acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		body = a.gzipped
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		enc = strings.TrimSpace(enc)
		if !strings.EqualFold(enc, "gzip") && enc != "*" {
			continue
		}
		if _, q, found := strings.Cut(strings.ReplaceAll(params, " ", ""), "q="); found {
			if v, err := strconv.ParseFloat(q, 64); err == nil && v <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

// --- Authentication, sessions & rate limiting ---

type loginAttempts struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginAttempts
}

func (l *loginLimiter) lockedFor(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[ip]; ok && now.Before(e.lockedUntil) {
		return e.lockedUntil.Sub(now)
	}
	return 0
}

func (l *loginLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 10000 {
		for k, e := range l.entries {
			if now.After(e.lockedUntil) && now.Sub(e.windowStart) > loginFailureWindow {
				delete(l.entries, k)
			}
		}
	}
	e, ok := l.entries[ip]
	if !ok || now.Sub(e.windowStart) > loginFailureWindow {
		e = &loginAttempts{windowStart: now}
		l.entries[ip] = e
	}
	e.failures++
	if e.failures >= maxLoginFailures {
		e.lockedUntil = now.Add(loginLockout)
		e.failures = 0
		e.windowStart = now
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func spaETagMatches(hdr, targetETag string) bool {
	for _, tok := range strings.Split(hdr, ",") {
		t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tok), "W/"))
		if t == "*" || t == targetETag {
			return true
		}
	}
	return false
}

func (s *Server) checkCredentials(username, password string) bool {
	uh := sha256.Sum256([]byte(username))
	userOK := subtle.ConstantTimeCompare(uh[:], s.userHash[:])
	passOK := 0
	if s.passVer.verify(password) {
		passOK = 1
	}
	return userOK&passOK == 1
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now().UTC()

	if wait := s.limiter.lockedFor(ip, now); wait > 0 {
		mins := int(math.Ceil(wait.Minutes()))
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		s.logger.Warn("webui sign-in blocked by rate limit", "ip", ip)
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Too many failed sign-in attempts. Try again in %d minute(s).", mins))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Username == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "username and password are required")
		return
	}
	if len(req.Username) > maxCredentialLen || len(req.Password) > maxCredentialLen {
		writeErr(w, http.StatusBadRequest, "username or password is too long")
		return
	}
	if !s.checkCredentials(req.Username, req.Password) {
		s.limiter.recordFailure(ip, now)
		s.logger.Warn("webui sign-in failed", "ip", ip)
		writeErr(w, http.StatusUnauthorized, "Invalid username or password.")
		return
	}
	s.limiter.reset(ip)

	var raw [32]byte
	var csrfRaw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		s.internalErr(w, r, "failed to create session", err)
		return
	}
	if _, err := io.ReadFull(rand.Reader, csrfRaw[:]); err != nil {
		s.internalErr(w, r, "failed to create csrf token", err)
		return
	}
	tok := hex.EncodeToString(raw[:])
	csrfTok := hex.EncodeToString(csrfRaw[:])
	exp := now.Add(sessionTTL)

	s.sessMu.Lock()
	for k, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxSessions {
		var oldestKey string
		var oldest time.Time
		for k, v := range s.sessions {
			if oldestKey == "" || v.expires.Before(oldest) {
				oldestKey, oldest = k, v.expires
			}
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[tok] = session{username: req.Username, csrfToken: csrfTok, expires: exp}
	s.sessMu.Unlock()

	// SameSite=Lax allows top-level GET redirects back from Google's OAuth2 consent page
	// (/api/gdrive/oauth/callback) to carry the session cookie, while every mutating API route
	// remains triple-gated by Origin/Sec-Fetch-Site, X-Requested-With, and per-session X-CSRF-Token.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(r),
	})
	s.logger.Info("webui sign-in", "user", req.Username, "ip", ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      req.Username,
		"csrf_token":    csrfTok,
		"version":       s.cfg.Version,
		"commit":        s.cfg.Commit,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.currentSession(r); ok {
		got := r.Header.Get(csrfTokenHeader)
		if sess.csrfToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrfToken)) != 1 {
			writeErr(w, http.StatusForbidden, "invalid or missing CSRF token")
			return
		}
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			s.sessMu.Lock()
			delete(s.sessions, c.Value)
			s.sessMu.Unlock()
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	resp := map[string]any{
		"authenticated": ok,
		"version":       s.cfg.Version,
		"commit":        s.cfg.Commit,
	}
	if ok {
		resp["username"] = sess.username
		resp["csrf_token"] = sess.csrfToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) currentSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return session{}, false
	}
	s.sessMu.RLock()
	sess, ok := s.sessions[c.Value]
	s.sessMu.RUnlock()
	if !ok {
		return session{}, false
	}
	if time.Now().UTC().After(sess.expires) {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
		return session{}, false
	}
	return sess, true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, sess)))
	}
}

func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(csrfHeaderName) != csrfHeaderValue {
			writeErr(w, http.StatusForbidden, "missing required CSRF header")
			return
		}
		if sess, ok := r.Context().Value(sessionCtxKey{}).(session); ok {
			got := r.Header.Get(csrfTokenHeader)
			if sess.csrfToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrfToken)) != 1 {
				writeErr(w, http.StatusForbidden, "invalid or missing CSRF token")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) audit(r *http.Request, action string, attrs ...any) {
	var user string
	if sess, ok := r.Context().Value(sessionCtxKey{}).(session); ok {
		user = sess.username
	}
	base := []any{"user", user, "ip", s.clientIP(r), "action", action}
	s.logger.Info("webui audit", append(base, attrs...)...)
}

// --- Overview & telemetry ---

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	switch window {
	case "15m", "1h", "24h":
	default:
		window = "1h"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	usedBytes := uint64(max(0, s.eng.TotalUsedBytes()))
	maxCap := s.eng.MaxStorageBytes()
	var capBytes uint64
	autoDetected := false
	if maxCap > 0 {
		capBytes = uint64(maxCap)
	} else if total, qUsed, ok := s.eng.StorageQuota(ctx); ok && total > 0 {
		capBytes = total
		if qUsed > usedBytes {
			usedBytes = qUsed
		}
		autoDetected = true
	}

	var dailyUsed, dailyCap int64
	if s.reg.QuotaStatsFn != nil {
		dailyUsed, dailyCap = s.reg.QuotaStatsFn()
	}
	var cacheUsed, cacheMax int64
	var cacheItems int
	if s.reg.CacheStatsFn != nil {
		cacheUsed, cacheMax, cacheItems = s.reg.CacheStatsFn()
	}
	hits := s.reg.CacheHits.Load()
	misses := s.reg.CacheMisses.Load()
	var hitRatio float64
	if hits+misses > 0 {
		hitRatio = float64(hits) / float64(hits+misses) * 100
	}
	series, curDown, curUp := s.reg.ThroughputSeries(window)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":               s.cfg.Version,
		"commit":                s.cfg.Commit,
		"backend":               s.cfg.Backend,
		"vault_enabled":         s.cfg.VaultEnabled,
		"kms_provider":          s.eng.CipherProvider(),
		"active_key_id":         s.eng.ActiveKeyID(),
		"envelope_mode":         s.eng.EnvelopeMode(),
		"s3_tls_enabled":        s.cfg.S3TLSEnabled,
		"ui_tls_enabled":        s.cfg.UITLSEnabled,
		"nbd_enabled":           s.cfg.NBDEnabled,
		"nbd_addr":              s.cfg.NBDListenAddr,
		"pool":                  s.eng.PoolSummary(ctx),
		"s3_addr":               s.cfg.S3ListenAddr,
		"public_s3_url":         s.resolveS3URL(r),
		"region":                s.cfg.S3Region,
		"volume_plugin_enabled": s.cfg.VolumePluginEnabled,
		"max_upload_bytes":      s.cfg.MaxUploadBytes,
		"server_time_unix":      time.Now().UTC().Unix(),
		"storage": map[string]any{
			"used_bytes":        usedBytes,
			"cap_bytes":         capBytes,
			"auto_detected":     autoDetected,
			"max_storage_bytes": maxCap,
		},
		"daily_upload": map[string]any{
			"used_bytes":      dailyUsed,
			"cap_bytes":       dailyCap,
			"pending_uploads": s.reg.PendingUploads.Load(),
		},
		"cache": map[string]any{
			"used_bytes": cacheUsed,
			"max_bytes":  cacheMax,
			"items":      cacheItems,
			"hits":       hits,
			"misses":     misses,
			"hit_ratio":  hitRatio,
		},
		"throughput": map[string]any{
			"window":           window,
			"current_down_bps": curDown,
			"current_up_bps":   curUp,
			"series":           series,
		},
		"health": map[string]any{
			"s3_healthy":               true,
			"active_mounts":            s.reg.ActiveMounts.Load(),
			"vault_enabled":            s.cfg.VaultEnabled,
			"last_catalog_backup_unix": s.reg.LastCatalogBackup.Load(),
			"s3_requests_total":        s.reg.S3RequestsTotal.Load(),
			"writeback_failed":         s.reg.WriteBackFailed.Load(),
		},
	})
}

func (s *Server) handleSetStorageCap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MaxStorageBytes int64 `json:"max_storage_bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.MaxStorageBytes < 0 || req.MaxStorageBytes > maxStorageCap {
		writeErr(w, http.StatusBadRequest, "max_storage_bytes must be between 0 (auto-detect) and 1 EiB")
		return
	}
	if allocated := s.eng.TotalAllocatedDriveBytes(); req.MaxStorageBytes > 0 && req.MaxStorageBytes < allocated {
		writeErr(w, http.StatusConflict, "cannot lower storage cap below currently allocated virtual drives")
		return
	}
	s.eng.SetMaxStorageBytes(req.MaxStorageBytes)
	if meta := s.eng.Meta(); meta != nil {
		_ = meta.SetConfigValue("storage_cap_bytes", []byte(strconv.FormatInt(req.MaxStorageBytes, 10)))
	}
	s.audit(r, "storage.cap.set", "max_storage_bytes", req.MaxStorageBytes)
	writeJSON(w, http.StatusOK, map[string]any{"max_storage_bytes": s.eng.MaxStorageBytes()})
}

func (s *Server) handleBackupCatalog(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.eng.BackupCatalog(ctx); err != nil {
		s.internalErr(w, r, "catalog backup failed; check server logs", err)
		return
	}
	now := time.Now().UTC().Unix()
	s.reg.LastCatalogBackup.Store(now)
	s.audit(r, "catalog.backup")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "last_catalog_backup_unix": now})
}

func (s *Server) handleRestoreCatalog(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.eng.RestoreCatalog(ctx); err != nil {
		s.internalErr(w, r, "catalog restore failed; ensure backup exists and master key/KMS matches", err)
		return
	}
	// Hydrate runtime state from restored SQLite catalog (storage cap, metrics history, managed S3 keys)
	if meta := s.eng.Meta(); meta != nil {
		if rawCap, ok, err := meta.GetConfigValue("storage_cap_bytes"); err == nil && ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(string(rawCap)), 10, 64); err == nil && n >= 0 {
				s.eng.SetMaxStorageBytes(n)
			}
		}
		if s.reg != nil {
			s.reg.AttachSQLiteHistory(meta)
		}
		if s.cfg.S3Auth != nil && s.eng.Cipher() != nil {
			if managed, err := LoadManagedS3KeysFromStore(meta, "", s.eng.Cipher()); err == nil {
				s.cfg.S3Auth.ReplaceManagedCredentials(managed)
			}
		}
	}
	var summaries map[string]metadata.BucketSummary
	if meta := s.eng.Meta(); meta != nil {
		summaries = meta.AllBucketSummaries()
	}
	buckets := s.eng.ListBuckets()
	var objCount int
	for _, b := range buckets {
		objCount += summaries[b.Name].ObjectCount
	}
	s.audit(r, "catalog.restore", "buckets", len(buckets), "objects", objCount)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"buckets": len(buckets),
		"objects": objCount,
	})
}

func (s *Server) handleSweepExpired(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	n, err := s.eng.SweepExpired(ctx)
	if err != nil {
		s.internalErr(w, r, "lifecycle sweep failed; check server logs", err)
		return
	}
	s.audit(r, "lifecycle.sweep", "deleted", n)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

// --- Buckets ---

func isDirMarker(key string) bool {
	base := path.Base(key)
	return base == ".keep" || base == ".dbkt-dir"
}

func (s *Server) handleListBuckets(w http.ResponseWriter, _ *http.Request) {
	type bucketResp struct {
		Name             string    `json:"name"`
		CreatedAt        time.Time `json:"created_at"`
		RetentionSeconds int64     `json:"retention_seconds"`
		Encrypted        bool      `json:"encrypted"`
		ObjectCount      int       `json:"object_count"`
		TotalBytes       int64     `json:"total_bytes"`
	}
	var summaries map[string]metadata.BucketSummary
	if meta := s.eng.Meta(); meta != nil {
		summaries = meta.AllBucketSummaries()
	}
	buckets := s.eng.ListBuckets()
	out := make([]bucketResp, 0, len(buckets))
	for _, b := range buckets {
		sum := summaries[b.Name]
		out = append(out, bucketResp{
			Name:             b.Name,
			CreatedAt:        b.CreatedAt,
			RetentionSeconds: b.RetentionSeconds,
			Encrypted:        b.Encrypted,
			ObjectCount:      sum.ObjectCount,
			TotalBytes:       sum.TotalBytes,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": out})
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		RetentionDays int    `json:"retention_days"`
		Encrypted     *bool  `json:"encrypted,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if err := metadata.ValidateBucketName(name); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid bucket name. Use 3-63 lowercase letters, numbers, dots, or hyphens, starting and ending with a letter or number.")
		return
	}
	if req.RetentionDays < 0 || req.RetentionDays > maxRetentionDays {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("retention_days must be between 0 and %d", maxRetentionDays))
		return
	}
	encrypted := true
	if req.Encrypted != nil {
		encrypted = *req.Encrypted
	}
	if err := s.eng.CreateBucketWithOptions(name, encrypted); err != nil {
		if errors.Is(err, metadata.ErrBucketExists) {
			writeErr(w, http.StatusConflict, "A bucket with this name already exists.")
			return
		}
		if errors.Is(err, metadata.ErrInvalidBucketName) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.internalErr(w, r, "failed to create bucket", err)
		return
	}
	if req.RetentionDays > 0 {
		if err := s.eng.SetBucketRetention(name, time.Duration(req.RetentionDays)*24*time.Hour); err != nil {
			s.logger.Warn("webui: set retention on new bucket failed", "bucket", name, "err", err)
		}
	}
	s.audit(r, "bucket.create", "bucket", name, "retention_days", req.RetentionDays, "encrypted", encrypted)
	writeJSON(w, http.StatusCreated, map[string]any{"name": name, "encrypted": encrypted})
}

func (s *Server) rejectSystemBucket(w http.ResponseWriter, name string) bool {
	if s.eng.IsSystemBucket(name) {
		writeErr(w, http.StatusForbidden, "system virtual drive bucket cannot be accessed or modified directly")
		return true
	}
	return false
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.rejectSystemBucket(w, name) {
		return
	}

	// Remove folder placeholder objects so "empty" buckets with only folders can be deleted.
	if objs, err := s.eng.ListObjects(name, ""); err == nil {
		for _, o := range objs {
			if !isDirMarker(o.Key) {
				writeErr(w, http.StatusConflict, "Bucket is not empty. Delete its files first.")
				return
			}
		}
		for _, o := range objs {
			_ = s.eng.DeleteObject(r.Context(), name, o.Key)
		}
	}

	if err := s.eng.DeleteBucket(name); err != nil {
		switch {
		case errors.Is(err, metadata.ErrBucketNotEmpty):
			writeErr(w, http.StatusConflict, "Bucket is not empty. Delete its files first.")
		case errors.Is(err, metadata.ErrBucketNotFound):
			writeErr(w, http.StatusNotFound, "bucket not found")
		default:
			s.internalErr(w, r, "failed to delete bucket", err)
		}
		return
	}
	s.audit(r, "bucket.delete", "bucket", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetRetention(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.rejectSystemBucket(w, name) {
		return
	}
	var req struct {
		RetentionDays int `json:"retention_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.RetentionDays < 0 || req.RetentionDays > maxRetentionDays {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("retention_days must be between 0 and %d", maxRetentionDays))
		return
	}
	if err := s.eng.SetBucketRetention(name, time.Duration(req.RetentionDays)*24*time.Hour); err != nil {
		if errors.Is(err, metadata.ErrBucketNotFound) {
			writeErr(w, http.StatusNotFound, "bucket not found")
			return
		}
		s.internalErr(w, r, "failed to update retention", err)
		return
	}
	s.audit(r, "bucket.retention.set", "bucket", name, "retention_days", req.RetentionDays)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Files ---

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	bucket := r.URL.Query().Get("bucket")
	if bucket == "" {
		writeErr(w, http.StatusBadRequest, "bucket is required")
		return
	}
	if s.rejectSystemBucket(w, bucket) {
		return
	}
	prefix := strings.TrimPrefix(r.URL.Query().Get("prefix"), "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	objs, err := s.eng.ListObjects(bucket, prefix)
	if err != nil {
		if errors.Is(err, metadata.ErrBucketNotFound) {
			writeErr(w, http.StatusNotFound, "bucket not found")
			return
		}
		s.internalErr(w, r, "failed to list files", err)
		return
	}

	type folderItem struct {
		Name   string `json:"name"`
		Prefix string `json:"prefix"`
		Count  int    `json:"count"`
	}
	type fileItem struct {
		Key          string    `json:"key"`
		Name         string    `json:"name"`
		Size         int64     `json:"size"`
		CipherSize   int64     `json:"cipher_size"`
		ETag         string    `json:"etag"`
		ContentType  string    `json:"content_type"`
		Synced       bool      `json:"synced"`
		Encrypted    bool      `json:"encrypted"`
		LastModified time.Time `json:"last_modified"`
	}

	folderCounts := make(map[string]int)
	files := make([]fileItem, 0)
	for _, o := range objs {
		rel := strings.TrimPrefix(o.Key, prefix)
		if rel == "" || isDirMarker(rel) && !strings.Contains(rel, "/") {
			continue
		}
		if idx := strings.IndexByte(rel, '/'); idx >= 0 {
			dir := rel[:idx]
			if _, exists := folderCounts[dir]; !exists {
				folderCounts[dir] = 0
			}
			if !isDirMarker(rel) {
				folderCounts[dir]++
			}
			continue
		}
		files = append(files, fileItem{
			Key:          o.Key,
			Name:         rel,
			Size:         o.Size,
			CipherSize:   o.CipherSize,
			ETag:         o.ETag,
			ContentType:  o.ContentType,
			Synced:       o.Synced,
			Encrypted:    o.Encrypted,
			LastModified: o.LastModified,
		})
	}

	folders := make([]folderItem, 0, len(folderCounts))
	for name, cnt := range folderCounts {
		folders = append(folders, folderItem{Name: name, Prefix: prefix + name + "/", Count: cnt})
	}
	sort.Slice(folders, func(i, j int) bool { return folders[i].Name < folders[j].Name })
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	writeJSON(w, http.StatusOK, map[string]any{
		"bucket":  bucket,
		"prefix":  prefix,
		"folders": folders,
		"files":   files,
	})
}

func (s *Server) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket string `json:"bucket"`
		Path   string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	clean := strings.Trim(strings.TrimSpace(req.Path), "/")
	if err := validateRelPath(clean); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid folder name: "+err.Error())
		return
	}
	if s.rejectSystemBucket(w, req.Bucket) {
		return
	}
	if !s.eng.BucketExists(req.Bucket) {
		writeErr(w, http.StatusNotFound, "bucket not found")
		return
	}
	if objs, err := s.eng.ListObjects(req.Bucket, clean+"/"); err == nil && len(objs) > 0 {
		writeErr(w, http.StatusConflict, "A folder with this name already exists.")
		return
	}
	if _, err := s.eng.PutObject(r.Context(), req.Bucket, clean+"/.keep", "application/x-directory", bytes.NewReader(nil)); err != nil {
		s.writeEngineErr(w, r, "failed to create folder", err)
		return
	}
	s.audit(r, "folder.create", "bucket", req.Bucket, "path", clean)
	writeJSON(w, http.StatusCreated, map[string]any{"prefix": clean + "/"})
}

func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	bucket := r.URL.Query().Get("bucket")
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	if bucket == "" {
		writeErr(w, http.StatusBadRequest, "bucket is required")
		return
	}
	if s.rejectSystemBucket(w, bucket) {
		return
	}
	if err := validateRelPath(key); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid file name: "+err.Error())
		return
	}
	if r.ContentLength > s.cfg.MaxUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("File exceeds the %s upload limit.", humanBytes(s.cfg.MaxUploadBytes)))
		return
	}
	ct := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || mt == "" {
		ct = mime.TypeByExtension(path.Ext(key))
	}
	if ct == "" {
		ct = "application/octet-stream"
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
	meta, err := s.eng.PutObject(r.Context(), bucket, key, ct, r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("File exceeds the %s upload limit.", humanBytes(s.cfg.MaxUploadBytes)))
			return
		}
		s.writeEngineErr(w, r, "upload failed", err)
		return
	}
	s.audit(r, "file.upload", "bucket", bucket, "key", key, "size", meta.Size)
	writeJSON(w, http.StatusCreated, meta)
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	bucket := r.URL.Query().Get("bucket")
	if s.rejectSystemBucket(w, bucket) {
		return
	}
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	meta, err := s.eng.HeadObject(bucket, key)
	if err != nil {
		writeErr(w, http.StatusNotFound, "object not found")
		return
	}

	mediaType, _, _ := mime.ParseMediaType(meta.ContentType)
	disposition := "attachment"
	contentType := meta.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if r.URL.Query().Get("inline") == "1" && inlineSafeTypes[mediaType] {
		disposition = "inline"
		contentType = mediaType
	}

	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", downloadContentSecurityPolicy)
	if cd := mime.FormatMediaType(disposition, map[string]string{"filename": path.Base(key)}); cd != "" {
		h.Set("Content-Disposition", cd)
	} else {
		h.Set("Content-Disposition", disposition)
	}
	h.Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	if _, err := s.eng.GetObject(r.Context(), bucket, key, w); err != nil {
		s.logger.Warn("webui download stream error", "bucket", bucket, "key", key, "err", err)
	}
}

func (s *Server) handlePreviewFile(w http.ResponseWriter, r *http.Request) {
	bucket := r.URL.Query().Get("bucket")
	if s.rejectSystemBucket(w, bucket) {
		return
	}
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	meta, err := s.eng.HeadObject(bucket, key)
	if err != nil {
		writeErr(w, http.StatusNotFound, "object not found")
		return
	}
	readLen := min(meta.Size, int64(previewMaxBytes))
	var buf bytes.Buffer
	if readLen > 0 {
		if _, err := s.eng.GetObjectRange(r.Context(), bucket, key, 0, readLen, &buf); err != nil {
			s.internalErr(w, r, "preview failed; check server logs", err)
			return
		}
	}
	raw := buf.Bytes()
	// Trim a possibly split trailing UTF-8 rune before validating.
	for i := 0; i < utf8.UTFMax && len(raw) > 0 && !utf8.Valid(raw); i++ {
		raw = raw[:len(raw)-1]
	}
	isText := utf8.Valid(raw) && !bytes.ContainsRune(raw, 0)
	text := ""
	if isText {
		text = string(raw)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key":          meta.Key,
		"size":         meta.Size,
		"content_type": meta.ContentType,
		"is_text":      isText,
		"truncated":    meta.Size > readLen,
		"text":         text,
	})
}

func (s *Server) handleRenameFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket string `json:"bucket"`
		OldKey string `json:"old_key"`
		NewKey string `json:"new_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	oldKey := strings.TrimPrefix(strings.TrimSpace(req.OldKey), "/")
	newKey := strings.TrimPrefix(strings.TrimSpace(req.NewKey), "/")
	if oldKey == "" || oldKey == newKey {
		writeErr(w, http.StatusBadRequest, "Enter a different name.")
		return
	}
	if err := validateRelPath(newKey); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid file name: "+err.Error())
		return
	}
	if s.rejectSystemBucket(w, req.Bucket) {
		return
	}
	meta, err := s.eng.HeadObject(req.Bucket, oldKey)
	if err != nil {
		writeErr(w, http.StatusNotFound, "source object not found")
		return
	}
	if _, err := s.eng.HeadObject(req.Bucket, newKey); err == nil {
		writeErr(w, http.StatusConflict, "An object with that name already exists.")
		return
	}

	pr, pw := io.Pipe()
	go func() {
		_, gErr := s.eng.GetObject(r.Context(), req.Bucket, oldKey, pw)
		_ = pw.CloseWithError(gErr)
	}()
	newMeta, err := s.eng.PutObject(r.Context(), req.Bucket, newKey, meta.ContentType, pr)
	_ = pr.CloseWithError(err)
	if err != nil {
		s.writeEngineErr(w, r, "rename failed", err)
		return
	}
	if err := s.eng.DeleteObject(r.Context(), req.Bucket, oldKey); err != nil {
		s.logger.Warn("webui rename cleanup failed", "bucket", req.Bucket, "old_key", oldKey, "err", err)
	}
	s.audit(r, "file.rename", "bucket", req.Bucket, "old_key", oldKey, "new_key", newKey)
	writeJSON(w, http.StatusOK, newMeta)
}

func (s *Server) handleDeleteFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket   string   `json:"bucket"`
		Keys     []string `json:"keys"`
		Prefixes []string `json:"prefixes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Keys)+len(req.Prefixes) == 0 {
		writeErr(w, http.StatusBadRequest, "nothing selected to delete")
		return
	}
	if len(req.Keys)+len(req.Prefixes) > maxDeleteItems {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("select at most %d items per delete", maxDeleteItems))
		return
	}
	if s.rejectSystemBucket(w, req.Bucket) {
		return
	}
	if !s.eng.BucketExists(req.Bucket) {
		writeErr(w, http.StatusNotFound, "bucket not found")
		return
	}

	deleted, failed := 0, 0
	del := func(key string) {
		if err := s.eng.DeleteObject(r.Context(), req.Bucket, key); err != nil {
			failed++
			s.logger.Warn("webui delete failed", "bucket", req.Bucket, "key", key, "err", err)
			return
		}
		deleted++
	}
	for _, k := range req.Keys {
		if k = strings.TrimPrefix(k, "/"); k != "" {
			del(k)
		}
	}
	for _, p := range req.Prefixes {
		cleanP := strings.TrimPrefix(p, "/")
		if cleanP == "" {
			continue
		}
		if !strings.HasSuffix(cleanP, "/") {
			cleanP += "/"
		}
		objs, err := s.eng.ListObjects(req.Bucket, cleanP)
		if err != nil {
			failed++
			continue
		}
		for _, o := range objs {
			del(o.Key)
		}
	}
	s.audit(r, "file.delete", "bucket", req.Bucket, "deleted", deleted, "failed", failed)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "failed": failed})
}

func (s *Server) handlePresignFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket         string `json:"bucket"`
		Key            string `json:"key"`
		ExpiresSeconds int64  `json:"expires_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ExpiresSeconds == 0 {
		req.ExpiresSeconds = 3600
	}
	if req.ExpiresSeconds < minPresignSeconds || req.ExpiresSeconds > maxPresignSeconds {
		writeErr(w, http.StatusBadRequest, "expires_seconds must be between 60 seconds and 7 days")
		return
	}
	if s.rejectSystemBucket(w, req.Bucket) {
		return
	}
	key := strings.TrimPrefix(req.Key, "/")
	if _, err := s.eng.HeadObject(req.Bucket, key); err != nil {
		writeErr(w, http.StatusNotFound, "object not found")
		return
	}

	segs := strings.Split(key, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	base := strings.TrimRight(s.resolveS3URL(r), "/")
	rawURL := base + "/" + url.PathEscape(req.Bucket) + "/" + strings.Join(segs, "/")
	ak, sk := s.cfg.S3AccessKey, s.cfg.S3SecretKey
	if s.cfg.S3Auth != nil {
		ak, sk = s.cfg.S3Auth.PresignReadOnlyCredentials()
	}
	signed, err := s3.PresignURL(rawURL, http.MethodGet, ak, sk, s.cfg.S3Region,
		time.Duration(req.ExpiresSeconds)*time.Second, time.Now().UTC())
	if err != nil {
		s.internalErr(w, r, "failed to sign URL", err)
		return
	}
	s.audit(r, "file.presign", "bucket", req.Bucket, "key", key, "expires_seconds", req.ExpiresSeconds)
	writeJSON(w, http.StatusOK, map[string]any{"url": signed, "expires_seconds": req.ExpiresSeconds})
}

// --- Volumes ---

func (s *Server) handleListVolumes(w http.ResponseWriter, _ *http.Request) {
	var vols []volumeplugin.VolumeInfo
	if s.cfg.VolumeLister != nil {
		vols = s.cfg.VolumeLister.ListVolumes()
	}
	if vols == nil {
		vols = []volumeplugin.VolumeInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"volume_plugin_enabled": s.cfg.VolumePluginEnabled,
		"volumes":               vols,
	})
}

// --- Helpers ---

// validateRelPath enforces safe object key / folder path rules for UI-created names.
func validateRelPath(p string) error {
	if p == "" {
		return errors.New("name is required")
	}
	if len(p) > maxKeyLen {
		return fmt.Errorf("path must be %d bytes or fewer", maxKeyLen)
	}
	if !utf8.ValidString(p) {
		return errors.New("name must be valid UTF-8")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return errors.New("name cannot contain empty path segments")
		case seg == "." || seg == "..":
			return errors.New(`name cannot be "." or ".."`)
		case len(seg) > maxNameLen:
			return fmt.Errorf("each name must be %d characters or fewer", maxNameLen)
		case strings.TrimSpace(seg) != seg:
			return errors.New("name cannot start or end with spaces")
		}
		for _, c := range seg {
			if unicode.IsControl(c) {
				return errors.New("name cannot contain control characters")
			}
		}
	}
	return nil
}

func (s *Server) writeEngineErr(w http.ResponseWriter, r *http.Request, msg string, err error) {
	switch {
	case errors.Is(err, metadata.ErrBucketNotFound):
		writeErr(w, http.StatusNotFound, "bucket not found")
	case errors.Is(err, metadata.ErrInvalidObjectKey):
		writeErr(w, http.StatusBadRequest, "invalid object name")
	case errors.Is(err, engine.ErrStorageQuotaExceeded):
		writeErr(w, http.StatusInsufficientStorage, "The configured storage quota is full.")
	default:
		s.internalErr(w, r, msg+"; check server logs", err)
	}
}

func (s *Server) internalErr(w http.ResponseWriter, r *http.Request, msg string, err error) {
	s.logger.Error("webui request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	writeErr(w, http.StatusInternalServerError, msg)
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.cfg.TrustProxy && strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https") {
		return true
	}
	return false
}

func (s *Server) resolveS3URL(r *http.Request) string {
	if s.cfg.PublicS3URL != "" {
		return s.cfg.PublicS3URL
	}
	scheme := "http"
	if s.cfg.S3TLSEnabled {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.TrustProxy {
		if fwd := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fwd != "" {
			host = fwd
		}
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port := "9000"
	if _, p, err := net.SplitHostPort(s.cfg.S3ListenAddr); err == nil && p != "" {
		port = p
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func isUnsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// sameOrigin rejects browser requests whose Origin does not match the requested host.
// Requests without an Origin header (CLI tools) fall back to Sec-Fetch-Site.
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") != "cross-site"
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if s.cfg.TrustProxy {
		if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" && strings.EqualFold(u.Host, strings.TrimSpace(strings.Split(fwd, ",")[0])) {
			return true
		}
	}
	return false
}

// clientIP returns the address used for login rate limiting and audit logs. When TrustProxy is
// enabled it prefers X-Real-IP (set by the proxy itself), otherwise the RIGHTMOST X-Forwarded-For
// hop, i.e. the address the trusted proxy actually observed. The leftmost XFF entry is supplied
// by the client and must never be trusted (it would allow rate-limit bypass and log spoofing).
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			if ip := net.ParseIP(xrip); ip != nil {
				return ip.String()
			}
		}
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			hops := strings.Split(strings.Join(xff, ","), ",")
			for i := len(hops) - 1; i >= 0; i-- {
				if ip := net.ParseIP(strings.TrimSpace(hops[i])); ip != nil {
					return ip.String()
				}
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
