package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestVaultAppRoleAndKVv2RoundTrip(t *testing.T) {
	var mu sync.Mutex
	store := make(map[string]map[string]any)
	issuedToken := "hvs.test-approle-token"

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role_id"] != "role-123" || in["secret_id"] != "secret-456" {
			http.Error(w, "unauthorized", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   issuedToken,
				"lease_duration": 3600,
			},
		})
	})
	mux.HandleFunc("/v1/secret/data/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != issuedToken {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Vault-Namespace") != "homelab" {
			http.Error(w, "missing namespace", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			store[r.URL.Path] = body.Data
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := store[r.URL.Path]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": data},
			})
		}
	})

	client, err := New(Config{
		Address:    "https://vault.local:8200",
		Namespace:  "homelab",
		Mount:      "secret",
		RoleID:     "role-123",
		SecretID:   "secret-456",
		HTTPClient: &http.Client{Transport: handlerTransport{h: mux}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if _, err := client.ReadKV(ctx, "drive-bucket/config"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	want := map[string]string{
		"master_key_hex": "0123456789abcdef",
		"s3_access_key":  "DBKT_vault_ak",
	}
	if err := client.WriteKV(ctx, "drive-bucket/config", want); err != nil {
		t.Fatalf("WriteKV failed: %v", err)
	}

	got, err := client.ReadKV(ctx, "drive-bucket/config")
	if err != nil {
		t.Fatalf("ReadKV failed: %v", err)
	}
	if got["master_key_hex"] != want["master_key_hex"] || got["s3_access_key"] != want["s3_access_key"] {
		t.Fatalf("KV mismatch: got %+v want %+v", got, want)
	}
}

func TestVaultPeriodicTokenRenewalAndAppRoleFallback(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// Part A: Static periodic token (no AppRole configured) renews via /v1/auth/token/renew-self.
	var renewCalls atomic.Int64
	muxPeriodic := http.NewServeMux()
	muxPeriodic.HandleFunc("/v1/auth/token/renew-self", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.periodic-tok" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		renewCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "hvs.periodic-tok",
				"lease_duration": 600,
			},
		})
	})
	muxPeriodic.HandleFunc("/v1/secret/data/drive-bucket/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.periodic-tok" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"k": "v"}},
		})
	})

	periodicClient, err := New(Config{
		Address:    "https://vault.local:8200",
		Token:      "hvs.periodic-tok",
		HTTPClient: &http.Client{Transport: handlerTransport{h: muxPeriodic}},
		NowFunc:    nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := periodicClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatalf("initial ReadKV failed: %v", err)
	}
	if renewCalls.Load() != 1 {
		t.Fatalf("expected initial periodic lease discovery renew-self=1, got %d", renewCalls.Load())
	}
	// Within lease window (+5m of 10m lease): zero additional renew-self calls.
	advance(5 * time.Minute)
	if _, err := periodicClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatal(err)
	}
	if renewCalls.Load() != 1 {
		t.Fatalf("expected 0 extra renew calls mid-lease, got %d", renewCalls.Load())
	}
	// Approaching expiry (+4m -> 9m elapsed of 10m lease): renews via renew-self instead of failing!
	advance(4 * time.Minute)
	if _, err := periodicClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatalf("ReadKV after periodic renewal failed: %v", err)
	}
	if renewCalls.Load() != 2 {
		t.Fatalf("expected periodic token renewal (renewCalls=2), got %d", renewCalls.Load())
	}

	// Part B: AppRole login renews via renew-self first (preserving single-use secret_ids),
	// and falls back to AppRole re-login on 403 revocation / max_ttl exhaustion.
	var loginCalls atomic.Int64
	var appRenewCalls atomic.Int64
	var mu sync.Mutex
	activeToken := "hvs.app-tok-1"
	allowRenew := true

	muxApp := http.NewServeMux()
	muxApp.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		n := loginCalls.Add(1)
		mu.Lock()
		if n > 1 {
			activeToken = "hvs.app-tok-2"
		}
		tok := activeToken
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   tok,
				"lease_duration": 600,
			},
		})
	})
	muxApp.HandleFunc("/v1/auth/token/renew-self", func(w http.ResponseWriter, r *http.Request) {
		appRenewCalls.Add(1)
		mu.Lock()
		canRenew := allowRenew && r.Header.Get("X-Vault-Token") == activeToken
		tok := activeToken
		mu.Unlock()
		if !canRenew {
			http.Error(w, "token max_ttl reached", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   tok,
				"lease_duration": 600,
			},
		})
	})
	muxApp.HandleFunc("/v1/secret/data/drive-bucket/config", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tok := activeToken
		mu.Unlock()
		if r.Header.Get("X-Vault-Token") != tok {
			http.Error(w, "revoked token", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"ok": "1"}},
		})
	})

	appClient, err := New(Config{
		Address:    "https://vault.local:8200",
		RoleID:     "role-1",
		SecretID:   "secret-1",
		HTTPClient: &http.Client{Transport: handlerTransport{h: muxApp}},
		NowFunc:    nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 1 || appRenewCalls.Load() != 0 {
		t.Fatalf("unexpected counts after initial login: login=%d renew=%d", loginCalls.Load(), appRenewCalls.Load())
	}

	// Advance +9m -> must renew via renew-self WITHOUT re-running approle/login!
	advance(9 * time.Minute)
	if _, err := appClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 1 || appRenewCalls.Load() != 1 {
		t.Fatalf("expected renew-self without re-login: login=%d renew=%d", loginCalls.Load(), appRenewCalls.Load())
	}

	// Simulate mid-lease token revocation on Vault server -> ReadKV gets 403, automatically re-logins via AppRole and succeeds!
	mu.Lock()
	activeToken = "hvs.revoked-on-server"
	allowRenew = false
	mu.Unlock()
	if _, err := appClient.ReadKV(ctx, "drive-bucket/config"); err != nil {
		t.Fatalf("expected transparent AppRole fallback on 403, got %v", err)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("expected AppRole fallback loginCalls=2, got %d", loginCalls.Load())
	}

	// Part C: Background StartAutoRenew keeps a single-use AppRole (secret_id_num_uses=1) alive
	// across completely idle periods exceeding token_ttl!
	var singleUseLogins atomic.Int64
	var idleRenews atomic.Int64
	var expMu sync.Mutex
	var serverExpiry time.Time

	muxIdle := http.NewServeMux()
	muxIdle.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		if singleUseLogins.Add(1) > 1 {
			http.Error(w, `{"errors":["invalid role or secret ID"]}`, http.StatusBadRequest)
			return
		}
		expMu.Lock()
		serverExpiry = time.Now().UTC().Add(1 * time.Second)
		expMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "hvs.single-use-idle",
				"lease_duration": 1,
			},
		})
	})
	muxIdle.HandleFunc("/v1/auth/token/renew-self", func(w http.ResponseWriter, r *http.Request) {
		expMu.Lock()
		expired := time.Now().UTC().After(serverExpiry)
		if !expired {
			serverExpiry = time.Now().UTC().Add(1 * time.Second)
		}
		expMu.Unlock()
		if expired || r.Header.Get("X-Vault-Token") != "hvs.single-use-idle" {
			http.Error(w, "token expired during idle", http.StatusForbidden)
			return
		}
		idleRenews.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "hvs.single-use-idle",
				"lease_duration": 1,
			},
		})
	})
	muxIdle.HandleFunc("/v1/secret/data/drive-bucket/config", func(w http.ResponseWriter, r *http.Request) {
		expMu.Lock()
		expired := time.Now().UTC().After(serverExpiry)
		expMu.Unlock()
		if expired || r.Header.Get("X-Vault-Token") != "hvs.single-use-idle" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"alive": "yes"}}})
	})

	idleClient, err := New(Config{
		Address:    "https://vault.local:8200",
		RoleID:     "role-single",
		SecretID:   "secret-single-use",
		HTTPClient: &http.Client{Transport: handlerTransport{h: muxIdle}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	idleClient.StartAutoRenew(bgCtx)
	defer idleClient.Close()

	// Stay 100% idle for 1.6s (> 1.0s token_ttl!) and verify token remained alive via background renew-self!
	time.Sleep(1600 * time.Millisecond)
	gotIdle, err := idleClient.ReadKV(ctx, "drive-bucket/config")
	if err != nil || gotIdle["alive"] != "yes" {
		t.Fatalf("expected single-use AppRole token to survive idle window via StartAutoRenew, got=%+v err=%v", gotIdle, err)
	}
	if singleUseLogins.Load() != 1 || idleRenews.Load() < 1 {
		t.Fatalf("expected 1 login and >=1 background renews, got logins=%d renews=%d", singleUseLogins.Load(), idleRenews.Load())
	}
}

func TestVaultHTTPSRequirementTransportCloningAndPathSanitization(t *testing.T) {
	if _, err := New(Config{Address: "http://vault.corp.internal:8200", Token: "s.tok"}); err == nil {
		t.Fatal("expected plaintext non-loopback http:// Vault address to be rejected")
	}
	for _, loopAddr := range []string{"http://127.0.0.1:8200", "http://localhost:8200", "http://[::1]:8200", "https://vault.corp.internal:8200"} {
		vc, err := New(Config{Address: loopAddr, Token: "s.tok"})
		if err != nil {
			t.Fatalf("expected %q to be accepted, got %v", loopAddr, err)
		}
		tr, ok := vc.httpClient.Transport.(*http.Transport)
		if !ok || tr.Proxy == nil || !tr.ForceAttemptHTTP2 || tr.MaxIdleConnsPerHost < 16 {
			t.Fatalf("expected cloned DefaultTransport with HTTP/2, Proxy, and >=16 MaxIdleConnsPerHost on %q", loopAddr)
		}
	}

	vc, _ := New(Config{Address: "https://vault.local:8200", Token: "s.tok"})
	for _, badPath := range []string{"../sys/seal", "drive-bucket/../../sys/leader", "secret?version=1", "secret#frag", "secret%2f..", `drive\bucket`} {
		if _, err := vc.ReadKV(context.Background(), badPath); err == nil {
			t.Fatalf("expected unsafe KV path %q to be rejected", badPath)
		}
		if !strings.Contains(badPath, "/") {
			if _, err := vc.TransitDecrypt(context.Background(), "transit", badPath, "vault:v1:abc"); err == nil {
				t.Fatalf("expected unsafe Transit key %q to be rejected", badPath)
			}
		}
		if _, err := vc.TransitDecrypt(context.Background(), badPath, "mykey", "vault:v1:abc"); err == nil {
			t.Fatalf("expected unsafe Transit mount %q to be rejected", badPath)
		}
	}
}

func TestAppRoleLoginFailureCooldownPreventsVaultBruteForceLockout(t *testing.T) {
	var loginHits atomic.Int64
	var nowMu sync.Mutex
	fakeNow := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		n := loginHits.Add(1)
		if n == 1 {
			http.Error(w, `{"errors":["invalid secret id"]}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "hvs.recovered", "lease_duration": 300},
		})
	})
	mux.HandleFunc("/v1/secret/data/drive-bucket/config", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"ok": "1"}}})
	})

	vc, err := New(Config{
		Address:    "https://vault.local:8200",
		RoleID:     "r1",
		SecretID:   "s1",
		HTTPClient: &http.Client{Transport: handlerTransport{h: mux}},
		NowFunc: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return fakeNow
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate 32 concurrent workers hitting Vault with an invalid/expired secret_id:
	// Vault must receive ONLY 1 login attempt within the 5s cooldown window (never 25+ to trigger lockout).
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = vc.ReadKV(context.Background(), "drive-bucket/config")
		}()
	}
	wg.Wait()
	if loginHits.Load() != 1 {
		t.Fatalf("expected cooldown to cap failed AppRole logins at 1, got %d", loginHits.Load())
	}

	// After 6s (> 5s cooldown), login is retried and succeeds cleanly.
	nowMu.Lock()
	fakeNow = fakeNow.Add(6 * time.Second)
	nowMu.Unlock()
	got, err := vc.ReadKV(context.Background(), "drive-bucket/config")
	if err != nil || got["ok"] != "1" || loginHits.Load() != 2 {
		t.Fatalf("expected recovery after cooldown, got=%+v err=%v hits=%d", got, err, loginHits.Load())
	}
}
