package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/vault"
)

type kvMockTransport struct{ h http.Handler }

func (t kvMockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestVaultKVMergeAndInitOverwriteProtection(t *testing.T) {
	var mu sync.Mutex
	kv := map[string]map[string]any{
		"/v1/secret/data/drive-bucket/config": {
			"master_key_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"s3_access_key":  "DBKT_prod_ak",
			"s3_secret_key":  "prod_secret_key_do_not_wipe",
		},
	}
	var failRead atomic.Bool
	var writeCount atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/secret/data/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if failRead.Load() {
				http.Error(w, "vault sealed / transient 503", http.StatusServiceUnavailable)
				return
			}
			d, ok := kv[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": d}})
		case http.MethodPost:
			writeCount.Add(1)
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			kv[r.URL.Path] = body.Data
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	vc, err := vault.New(vault.Config{
		Address:    "https://vault.local",
		Token:      "root-tok",
		HTTPClient: &http.Client{Transport: kvMockTransport{h: mux}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Transient ReadKV error on PersistCredsFn MUST abort without wiping master_key_hex!
	failRead.Store(true)
	if err := mergeVaultOAuthCreds(ctx, vc, "drive-bucket/config", "cid-new", "csec-new"); err == nil {
		t.Fatal("expected mergeVaultOAuthCreds to fail when ReadKV returns 503")
	}
	if writeCount.Load() != 0 {
		t.Fatalf("expected 0 WriteKV calls when ReadKV fails, got %d", writeCount.Load())
	}

	// 2. Healthy merge preserves master_key_hex and s3_secret_key while updating OAuth client creds.
	failRead.Store(false)
	if err := mergeVaultOAuthCreds(ctx, vc, "drive-bucket/config", "cid-new", "csec-new"); err != nil {
		t.Fatalf("mergeVaultOAuthCreds failed: %v", err)
	}
	got, err := vc.ReadKV(ctx, "drive-bucket/config")
	if err != nil {
		t.Fatal(err)
	}
	if got["master_key_hex"] == "" || got["s3_secret_key"] != "prod_secret_key_do_not_wipe" || got["gdrive_client_id"] != "cid-new" {
		t.Fatalf("Vault KV secrets corrupted after merge: %+v", got)
	}

	// 3. init -vault without -force MUST refuse to overwrite an existing Vault secret!
	beforeWrites := writeCount.Load()
	err = writeInitVaultSecrets(ctx, vc, "drive-bucket/config", map[string]string{"master_key_hex": "deadbeef"}, false)
	if err == nil {
		t.Fatal("expected writeInitVaultSecrets without -force to refuse overwriting existing secret")
	}
	if writeCount.Load() != beforeWrites {
		t.Fatal("WriteKV must not be called when refusing overwrite")
	}

	// 4. init -vault WITH -force succeeds, and writing to a fresh non-existent path without -force succeeds.
	if err := writeInitVaultSecrets(ctx, vc, "drive-bucket/fresh", map[string]string{"master_key_hex": "aaaa"}, false); err != nil {
		t.Fatalf("expected write to fresh Vault path to succeed without -force, got %v", err)
	}
	if err := writeInitVaultSecrets(ctx, vc, "drive-bucket/config", map[string]string{"master_key_hex": "bbbb"}, true); err != nil {
		t.Fatalf("expected writeInitVaultSecrets with force=true to succeed, got %v", err)
	}
}
