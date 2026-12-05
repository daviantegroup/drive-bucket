package kms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/vault"
)

type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func inProcessClient(h http.Handler) *http.Client {
	return &http.Client{Transport: handlerTransport{h: h}}
}

func rand32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLocalKeyringWrapUnwrapAndRotation(t *testing.T) {
	k1 := rand32(t)
	k2 := rand32(t)
	dek := rand32(t)

	kr, err := NewLocalKeyring("k1", k1, nil)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	if kr.Provider() != "local" || kr.ActiveKeyID() != "k1" {
		t.Fatalf("unexpected provider/activeKeyID: %q %q", kr.Provider(), kr.ActiveKeyID())
	}

	ctx := context.Background()
	id1, wrapped1, err := kr.WrapDEK(ctx, dek)
	if err != nil || id1 != "k1" {
		t.Fatalf("WrapDEK: id=%q err=%v", id1, err)
	}
	plain1, err := kr.UnwrapDEK(ctx, id1, wrapped1)
	if err != nil || !bytes.Equal(plain1, dek) {
		t.Fatalf("UnwrapDEK mismatch: err=%v", err)
	}

	// Rotate to k2: new wraps use k2, old k1 blobs still unwrap cleanly
	if err := kr.Rotate("k2", k2); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if kr.ActiveKeyID() != "k2" {
		t.Fatalf("expected active key k2, got %q", kr.ActiveKeyID())
	}
	if plainOld, err := kr.UnwrapDEK(ctx, "k1", wrapped1); err != nil || !bytes.Equal(plainOld, dek) {
		t.Fatalf("old key unwrap failed after rotation: %v", err)
	}

	// Rewrap old DEK from k1 -> k2
	id2, wrapped2, err := kr.RewrapDEK(ctx, "k1", wrapped1)
	if err != nil || id2 != "k2" {
		t.Fatalf("RewrapDEK: id=%q err=%v", id2, err)
	}
	if plain2, err := kr.UnwrapDEK(ctx, "k2", wrapped2); err != nil || !bytes.Equal(plain2, dek) {
		t.Fatalf("unwrap after rewrap failed: %v", err)
	}

	// Unknown key ID fails
	if _, err := kr.UnwrapDEK(ctx, "k99", wrapped2); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("expected ErrUnknownKeyID, got %v", err)
	}
	// Tampered ciphertext fails
	tampered := append([]byte(nil), wrapped2...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := kr.UnwrapDEK(ctx, "k2", tampered); !errors.Is(err, ErrUnwrapFailed) {
		t.Fatalf("expected ErrUnwrapFailed on tampered DEK, got %v", err)
	}
	// Wrong keyID (cross-key AAD mismatch) fails
	if _, err := kr.UnwrapDEK(ctx, "k1", wrapped2); !errors.Is(err, ErrUnwrapFailed) {
		t.Fatalf("expected ErrUnwrapFailed on wrong keyID, got %v", err)
	}
}

func TestVaultTransitWrapperEndToEnd(t *testing.T) {
	var mu sync.Mutex
	version := 1
	keys := map[int][]byte{
		1: rand32(t),
	}

	seal := func(ver int, pt []byte) string {
		blk, _ := aes.NewCipher(keys[ver])
		aead, _ := cipher.NewGCM(blk)
		nonce := make([]byte, 12)
		_, _ = io.ReadFull(rand.Reader, nonce)
		ct := aead.Seal(nonce, nonce, pt, nil)
		return fmt.Sprintf("vault:v%d:%s", ver, base64.StdEncoding.EncodeToString(ct))
	}
	open := func(token string) ([]byte, error) {
		parts := strings.SplitN(token, ":", 3)
		if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
			return nil, errors.New("bad token")
		}
		ver, err := strconv.Atoi(strings.TrimPrefix(parts[1], "v"))
		if err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(raw) < 28 {
			return nil, errors.New("bad ct")
		}
		blk, _ := aes.NewCipher(keys[ver])
		aead, _ := cipher.NewGCM(blk)
		return aead.Open(nil, raw[:12], raw[12:], nil)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "root-tok" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		switch r.URL.Path {
		case "/v1/transit/encrypt/dbkt-master":
			var req struct{ Plaintext string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": seal(version, pt)}})
		case "/v1/transit/decrypt/dbkt-master":
			var req struct{ Ciphertext string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, err := open(req.Ciphertext)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
		case "/v1/transit/rewrap/dbkt-master":
			var req struct{ Ciphertext string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			pt, err := open(req.Ciphertext)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": seal(version, pt)}})
		case "/v1/transit/keys/dbkt-master/rotate":
			version++
			keys[version] = rand32(t)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})

	vc, err := vault.New(vault.Config{Address: "https://vault.local", Token: "root-tok", HTTPClient: inProcessClient(handler)})
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewVaultTransitWrapper(vc, "transit", "dbkt-master")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dek := rand32(t)

	kid, wrappedV1, err := w.WrapDEK(ctx, dek)
	if err != nil || kid != "vault:transit/dbkt-master" {
		t.Fatalf("WrapDEK: kid=%q err=%v", kid, err)
	}
	if !strings.HasPrefix(string(wrappedV1), "vault:v1:") {
		t.Fatalf("expected vault:v1 prefix, got %q", string(wrappedV1))
	}

	// Rotate Transit key inside Vault
	if err := vc.TransitRotate(ctx, "transit", "dbkt-master"); err != nil {
		t.Fatalf("TransitRotate: %v", err)
	}

	// Old v1 ciphertext still unwraps
	pt, err := w.UnwrapDEK(ctx, kid, wrappedV1)
	if err != nil || !bytes.Equal(pt, dek) {
		t.Fatalf("UnwrapDEK v1 after rotate failed: %v", err)
	}

	// Rewrap upgrades ciphertext from v1 -> v2
	_, wrappedV2, err := w.RewrapDEK(ctx, kid, wrappedV1)
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if !strings.HasPrefix(string(wrappedV2), "vault:v2:") {
		t.Fatalf("expected vault:v2 prefix after rewrap, got %q", string(wrappedV2))
	}
	pt2, err := w.UnwrapDEK(ctx, kid, wrappedV2)
	if err != nil || !bytes.Equal(pt2, dek) {
		t.Fatalf("UnwrapDEK v2 failed: %v", err)
	}
}

func TestOCIKMSWrapperAndHTTPSignatureVerification(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})
	keyFile := filepath.Join(t.TempDir(), "oci_api_key.pem")
	if err := os.WriteFile(keyFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	hsmKey := rand32(t)
	expectedKeyID := "ocid1.tenancy.oc1..test/ocid1.user.oc1..test/aa:bb:cc:dd"

	// Mock OCI KMS Crypto Endpoint that cryptographically verifies OCI HTTP Signature v1!
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Signature ") {
			http.Error(w, "missing signature", http.StatusUnauthorized)
			return
		}
		params := parseOCISigParams(strings.TrimPrefix(auth, "Signature "))
		if params["version"] != "1" || params["algorithm"] != "rsa-sha256" || params["keyId"] != expectedKeyID {
			http.Error(w, "bad signature params", http.StatusUnauthorized)
			return
		}
		// Verify x-content-sha256 matches body
		sum := sha256.Sum256(body)
		if r.Header.Get("x-content-sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			http.Error(w, "x-content-sha256 mismatch", http.StatusUnauthorized)
			return
		}
		// Reconstruct signing string from signed headers list and verify RSA-SHA256
		hdrNames := strings.Split(params["headers"], " ")
		var lines []string
		for _, h := range hdrNames {
			switch h {
			case "(request-target)":
				lines = append(lines, "(request-target): "+strings.ToLower(r.Method)+" "+r.URL.RequestURI())
			case "host":
				host := r.Host
				if host == "" {
					host = r.URL.Host
				}
				lines = append(lines, "host: "+host)
			default:
				lines = append(lines, h+": "+r.Header.Get(h))
			}
		}
		signingString := strings.Join(lines, "\n")
		digest := sha256.Sum256([]byte(signingString))
		sigBytes, err := base64.StdEncoding.DecodeString(params["signature"])
		if err != nil {
			http.Error(w, "bad signature b64", http.StatusUnauthorized)
			return
		}
		if err := rsa.VerifyPKCS1v15(&privKey.PublicKey, crypto.SHA256, digest[:], sigBytes); err != nil {
			http.Error(w, "rsa verification failed: "+err.Error(), http.StatusUnauthorized)
			return
		}

		blk, _ := aes.NewCipher(hsmKey)
		aead, _ := cipher.NewGCM(blk)

		switch r.URL.Path {
		case "/20180608/encrypt":
			var req struct {
				KeyID     string `json:"keyId"`
				Plaintext string `json:"plaintext"`
			}
			_ = json.NewDecoder(bytes.NewReader(body)).Decode(&req)
			pt, _ := base64.StdEncoding.DecodeString(req.Plaintext)
			nonce := make([]byte, 12)
			_, _ = io.ReadFull(rand.Reader, nonce)
			ct := aead.Seal(nonce, nonce, pt, []byte(req.KeyID))
			_ = json.NewEncoder(w).Encode(map[string]string{
				"ciphertext":   base64.StdEncoding.EncodeToString(ct),
				"keyVersionId": "ocid1.keyversion.oc1..v1",
			})
		case "/20180608/decrypt":
			var req struct {
				KeyID      string `json:"keyId"`
				Ciphertext string `json:"ciphertext"`
			}
			_ = json.NewDecoder(bytes.NewReader(body)).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.Ciphertext)
			if len(raw) < 28 {
				http.Error(w, "invalid ciphertext", http.StatusBadRequest)
				return
			}
			pt, err := aead.Open(nil, raw[:12], raw[12:], []byte(req.KeyID))
			if err != nil {
				http.Error(w, "decrypt failed", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"plaintext": base64.StdEncoding.EncodeToString(pt),
			})
		default:
			http.NotFound(w, r)
		}
	})

	oci, err := NewOCIKMSWrapper(OCIConfig{
		CryptoEndpoint: "https://vault-crypto.kms.ap-mumbai-1.oraclecloud.com",
		KeyOCID:        "ocid1.key.oc1.ap-mumbai-1.testkey",
		TenancyOCID:    "ocid1.tenancy.oc1..test",
		UserOCID:       "ocid1.user.oc1..test",
		Fingerprint:    "aa:bb:cc:dd",
		PrivateKeyPath: keyFile,
		HTTPClient:     inProcessClient(handler),
	})
	if err != nil {
		t.Fatalf("NewOCIKMSWrapper: %v", err)
	}
	if oci.Provider() != "oci-kms" {
		t.Fatalf("unexpected provider %q", oci.Provider())
	}

	ctx := context.Background()
	dek := rand32(t)

	kid, wrapped, err := oci.WrapDEK(ctx, dek)
	if err != nil {
		t.Fatalf("OCI WrapDEK: %v", err)
	}
	if kid != "oci:ocid1.key.oc1.ap-mumbai-1.testkey" {
		t.Fatalf("unexpected kid: %q", kid)
	}

	pt, err := oci.UnwrapDEK(ctx, kid, wrapped)
	if err != nil || !bytes.Equal(pt, dek) {
		t.Fatalf("OCI UnwrapDEK mismatch: err=%v", err)
	}

	// Rewrap works
	kid2, wrapped2, err := oci.RewrapDEK(ctx, kid, wrapped)
	if err != nil || kid2 != kid {
		t.Fatalf("OCI RewrapDEK: %v", err)
	}
	pt2, err := oci.UnwrapDEK(ctx, kid2, wrapped2)
	if err != nil || !bytes.Equal(pt2, dek) {
		t.Fatalf("OCI UnwrapDEK after rewrap failed: %v", err)
	}

	// Wrong key OCID fails decryption
	if _, err := oci.UnwrapDEK(ctx, "oci:ocid1.key.oc1.ap-mumbai-1.other", wrapped); !errors.Is(err, ErrUnwrapFailed) {
		t.Fatalf("expected ErrUnwrapFailed for wrong key OCID, got %v", err)
	}
}

func TestNewLocalKeyringRejectsKeyCollisionAndTransitMultiSegmentPaths(t *testing.T) {
	k1 := rand32(t)
	k2 := rand32(t)

	// Conflicting activeKeyID vs previousKeys[activeKeyID] must fail closed.
	if _, err := NewLocalKeyring("k1", k1, map[string][]byte{"k1": k2}); err == nil {
		t.Fatal("expected NewLocalKeyring to reject conflicting key material on activeKeyID")
	}
	// Identical bytes on activeKeyID is allowed idempotently.
	if kr, err := NewLocalKeyring("k1", k1, map[string][]byte{"k1": k1}); err != nil {
		t.Fatalf("expected identical key bytes to succeed, got %v", err)
	} else {
		kr.Close()
	}

	// Multi-segment Vault Transit mount ("corp/prod/transit") + untrusted keyID rejection
	var transitHits atomic.Int64
	dek := rand32(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/token/renew-self" {
			http.NotFound(w, r)
			return
		}
		transitHits.Add(1)
		switch r.URL.Path {
		case "/v1/corp/prod/transit/encrypt/dbkt-master":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"ciphertext": "vault:v2:dGVzdC1jaXBoZXJ0ZXh0"},
			})
		case "/v1/corp/prod/transit/decrypt/dbkt-master":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)},
			})
		case "/v1/corp/prod/transit/rewrap/dbkt-master":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"ciphertext": "vault:v3:cmV3cmFwcGVk"},
			})
		default:
			http.NotFound(w, r)
		}
	})

	vc, err := vault.New(vault.Config{
		Address:    "https://vault.local",
		Token:      "root-tok",
		HTTPClient: inProcessClient(handler),
	})
	if err != nil {
		t.Fatal(err)
	}
	vt, err := NewVaultTransitWrapper(vc, "corp/prod/transit", "dbkt-master")
	if err != nil {
		t.Fatalf("NewVaultTransitWrapper multi-segment mount failed: %v", err)
	}
	ctx := context.Background()
	kid, wrapped, err := vt.WrapDEK(ctx, dek)
	if err != nil || kid != "vault:corp/prod/transit/dbkt-master" {
		t.Fatalf("WrapDEK multi-segment: kid=%q err=%v", kid, err)
	}
	unwrapped, err := vt.UnwrapDEK(ctx, kid, wrapped)
	if err != nil || !bytes.Equal(unwrapped, dek) {
		t.Fatalf("UnwrapDEK multi-segment failed: %v", err)
	}
	rkid, rwrapped, err := vt.RewrapDEK(ctx, kid, wrapped)
	if err != nil || rkid != kid || string(rwrapped) != "vault:v3:cmV3cmFwcGVk" {
		t.Fatalf("RewrapDEK multi-segment failed: rkid=%q rwrapped=%q err=%v", rkid, string(rwrapped), err)
	}

	// Untrusted DBK2 keyIDs must be rejected locally BEFORE making any HTTP request.
	beforeHits := transitHits.Load()
	for _, maliciousKeyID := range []string{
		"vault:../../sys/seal/x",
		"vault:corp/../sys/leader/dbkt-master",
		"vault:transit/dbkt-master?foo=bar",
		"vault:transit/dbkt-master#frag",
		"vault:transit/dbkt%2f..%2fseal",
		"oci:ocid1.key.oc1..wrong-provider",
	} {
		if _, err := vt.UnwrapDEK(ctx, maliciousKeyID, wrapped); !errors.Is(err, ErrUnwrapFailed) && !errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("expected ErrUnwrapFailed/ErrUnknownKeyID for %q, got %v", maliciousKeyID, err)
		}
	}
	if transitHits.Load() != beforeHits {
		t.Fatalf("untrusted keyID triggered %d outbound Vault HTTP calls; expected 0", transitHits.Load()-beforeHits)
	}

	// OCI KMS HTTPS enforcement, cloned DefaultTransport, and untrusted keyID rejection
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privKey)})
	if _, err := NewOCIKMSWrapper(OCIConfig{
		CryptoEndpoint: "http://vault-crypto.kms.ap-mumbai-1.oraclecloud.com",
		KeyOCID:        "ocid1.key.oc1.ap-mumbai-1.k1",
		TenancyOCID:    "ocid1.tenancy.oc1..t",
		UserOCID:       "ocid1.user.oc1..u",
		Fingerprint:    "aa:bb",
		PrivateKeyPEM:  string(pemBytes),
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected plaintext http:// OCI endpoint to fail with ErrInvalidConfig, got %v", err)
	}
	ociDefault, err := NewOCIKMSWrapper(OCIConfig{
		CryptoEndpoint: "https://vault-crypto.kms.ap-mumbai-1.oraclecloud.com",
		KeyOCID:        "ocid1.key.oc1.ap-mumbai-1.k1",
		TenancyOCID:    "ocid1.tenancy.oc1..t",
		UserOCID:       "ocid1.user.oc1..u",
		Fingerprint:    "aa:bb",
		PrivateKeyPEM:  string(pemBytes),
	})
	if err != nil {
		t.Fatalf("NewOCIKMSWrapper default client failed: %v", err)
	}
	tr, ok := ociDefault.httpClient.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil || !tr.ForceAttemptHTTP2 || tr.MaxIdleConnsPerHost < 16 {
		t.Fatal("expected OCI KMS default client to clone http.DefaultTransport with HTTP/2, Proxy, and >=16 MaxIdleConnsPerHost")
	}
	for _, badOCIKeyID := range []string{"vault:transit/k", "oci:../bad/path", "oci:key?query=1", "oci:key with space"} {
		if _, err := ociDefault.UnwrapDEK(ctx, badOCIKeyID, []byte("ct")); !errors.Is(err, ErrUnwrapFailed) && !errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("expected OCI UnwrapDEK to reject %q locally, got %v", badOCIKeyID, err)
		}
	}
}

func parseOCISigParams(s string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return out
}
