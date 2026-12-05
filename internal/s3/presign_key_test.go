package s3

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Presigned links must survive a daemon restart (a new Authenticator with the same root key),
// must be revoked when the root secret rotates, and must never embed the root access key.
func TestPresignReadOnlyKeySurvivesRestartAndRevokesOnRotation(t *testing.T) {
	const ak, sk = "rootaccess1", "root-secret-key-0123456789"
	a1 := NewAuthenticator(ak, sk, "us-east-1")
	roAK, roSK := a1.PresignReadOnlyCredentials()
	if roAK == ak || roSK == sk || !strings.HasPrefix(roAK, "dbkt_ro_") {
		t.Fatalf("unexpected presign credential %q", roAK)
	}

	url, err := PresignURL("http://s3.local/media/movie.mkv", http.MethodGet, roAK, roSK, "us-east-1", time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(url, ak) {
		t.Fatalf("presigned URL leaks root access key: %s", url)
	}

	// "Restart": a fresh Authenticator with identical root credentials accepts the link read-only.
	a2 := NewAuthenticator(ak, sk, "us-east-1")
	principal, err := a2.Authenticate(httptest.NewRequest(http.MethodGet, url, nil))
	if err != nil {
		t.Fatalf("presigned link rejected after restart: %v", err)
	}
	if !principal.CanRead("media") || principal.CanWrite("media") || principal.CanAdmin() {
		t.Fatalf("presign principal must be read-only, got role %q", principal.Role)
	}

	// Rotating the root secret revokes all outstanding links.
	a3 := NewAuthenticator(ak, sk+"-rotated", "us-east-1")
	if _, err := a3.Authenticate(httptest.NewRequest(http.MethodGet, url, nil)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected link revoked after root secret rotation, got %v", err)
	}
}
