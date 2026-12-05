package gdrive

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratePKCEAndAuthURL(t *testing.T) {
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if challenge != wantChallenge {
		t.Fatalf("PKCE challenge mismatch: got %q want %q", challenge, wantChallenge)
	}

	rawURL := AuthURL("my-client.apps.googleusercontent.com", "http://127.0.0.1:8765/callback", "state123", challenge)
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge") != challenge || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE params in AuthURL: %s", rawURL)
	}
	if q.Get("scope") != driveScope {
		t.Fatalf("unexpected scope: %q", q.Get("scope"))
	}
}

func TestLoadClientCredentials(t *testing.T) {
	p := filepath.Join(t.TempDir(), "client_secret.json")
	content := `{"installed":{"client_id":"123.apps.googleusercontent.com","client_secret":"GOCSPX-test"}}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := LoadClientCredentials(p)
	if err != nil {
		t.Fatal(err)
	}
	if creds.ClientID != "123.apps.googleusercontent.com" || creds.ClientSecret != "GOCSPX-test" {
		t.Fatalf("unexpected credentials: %+v", creds)
	}
}
