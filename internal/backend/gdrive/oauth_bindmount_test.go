package gdrive

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSingleFileBindMountSaveAndDeleteToken(t *testing.T) {
	ctx := context.Background()
	target := os.Getenv("DBKT_TEST_BIND_TOKEN_PATH")
	if target == "" {
		dir := filepath.Join(t.TempDir(), "ro-parent")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target = filepath.Join(dir, "gdrive-token.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dir, 0o700)
		}
	}

	store := FileTokenStore{Path: target}
	tok1 := &Token{
		AccessToken:  "ya29.bind-mount-1",
		RefreshToken: "1//refresh-bind-mount-1",
		TokenType:    "Bearer",
		Expiry:       time.Now().UTC().Add(time.Hour).Truncate(time.Second),
	}
	if err := store.Save(ctx, tok1); err != nil {
		t.Fatalf("Save #1 on bind-mounted/read-only-parent token failed: %v", err)
	}
	loaded1, err := store.Load(ctx)
	if err != nil || loaded1.RefreshToken != "1//refresh-bind-mount-1" {
		t.Fatalf("Load #1 mismatch: loaded=%+v err=%v", loaded1, err)
	}

	// Simulate OAuth token refresh rotating the refresh_token on the same bind mount
	tok2 := &Token{
		AccessToken:  "ya29.bind-mount-2",
		RefreshToken: "1//refresh-bind-mount-rotated-2",
		TokenType:    "Bearer",
		Expiry:       time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second),
	}
	if err := store.Save(ctx, tok2); err != nil {
		t.Fatalf("Save #2 (refresh rotation) failed: %v", err)
	}
	loaded2, err := store.Load(ctx)
	if err != nil || loaded2.RefreshToken != "1//refresh-bind-mount-rotated-2" {
		t.Fatalf("Load #2 mismatch: loaded=%+v err=%v", loaded2, err)
	}

	// Simulate Disconnect clearing token on single-file bind mount (where unlink returns EBUSY/EROFS)
	if err := store.Delete(ctx); err != nil {
		t.Fatalf("Delete on bind-mounted token failed: %v", err)
	}
	if _, err := store.Load(ctx); err == nil {
		t.Fatal("expected Load after Delete to report empty/unauthenticated token")
	}
}
