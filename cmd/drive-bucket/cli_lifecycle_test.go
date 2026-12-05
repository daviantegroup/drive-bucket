package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/gdrive"
	"github.com/daviantegroup/drive-bucket/internal/config"
	"github.com/daviantegroup/drive-bucket/internal/lockfile"
	"github.com/daviantegroup/drive-bucket/internal/webui"
)

func TestResolveHashPasswordInputPrecedence(t *testing.T) {
	// 1. Piped stdin MUST win over an existing DBKT_UI_PASS environment variable.
	got, err := resolveHashPasswordInput(
		"",
		strings.NewReader("brand-new-secret-pass\n"),
		true,
		"old-env-password-1234",
		nil,
	)
	if err != nil || got != "brand-new-secret-pass" {
		t.Fatalf("expected piped stdin to take precedence over DBKT_UI_PASS, got %q err=%v", got, err)
	}

	// 2. Explicit -password flag wins over stdin and env.
	got, err = resolveHashPasswordInput(
		"explicit-flag-pass-123",
		strings.NewReader("stdin-pass\n"),
		true,
		"env-pass-123456",
		nil,
	)
	if err != nil || got != "explicit-flag-pass-123" {
		t.Fatalf("expected -password flag to take top precedence, got %q err=%v", got, err)
	}

	// 3. Already-hashed pbkdf2$ env var must NEVER be silently double-hashed!
	existingHash, err := webui.HashPassword("initial-admin-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveHashPasswordInput("", strings.NewReader(""), true, existingHash, nil); err == nil {
		t.Fatal("expected error when DBKT_UI_PASS already holds a pbkdf2$ hash and piped stdin is empty")
	}

	// Interactive TTY with pbkdf2$ in env prompts user and reads fresh password instead of double-hashing.
	var prompt bytes.Buffer
	got, err = resolveHashPasswordInput("", strings.NewReader("interactive-new-pass\n"), false, existingHash, &prompt)
	if err != nil || got != "interactive-new-pass" || !strings.Contains(prompt.String(), "Enter admin password") {
		t.Fatalf("expected interactive prompt when env holds pbkdf2$ hash, got=%q prompt=%q err=%v", got, prompt.String(), err)
	}
}

func TestRunServeFailsFastOnSecondaryListenerPortConflict(t *testing.T) {
	conflictLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conflictLn.Close()

	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	cacheDir := filepath.Join(dir, "cache")
	cfgPath := filepath.Join(dir, "config.json")

	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Metrics.Enabled = true
	cfg.Metrics.ListenAddr = "127.0.0.1:0"
	cfg.UI.Enabled = true
	cfg.UI.ListenAddr = conflictLn.Addr().String() // Occupied port!
	cfg.UI.Username = "admin"
	cfg.UI.Password = "super-strong-ui-pass-123"
	cfg.Storage.Backend = "memory"
	cfg.Storage.DataDir = dataDir
	cfg.Storage.CacheDir = cacheDir
	cfg.Storage.CacheMaxBytes = 8 * 1024 * 1024
	cfg.Security.S3AccessKey = "DBKT_test_ak_1234"
	cfg.Security.S3SecretKey = "super_secret_s3_key_1234567890"
	cfg.Security.MasterKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		done <- runServe([]string{"-config", cfgPath})
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "listen webui") {
			t.Fatalf("expected immediate 'listen webui' bind error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runServe hung instead of failing fast when WebUI port was already in use")
	}

	// Verify lockfile and SQLite handles were cleanly released on fail-fast exit.
	rel, err := lockfile.Acquire(dataDir, "verify-unlocked")
	if err != nil {
		t.Fatalf("expected dataDir lockfile to be released after fail-fast exit, got %v", err)
	}
	rel()
}

func TestLoadWithVaultHydratesUISavedOAuthClientAndReadOnlyDirSaveToken(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := webui.SaveClientCredsFile(filepath.Join(dataDir, "oauth-client.json"), "ui-cid.apps.googleusercontent.com", "GOCSPX-ui-secret"); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.UI.Enabled = false // Offline CLI subcommand mode (restore-catalog / rotate-key / mount / nbd)
	cfg.Storage.Backend = "gdrive"
	cfg.Storage.DataDir = dataDir
	cfg.Storage.CacheDir = filepath.Join(dir, "cache")
	cfg.Security.S3AccessKey = "DBKT_test_ak_1234"
	cfg.Security.S3SecretKey = "super_secret_s3_key_1234567890"
	cfg.Security.MasterKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, _, err := config.LoadWithVault(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("expected LoadWithVault to hydrate oauth-client.json from data_dir when UI.Enabled=false, got %v", err)
	}
	if loaded.GDrive.ClientID != "ui-cid.apps.googleusercontent.com" || loaded.GDrive.ClientSecret != "GOCSPX-ui-secret" {
		t.Fatalf("unexpected hydrated credentials: %+v", loaded.GDrive)
	}

	// Verify SaveToken + FileTokenStore.Delete in-place fallback when parent directory is read-only (Linux/POSIX).
	roDir := filepath.Join(dir, "ro-etc")
	if err := os.MkdirAll(roDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(roDir, "gdrive-token.json")
	if err := os.WriteFile(tokFile, []byte(`{"refresh_token":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(roDir, 0o700)
	}

	wantTok := &gdrive.Token{
		AccessToken:  "ya29.refreshed",
		RefreshToken: "1//rotated-refresh",
		TokenType:    "Bearer",
		Expiry:       time.Now().UTC().Add(time.Hour).Truncate(time.Second),
	}
	if err := gdrive.SaveToken(tokFile, wantTok); err != nil {
		t.Fatalf("SaveToken in-place fallback failed: %v", err)
	}
	fts := gdrive.FileTokenStore{Path: tokFile}
	gotTok, err := fts.Load(context.Background())
	if err != nil || gotTok.RefreshToken != "1//rotated-refresh" {
		t.Fatalf("FileTokenStore.Load after in-place SaveToken failed: tok=%+v err=%v", gotTok, err)
	}
	if err := fts.Delete(context.Background()); err != nil {
		t.Fatalf("FileTokenStore.Delete in-place fallback failed: %v", err)
	}
	if _, err := fts.Load(context.Background()); err == nil {
		t.Fatal("expected Load to fail after Delete cleared token")
	}
}
