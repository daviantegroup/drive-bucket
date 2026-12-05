package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteNewSecretFileRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "secrets.env")
	if err := writeNewSecretFile(path, []byte("DBKT_MASTER_KEY_HEX=original\n"), false); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600, got %04o", fi.Mode().Perm())
		}
	}

	err := writeNewSecretFile(path, []byte("DBKT_MASTER_KEY_HEX=clobbered\n"), false)
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected refusal to overwrite existing secrets, got %v", err)
	}
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), "original") {
		t.Fatalf("existing secrets were modified: %q", got)
	}

	// -force replaces content and re-tightens permissions to 0600
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o644)
	}
	if err := writeNewSecretFile(path, []byte("DBKT_MASTER_KEY_HEX=forced\n"), true); err != nil {
		t.Fatalf("forced write: %v", err)
	}
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), "forced") {
		t.Fatalf("forced write did not replace content: %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected -force to restore 0600, got %04o", fi.Mode().Perm())
		}
	}
}
