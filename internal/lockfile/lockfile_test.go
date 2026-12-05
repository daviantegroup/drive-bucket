package lockfile

import (
	"errors"
	"runtime"
	"testing"
)

func TestAcquireIsExclusive(t *testing.T) {
	dir := t.TempDir()
	release, err := Acquire(dir, "serve")
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if runtime.GOOS == "windows" {
		release()
		t.Skip("advisory flock(2) locking is a no-op on Windows dev hosts")
	}
	if _, err := Acquire(dir, "rotate-key"); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Acquire while held: want ErrLocked, got %v", err)
	}
	release()
	release2, err := Acquire(dir, "rotate-key")
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	release2()
}
