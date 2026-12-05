// Package lockfile provides a best-effort exclusive advisory lock on a data directory so that
// offline maintenance commands (rotate-key, restore-catalog) never run concurrently with a live
// `drive-bucket serve` process sharing the same SQLite catalog and SSD cache.
package lockfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileName is the lock file created inside storage.data_dir.
const FileName = ".drive-bucket.lock"

// ErrLocked is returned when another process already holds the data directory lock.
var ErrLocked = errors.New("lockfile: data directory is locked by another drive-bucket process")

// Acquire takes an exclusive, non-blocking lock on <dataDir>/.drive-bucket.lock.
// The lock is released automatically by the OS if the process exits or crashes.
// On platforms without advisory file locks it degrades to a no-op.
func Acquire(dataDir, purpose string) (release func(), err error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, FileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockExclusive(f); err != nil {
		_ = f.Close()
		if errors.Is(err, ErrLocked) {
			holder, _ := os.ReadFile(path)
			return nil, fmt.Errorf("%w (%s); stop it before running %s", ErrLocked, string(holder), purpose)
		}
		return nil, err
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("pid=%d purpose=%s", os.Getpid(), purpose)), 0)
	return func() {
		_ = unlock(f)
		_ = f.Close()
	}, nil
}
