//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package lockfile

import "os"

// Advisory locking is not implemented on this platform (e.g. Windows development hosts);
// drive-bucket production deployments target Linux, where flock(2) is used.
func lockExclusive(_ *os.File) error { return nil }

func unlock(_ *os.File) error { return nil }
