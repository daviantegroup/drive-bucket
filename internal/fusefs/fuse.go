package fusefs

import (
	"context"
	"errors"
	"log/slog"

	"github.com/daviantegroup/drive-bucket/internal/vfs"
)

// ErrUnsupportedOS is returned when attempting to mount a Linux FUSE3 filesystem on a non-Linux host.
var ErrUnsupportedOS = errors.New("fusefs: native FUSE3 mounting is only supported on Linux")

// Options configures a FUSE3 mount.
type Options struct {
	MountPoint string
	VolumeName string
	AllowOther bool
	ReadOnly   bool
	Logger     *slog.Logger
}

// Handle represents a live FUSE3 mount that can be cleanly unmounted.
type Handle interface {
	MountPoint() string
	Unmount() error
	Done() <-chan struct{}
}

// Mount attaches fs to opts.MountPoint using the native Linux FUSE3 protocol.
func Mount(ctx context.Context, fs *vfs.FS, opts Options) (Handle, error) {
	return mountPlatform(ctx, fs, opts)
}

// CleanupStaleMount detaches any orphaned ENOTCONN FUSE mountpoint left behind by an abnormal crash (e.g. SIGKILL).
func CleanupStaleMount(mountPoint string) {
	cleanupStaleMountPlatform(mountPoint)
}
