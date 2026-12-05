//go:build !linux

package fusefs

import (
	"context"

	"github.com/daviantegroup/drive-bucket/internal/vfs"
)

func mountPlatform(_ context.Context, _ *vfs.FS, _ Options) (Handle, error) {
	return nil, ErrUnsupportedOS
}

func cleanupStaleMountPlatform(_ string) {}
