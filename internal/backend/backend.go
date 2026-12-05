package backend

import (
	"context"
	"errors"
	"io"
)

// ErrNotFound is returned when a remote blob does not exist.
var ErrNotFound = errors.New("backend: blob not found")

// BlobStore is the low-level encrypted blob persistence contract implemented by
// Google Drive (production) and Memory (testing).
type BlobStore interface {
	// PutBlob uploads an opaque encrypted blob of totalSize bytes and returns its remote ID.
	PutBlob(ctx context.Context, name string, r io.Reader, totalSize int64) (remoteID string, err error)
	// GetBlob streams the encrypted blob identified by remoteID. Caller must close the returned ReadCloser.
	GetBlob(ctx context.Context, remoteID string) (io.ReadCloser, error)
	// DeleteBlob permanently removes the remote blob identified by remoteID.
	DeleteBlob(ctx context.Context, remoteID string) error
	// Ping verifies backend reachability and authentication.
	Ping(ctx context.Context) error
}

// SnapshotStore is an optional extension for storing and restoring a named
// encrypted metadata catalog snapshot (e.g. "catalog.dbkt.snap") for disaster recovery.
type SnapshotStore interface {
	PutSnapshot(ctx context.Context, name string, r io.Reader, totalSize int64) error
	GetSnapshot(ctx context.Context, name string) (io.ReadCloser, error)
}

// QuotaProvider is an optional extension that reports the backing cloud account's
// real total and used storage capacity (e.g. Google Drive's storageQuota.limit/usage).
type QuotaProvider interface {
	StorageQuota(ctx context.Context) (totalBytes uint64, usedBytes uint64, err error)
}

// NativePathStore is an optional extension implemented by backends that can store
// unencrypted objects in human-browsable nested folders (e.g. Google Drive:
// <root_folder>/<bucket>/<dir>/<filename>) with real MIME types and in-place updates
// on overwrite to avoid duplicate filenames.
type NativePathStore interface {
	PutNativeBlob(ctx context.Context, bucket, key, contentType, existingRemoteID string, r io.Reader, totalSize int64) (remoteID string, err error)
}
