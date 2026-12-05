package memory

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/daviantegroup/drive-bucket/internal/backend"
)

// Store is a thread-safe in-memory BlobStore for unit and integration tests.
type Store struct {
	mu          sync.RWMutex
	blobs       map[string][]byte
	nativePaths map[string]string
	nativeMIMEs map[string]string
	snapshots   map[string][]byte
	seq         atomic.Uint64
}

// New creates an empty in-memory BlobStore.
func New() *Store {
	return &Store{
		blobs:       make(map[string][]byte),
		nativePaths: make(map[string]string),
		nativeMIMEs: make(map[string]string),
		snapshots:   make(map[string][]byte),
	}
}

func (s *Store) PutBlob(_ context.Context, _ string, r io.Reader, _ int64) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	id := fmt.Sprintf("mem-%d", s.seq.Add(1))
	s.mu.Lock()
	s.blobs[id] = data
	s.mu.Unlock()
	return id, nil
}

// PutNativeBlob stores an unencrypted object with its human-readable bucket/key path
// and MIME type, updating in-place if existingRemoteID already exists.
func (s *Store) PutNativeBlob(_ context.Context, bucket, key, contentType, existingRemoteID string, r io.Reader, _ int64) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := existingRemoteID
	if id == "" {
		id = fmt.Sprintf("mem-native-%d", s.seq.Add(1))
	} else if _, exists := s.blobs[id]; !exists {
		id = fmt.Sprintf("mem-native-%d", s.seq.Add(1))
	}
	s.blobs[id] = data
	s.nativePaths[id] = bucket + "/" + key
	s.nativeMIMEs[id] = contentType
	return id, nil
}

// NativeMeta returns the stored native path and MIME type for a remoteID (used in tests).
func (s *Store) NativeMeta(remoteID string) (path, mime string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.nativePaths[remoteID]
	return p, s.nativeMIMEs[remoteID], ok
}

// BlobCount returns the number of stored blobs (used in tests to detect orphaned remote objects).
func (s *Store) BlobCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.blobs)
}

func (s *Store) GetBlob(_ context.Context, remoteID string) (io.ReadCloser, error) {
	s.mu.RLock()
	data, ok := s.blobs[remoteID]
	s.mu.RUnlock()
	if !ok {
		return nil, backend.ErrNotFound
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return io.NopCloser(bytes.NewReader(cp)), nil
}

func (s *Store) DeleteBlob(_ context.Context, remoteID string) error {
	s.mu.Lock()
	delete(s.blobs, remoteID)
	delete(s.nativePaths, remoteID)
	delete(s.nativeMIMEs, remoteID)
	s.mu.Unlock()
	return nil
}

func (s *Store) Ping(_ context.Context) error {
	return nil
}

func (s *Store) PutSnapshot(_ context.Context, name string, r io.Reader, _ int64) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.snapshots[name] = data
	s.mu.Unlock()
	return nil
}

func (s *Store) GetSnapshot(_ context.Context, name string) (io.ReadCloser, error) {
	s.mu.RLock()
	data, ok := s.snapshots[name]
	s.mu.RUnlock()
	if !ok {
		return nil, backend.ErrNotFound
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return io.NopCloser(bytes.NewReader(cp)), nil
}
