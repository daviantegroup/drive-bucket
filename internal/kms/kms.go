package kms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
)

const (
	gcmNonceSize = 12
	gcmTagSize   = 16
	wrapAAD      = "drive-bucket-dek-wrap-v2"
)

var (
	ErrUnknownKeyID  = errors.New("kms: unknown key id")
	ErrInvalidKey    = errors.New("kms: key must be 32 bytes (AES-256)")
	ErrUnwrapFailed  = errors.New("kms: failed to unwrap data encryption key")
	ErrUnavailable   = errors.New("kms: provider unavailable")
	ErrInvalidConfig = errors.New("kms: invalid provider configuration")
)

// KeyWrapper wraps and unwraps per-object 32-byte AES-256 Data Encryption Keys (DEKs)
// using either a local multi-key keyring, HashiCorp Vault Transit, or OCI Vault KMS (HSM).
type KeyWrapper interface {
	// Provider returns a short identifier for telemetry and UI display (e.g. "local", "vault-transit", "oci-kms").
	Provider() string
	// ActiveKeyID returns the identifier of the key currently used to wrap new DEKs.
	ActiveKeyID() string
	// WrapDEK encrypts a 32-byte plaintext DEK under the active KEK and returns the keyID and wrapped ciphertext.
	WrapDEK(ctx context.Context, plaintextDEK []byte) (keyID string, wrappedDEK []byte, err error)
	// UnwrapDEK decrypts a previously wrapped DEK using the specified keyID.
	UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) (plaintextDEK []byte, err error)
}

// VersionedKeyWrapper is an optional interface implemented by remote KMS providers
// (such as OCI Vault KMS) whose WrapDEK operation returns a provider key-version identifier
// distinct from ActiveKeyID(), enabling resumable key rotation across in-place HSM rotations.
type VersionedKeyWrapper interface {
	KeyWrapper
	WrapDEKVersioned(ctx context.Context, plaintextDEK []byte) (keyID string, keyVersion string, wrappedDEK []byte, err error)
}

// Rewrapper is an optional interface implemented by KMS providers that can re-wrap
// a DEK onto the latest key version without re-encrypting the object payload.
type Rewrapper interface {
	RewrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) (newKeyID string, newWrappedDEK []byte, err error)
}

// LocalKeyring is an in-memory multi-key AES-256-GCM key wrapper supporting
// zero-downtime key rotation across multiple local/Vault-KV master keys.
type LocalKeyring struct {
	mu          sync.RWMutex
	activeKeyID string
	keys        map[string][]byte
}

// NewLocalKeyring constructs a LocalKeyring with an active key and optional previous keys.
func NewLocalKeyring(activeKeyID string, activeKey []byte, previousKeys map[string][]byte) (*LocalKeyring, error) {
	if activeKeyID == "" {
		activeKeyID = "local-v1"
	}
	if len(activeKey) != 32 {
		return nil, ErrInvalidKey
	}
	keys := make(map[string][]byte, 1+len(previousKeys))
	zeroAll := func() {
		for _, b := range keys {
			clear(b)
		}
	}
	for id, k := range previousKeys {
		if id == "" || len(k) != 32 {
			zeroAll()
			return nil, fmt.Errorf("%w: key %q", ErrInvalidKey, id)
		}
		if existing, dup := keys[id]; dup && subtle.ConstantTimeCompare(existing, k) != 1 {
			zeroAll()
			return nil, fmt.Errorf("kms: duplicate key ID %q with conflicting key material", id)
		}
		cp := make([]byte, 32)
		copy(cp, k)
		keys[id] = cp
	}
	if existing, exists := keys[activeKeyID]; exists && subtle.ConstantTimeCompare(existing, activeKey) != 1 {
		zeroAll()
		return nil, fmt.Errorf("kms: active key ID %q conflicts with previous_master_keys[%q]; use distinct key IDs", activeKeyID, activeKeyID)
	}
	cp := make([]byte, 32)
	copy(cp, activeKey)
	keys[activeKeyID] = cp

	return &LocalKeyring{
		activeKeyID: activeKeyID,
		keys:        keys,
	}, nil
}

func (l *LocalKeyring) Provider() string { return "local" }

func (l *LocalKeyring) ActiveKeyID() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.activeKeyID
}

// KeyIDs returns a sorted list of all loaded key IDs (active and retired).
func (l *LocalKeyring) KeyIDs() []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]string, 0, len(l.keys))
	for id := range l.keys {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Rotate adds a new 32-byte key and promotes it as the active wrapping key
// while keeping all previous keys available for decrypting existing objects.
// Overwriting an existing key ID with different key material is rejected to prevent data loss.
func (l *LocalKeyring) Rotate(newKeyID string, newKey []byte) error {
	if newKeyID == "" {
		return errors.New("kms: new key id is required")
	}
	if len(newKey) != 32 {
		return ErrInvalidKey
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if existing, exists := l.keys[newKeyID]; exists {
		if subtle.ConstantTimeCompare(existing, newKey) != 1 {
			return fmt.Errorf("kms: key ID %q already exists with different key material; use a distinct key ID", newKeyID)
		}
		l.activeKeyID = newKeyID
		return nil
	}
	cp := make([]byte, 32)
	copy(cp, newKey)
	l.keys[newKeyID] = cp
	l.activeKeyID = newKeyID
	return nil
}

// Close zeroes all in-memory wrapping key material.
func (l *LocalKeyring) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, k := range l.keys {
		clear(k)
		delete(l.keys, id)
	}
}

func (l *LocalKeyring) WrapDEK(_ context.Context, plaintextDEK []byte) (string, []byte, error) {
	l.mu.RLock()
	keyID := l.activeKeyID
	kek := l.keys[keyID]
	l.mu.RUnlock()

	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", nil, err
	}
	aad := append([]byte(wrapAAD+":"), []byte(keyID)...)
	wrapped := aead.Seal(nonce, nonce, plaintextDEK, aad)
	return keyID, wrapped, nil
}

func (l *LocalKeyring) UnwrapDEK(_ context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if len(wrappedDEK) < gcmNonceSize+gcmTagSize {
		return nil, ErrUnwrapFailed
	}
	l.mu.RLock()
	kek, ok := l.keys[keyID]
	l.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, keyID)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(wrapAAD+":"), []byte(keyID)...)
	plain, err := aead.Open(nil, wrappedDEK[:gcmNonceSize], wrappedDEK[gcmNonceSize:], aad)
	if err != nil {
		return nil, ErrUnwrapFailed
	}
	return plain, nil
}

// RewrapDEK unwraps a DEK from keyID and re-wraps it under the currently active keyID.
func (l *LocalKeyring) RewrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) (string, []byte, error) {
	plain, err := l.UnwrapDEK(ctx, keyID, wrappedDEK)
	if err != nil {
		return "", nil, err
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	return l.WrapDEK(ctx, plain)
}

// KeyByID returns a copy of the raw 32-byte key for legacy DBK1 compatibility checks.
func (l *LocalKeyring) AllKeys() [][]byte {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([][]byte, 0, len(l.keys))
	// Active key first
	if active, ok := l.keys[l.activeKeyID]; ok {
		cp := make([]byte, 32)
		copy(cp, active)
		out = append(out, cp)
	}
	for id, k := range l.keys {
		if id == l.activeKeyID {
			continue
		}
		cp := make([]byte, 32)
		copy(cp, k)
		out = append(out, cp)
	}
	return out
}
