package crypto

import (
	"bytes"
	"container/list"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/kms"
)

const (
	// Magic identifies drive-bucket encrypted streams (version 1).
	Magic = "DBK1"
	// MagicV2 identifies envelope-encrypted streams with KeyID + KMS-wrapped DEK.
	MagicV2 = "DBK2"
	// FormatVersion is the binary framing version for DBK1.
	FormatVersion byte = 1
	// FormatVersionV2 is the binary framing version for DBK2.
	FormatVersionV2 byte = 2
	// DefaultChunkSize is 64 KiB plaintext per authenticated GCM frame.
	DefaultChunkSize uint32 = 64 * 1024
	// MaxChunkSize guards against maliciously crafted headers causing OOM.
	MaxChunkSize uint32 = 4 * 1024 * 1024

	saltSize      = 16
	headerSizeV1  = 4 + 1 + 4 + saltSize // Magic(4) + Version(1) + ChunkSize(4) + Salt(16) = 25 bytes
	maxKeyIDLen   = 512
	maxWrappedLen = 4096
	gcmNonceSz    = 12
	gcmTagSz      = 16
	kmsOpTimeout  = 25 * time.Second

	kw1AAD        = "drive-bucket-kw-v1"
	kw3Magic      = "KW3:"
	kw3AADPrefix  = "drive-bucket-kw3-v1:"
	legacyKW2Pref = "KW2:"

	defaultDEKCacheMaxEntries = 4096
	defaultDEKCacheTTL        = 5 * time.Minute
)

var (
	ErrInvalidKey      = errors.New("crypto: master key must be 32 bytes")
	ErrInvalidHeader   = errors.New("crypto: invalid or corrupted stream header")
	ErrTruncatedStream = errors.New("crypto: encrypted stream truncated before final chunk")
	ErrAuthentication  = errors.New("crypto: ciphertext authentication failed")
	ErrKMSUnavailable  = errors.New("crypto: kms provider unavailable")
)

type dekCacheEntry struct {
	key       [32]byte
	dek       []byte
	expiresAt time.Time
}

type dekCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	nowFunc    func() time.Time
	items      map[[32]byte]*list.Element
	order      *list.List // front = MRU, back = LRU
}

func newDEKCache(maxEntries int, ttl time.Duration, nowFunc func() time.Time) *dekCache {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &dekCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		nowFunc:    nowFunc,
		items:      make(map[[32]byte]*list.Element),
		order:      list.New(),
	}
}

func makeDEKCacheKey(keyID string, wrappedDEK []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("drive-bucket-dek-cache-v1:"))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(keyID)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(keyID))
	_, _ = h.Write(wrappedDEK)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (dc *dekCache) get(key [32]byte) ([]byte, bool) {
	if dc == nil {
		return nil, false
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if dc.maxEntries <= 0 || dc.ttl <= 0 {
		return nil, false
	}
	elem, ok := dc.items[key]
	if !ok {
		return nil, false
	}
	ent := elem.Value.(*dekCacheEntry)
	if !dc.nowFunc().Before(ent.expiresAt) {
		dc.removeLocked(elem)
		return nil, false
	}
	dc.order.MoveToFront(elem)
	cp := make([]byte, len(ent.dek))
	copy(cp, ent.dek)
	return cp, true
}

func (dc *dekCache) put(key [32]byte, dek []byte) {
	if dc == nil || len(dek) != 32 {
		return
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if dc.maxEntries <= 0 || dc.ttl <= 0 {
		return
	}
	now := dc.nowFunc()
	if elem, ok := dc.items[key]; ok {
		ent := elem.Value.(*dekCacheEntry)
		copy(ent.dek, dek)
		ent.expiresAt = now.Add(dc.ttl)
		dc.order.MoveToFront(elem)
		return
	}
	for len(dc.items) >= dc.maxEntries {
		evictedExpired := false
		for back := dc.order.Back(); back != nil; back = back.Prev() {
			if !now.Before(back.Value.(*dekCacheEntry).expiresAt) {
				dc.removeLocked(back)
				evictedExpired = true
				break
			}
		}
		if !evictedExpired {
			if back := dc.order.Back(); back != nil {
				dc.removeLocked(back)
			} else {
				break
			}
		}
	}
	stored := make([]byte, 32)
	copy(stored, dek)
	ent := &dekCacheEntry{
		key:       key,
		dek:       stored,
		expiresAt: now.Add(dc.ttl),
	}
	elem := dc.order.PushFront(ent)
	dc.items[key] = elem
}

func (dc *dekCache) removeLocked(elem *list.Element) {
	ent := elem.Value.(*dekCacheEntry)
	ZeroBytes(ent.dek)
	ent.dek = nil
	delete(dc.items, ent.key)
	dc.order.Remove(elem)
}

func (dc *dekCache) clear() {
	if dc == nil {
		return
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	for elem := dc.order.Front(); elem != nil; {
		next := elem.Next()
		dc.removeLocked(elem)
		elem = next
	}
}

// Cipher provides streaming authenticated encryption (AES-256-GCM) with per-object
// DEKs and per-chunk AAD binding to prevent truncation, reordering, or splicing.
//
// In legacy DBK1 mode (created via New), per-object DEKs are derived via HMAC-SHA256
// from a 32-byte master key. In DBK2 envelope mode (created via NewWithKMS), each
// object gets a fresh random 32-byte DEK wrapped by a KMS KeyWrapper (LocalKeyring,
// HashiCorp Vault Transit, or OCI Vault KMS/HSM) while still decrypting legacy DBK1 streams.
type Cipher struct {
	masterKey  []byte
	legacyKeys [][]byte
	wrapper    kms.KeyWrapper
	chunkSize  uint32
	cache      *dekCache
}

// New creates a Cipher from a 32-byte AES-256 master key (DBK1 mode).
func New(masterKey []byte) (*Cipher, error) {
	if len(masterKey) != 32 {
		return nil, ErrInvalidKey
	}
	k := make([]byte, 32)
	copy(k, masterKey)
	return &Cipher{
		masterKey: k,
		chunkSize: DefaultChunkSize,
	}, nil
}

// NewWithKMS creates an envelope-encrypting DBK2 Cipher backed by wrapper.
// Optional legacyMasterKeys allow seamless decryption of existing DBK1 streams.
func NewWithKMS(wrapper kms.KeyWrapper, legacyMasterKeys ...[]byte) (*Cipher, error) {
	if wrapper == nil {
		return nil, errors.New("crypto: kms wrapper is required")
	}
	c := &Cipher{
		wrapper:   wrapper,
		chunkSize: DefaultChunkSize,
		cache:     newDEKCache(defaultDEKCacheMaxEntries, defaultDEKCacheTTL, time.Now),
	}
	for _, k := range legacyMasterKeys {
		if len(k) == 0 {
			continue
		}
		if len(k) != 32 {
			c.Close()
			return nil, ErrInvalidKey
		}
		cp := make([]byte, 32)
		copy(cp, k)
		if c.masterKey == nil {
			c.masterKey = cp
		} else {
			c.legacyKeys = append(c.legacyKeys, cp)
		}
	}
	if lk, ok := wrapper.(*kms.LocalKeyring); ok && c.masterKey == nil {
		all := lk.AllKeys()
		if len(all) > 0 {
			c.masterKey = all[0]
			if len(all) > 1 {
				c.legacyKeys = append(c.legacyKeys, all[1:]...)
			}
		}
	}
	return c, nil
}

// ConfigureDEKCache customizes the bounded in-memory unwrapped-DEK cache capacity, TTL, and clock
// (primarily used for deterministic expiry and zero-on-evict unit testing).
func (c *Cipher) ConfigureDEKCache(maxEntries int, ttl time.Duration, nowFunc func() time.Time) {
	if c == nil {
		return
	}
	if c.cache != nil {
		c.cache.clear()
	}
	c.cache = newDEKCache(maxEntries, ttl, nowFunc)
}

// Close zeroes any in-memory local master, legacy KEK, and cached unwrapped DEK slices owned by Cipher.
func (c *Cipher) Close() {
	if c == nil {
		return
	}
	if c.cache != nil {
		c.cache.clear()
	}
	ZeroBytes(c.masterKey)
	c.masterKey = nil
	for _, k := range c.legacyKeys {
		ZeroBytes(k)
	}
	c.legacyKeys = nil
}

// Provider returns the active KMS provider name ("local", "vault-transit", or "oci-kms").
func (c *Cipher) Provider() string {
	if c.wrapper != nil {
		return c.wrapper.Provider()
	}
	return "local"
}

// ActiveKeyID returns the key identifier currently used to encrypt new objects.
func (c *Cipher) ActiveKeyID() string {
	if c.wrapper != nil {
		return c.wrapper.ActiveKeyID()
	}
	return "local-v1"
}

// IsEnvelopeMode reports whether new objects use DBK2 envelope headers.
func (c *Cipher) IsEnvelopeMode() bool {
	return c.wrapper != nil
}

// Wrapper returns the underlying KMS KeyWrapper, or nil in legacy DBK1 mode.
func (c *Cipher) Wrapper() kms.KeyWrapper {
	return c.wrapper
}

// GenerateMasterKey generates a cryptographically secure 32-byte AES-256 key.
func GenerateMasterKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("crypto: generate master key: %w", err)
	}
	return key, nil
}

// ZeroBytes overwrites sensitive byte slices in memory.
func ZeroBytes(b []byte) {
	clear(b)
}

func kmsCallContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if _, hasDeadline := parent.Deadline(); hasDeadline {
		return parent, func() {}
	}
	return context.WithTimeout(parent, kmsOpTimeout)
}

func classifyUnwrapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, kms.ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrKMSUnavailable, err)
	}
	if !errors.Is(err, kms.ErrUnwrapFailed) && !errors.Is(err, kms.ErrUnknownKeyID) {
		return fmt.Errorf("%w: %w", ErrKMSUnavailable, err)
	}
	return ErrAuthentication
}

func (c *Cipher) unwrapDEKCached(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if c.wrapper == nil {
		return nil, ErrAuthentication
	}
	ck := makeDEKCacheKey(keyID, wrappedDEK)
	if cached, ok := c.cache.get(ck); ok {
		return cached, nil
	}
	kctx, cancel := kmsCallContext(ctx)
	dek, err := c.wrapper.UnwrapDEK(kctx, keyID, wrappedDEK)
	cancel()
	if err != nil {
		ZeroBytes(dek)
		return nil, classifyUnwrapErr(err)
	}
	if len(dek) != 32 {
		ZeroBytes(dek)
		return nil, ErrAuthentication
	}
	c.cache.put(ck, dek)
	return dek, nil
}

func (c *Cipher) localKeyTag() string {
	if len(c.masterKey) != 32 {
		return ""
	}
	mac := hmac.New(sha256.New, c.masterKey)
	_, _ = mac.Write([]byte("drive-bucket-key-lineage-v1"))
	sum := mac.Sum(nil)
	return "dbk1:" + hex.EncodeToString(sum[:16])
}

func formatDBK2KeyTag(keyID, keyVersion string, wrappedDEK []byte) string {
	if keyVersion != "" {
		return "dbk2:" + keyID + "#" + keyVersion
	}
	// Vault Transit embeds the key version directly in the ciphertext prefix ("vault:v2:...").
	if rest, ok := strings.CutPrefix(string(wrappedDEK), "vault:"); ok {
		if ver, _, hasColon := strings.Cut(rest, ":"); hasColon && strings.HasPrefix(ver, "v") && len(ver) > 1 {
			return "dbk2:" + keyID + "#" + ver
		}
	}
	return "dbk2:" + keyID
}

// ProbeActiveKeyTag returns the deterministic key-lineage tag that EncryptStreamWithTagContext
// will assign to newly encrypted objects under this Cipher (resolving remote KMS key versions via
// a single 32-byte probe wrap when necessary).
func (c *Cipher) ProbeActiveKeyTag(ctx context.Context) (string, error) {
	if c == nil {
		return "", errors.New("crypto: nil cipher")
	}
	if c.wrapper == nil {
		if len(c.masterKey) != 32 {
			return "", ErrInvalidKey
		}
		return c.localKeyTag(), nil
	}
	if _, isLocal := c.wrapper.(*kms.LocalKeyring); isLocal {
		return "dbk2:" + c.wrapper.ActiveKeyID(), nil
	}
	probe := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, probe); err != nil {
		return "", err
	}
	defer ZeroBytes(probe)

	kctx, cancel := kmsCallContext(ctx)
	defer cancel()
	if vw, ok := c.wrapper.(kms.VersionedKeyWrapper); ok {
		kid, ver, wrapped, err := vw.WrapDEKVersioned(kctx, probe)
		if err != nil {
			return "", fmt.Errorf("crypto: probe kms key version: %w", err)
		}
		return formatDBK2KeyTag(kid, ver, wrapped), nil
	}
	kid, wrapped, err := c.wrapper.WrapDEK(kctx, probe)
	if err != nil {
		return "", fmt.Errorf("crypto: probe kms key version: %w", err)
	}
	return formatDBK2KeyTag(kid, "", wrapped), nil
}

func makeKW3AAD(keyID string, wrappedEK []byte) []byte {
	aad := make([]byte, len(kw3AADPrefix)+len(keyID)+1+len(wrappedEK))
	off := copy(aad, kw3AADPrefix)
	off += copy(aad[off:], keyID)
	aad[off] = ':'
	off++
	copy(aad[off:], wrappedEK)
	return aad
}

// WrapKey encrypts a sensitive secret or credential payload of arbitrary size under the active key.
func (c *Cipher) WrapKey(plaintext []byte) ([]byte, error) {
	return c.WrapKeyContext(context.Background(), plaintext)
}

// WrapKeyContext encrypts plaintext using envelope AES-256-GCM ("KW3:") when KMS is configured
// so KMS providers only ever wrap a 32-byte key (never hitting OCI KMS's 4 KiB limit) and secret
// ciphertexts are cryptographically domain-separated from DBK2 object headers.
func (c *Cipher) WrapKeyContext(ctx context.Context, plaintext []byte) ([]byte, error) {
	if c.wrapper != nil {
		ek := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, ek); err != nil {
			return nil, fmt.Errorf("crypto: generate envelope key: %w", err)
		}
		defer ZeroBytes(ek)

		kctx, cancel := kmsCallContext(ctx)
		keyID, wrappedEK, err := c.wrapper.WrapDEK(kctx, ek)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("crypto: wrap envelope key: %w", err)
		}
		if len(keyID) == 0 || len(keyID) > maxKeyIDLen || len(wrappedEK) == 0 || len(wrappedEK) > maxWrappedLen {
			return nil, ErrInvalidHeader
		}

		block, err := aes.NewCipher(ek)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, gcmNonceSz)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, err
		}
		sealed := aead.Seal(nil, nonce, plaintext, makeKW3AAD(keyID, wrappedEK))

		// Format: "KW3:" (4) || uint16(len(keyID)) (2) || uint16(len(wrappedEK)) (2) || keyID || wrappedEK || nonce (12) || sealed
		hdrLen := 4 + 2 + 2 + len(keyID) + len(wrappedEK)
		out := make([]byte, hdrLen+gcmNonceSz+len(sealed))
		copy(out[0:4], kw3Magic)
		binary.BigEndian.PutUint16(out[4:6], uint16(len(keyID)))
		binary.BigEndian.PutUint16(out[6:8], uint16(len(wrappedEK)))
		copy(out[8:8+len(keyID)], keyID)
		copy(out[8+len(keyID):hdrLen], wrappedEK)
		copy(out[hdrLen:hdrLen+gcmNonceSz], nonce)
		copy(out[hdrLen+gcmNonceSz:], sealed)
		return out, nil
	}

	if len(c.masterKey) != 32 {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(c.masterKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonceSz)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, []byte(kw1AAD)), nil
}

// UnwrapKey decrypts a secret previously wrapped with WrapKey (supporting KW3, legacy KW2, and KW1).
func (c *Cipher) UnwrapKey(wrapped []byte) ([]byte, error) {
	return c.UnwrapKeyContext(context.Background(), wrapped)
}

// UnwrapKeyContext decrypts wrapped while propagating context/KMS availability errors distinctly from ErrAuthentication.
func (c *Cipher) UnwrapKeyContext(ctx context.Context, wrapped []byte) ([]byte, error) {
	if len(wrapped) >= 8 && string(wrapped[0:4]) == kw3Magic {
		if c.wrapper == nil {
			return nil, ErrAuthentication
		}
		kidLen := int(binary.BigEndian.Uint16(wrapped[4:6]))
		wLen := int(binary.BigEndian.Uint16(wrapped[6:8]))
		hdrLen := 8 + kidLen + wLen
		if kidLen == 0 || kidLen > maxKeyIDLen || wLen == 0 || wLen > maxWrappedLen || len(wrapped) < hdrLen+gcmNonceSz+gcmTagSz {
			return nil, ErrAuthentication
		}
		keyID := string(wrapped[8 : 8+kidLen])
		wrappedEK := wrapped[8+kidLen : hdrLen]
		nonce := wrapped[hdrLen : hdrLen+gcmNonceSz]
		sealed := wrapped[hdrLen+gcmNonceSz:]

		kctx, cancel := kmsCallContext(ctx)
		ek, err := c.wrapper.UnwrapDEK(kctx, keyID, wrappedEK)
		cancel()
		if err != nil {
			ZeroBytes(ek)
			return nil, classifyUnwrapErr(err)
		}
		defer ZeroBytes(ek)
		if len(ek) != 32 {
			return nil, ErrAuthentication
		}

		block, err := aes.NewCipher(ek)
		if err != nil {
			return nil, ErrAuthentication
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, ErrAuthentication
		}
		plain, err := aead.Open(nil, nonce, sealed, makeKW3AAD(keyID, wrappedEK))
		if err != nil {
			return nil, ErrAuthentication
		}
		return plain, nil
	}

	// Backward compatibility for v0.2.0 "KW2:" blobs
	if len(wrapped) >= 6 && string(wrapped[0:4]) == legacyKW2Pref {
		if c.wrapper == nil {
			return nil, ErrAuthentication
		}
		kidLen := int(binary.BigEndian.Uint16(wrapped[4:6]))
		if kidLen == 0 || kidLen > maxKeyIDLen || 6+kidLen >= len(wrapped) {
			return nil, ErrAuthentication
		}
		keyID := string(wrapped[6 : 6+kidLen])
		ct := wrapped[6+kidLen:]
		kctx, cancel := kmsCallContext(ctx)
		plain, err := c.wrapper.UnwrapDEK(kctx, keyID, ct)
		cancel()
		if err != nil {
			return nil, classifyUnwrapErr(err)
		}
		return plain, nil
	}

	if len(wrapped) < gcmNonceSz+gcmTagSz {
		return nil, ErrAuthentication
	}
	keys, cleanup := c.snapshotUniqueLocalKeys()
	defer cleanup()
	for _, k := range keys {
		block, err := aes.NewCipher(k)
		if err != nil {
			continue
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			continue
		}
		if plain, err := aead.Open(nil, wrapped[:gcmNonceSz], wrapped[gcmNonceSz:], []byte(kw1AAD)); err == nil {
			return plain, nil
		}
	}
	return nil, ErrAuthentication
}

// snapshotUniqueLocalKeys returns deduplicated local KEK slices and a cleanup func that zeroes
// any temporary copies allocated from LocalKeyring.AllKeys().
func (c *Cipher) snapshotUniqueLocalKeys() ([][]byte, func()) {
	var out [][]byte
	var tempAlloc [][]byte

	appendUnique := func(k []byte, ownedByTemp bool) {
		if len(k) != 32 {
			if ownedByTemp {
				ZeroBytes(k)
			}
			return
		}
		for _, existing := range out {
			if bytes.Equal(existing, k) {
				if ownedByTemp {
					ZeroBytes(k)
				}
				return
			}
		}
		out = append(out, k)
		if ownedByTemp {
			tempAlloc = append(tempAlloc, k)
		}
	}

	if len(c.masterKey) == 32 {
		appendUnique(c.masterKey, false)
	}
	for _, k := range c.legacyKeys {
		appendUnique(k, false)
	}
	if lk, ok := c.wrapper.(*kms.LocalKeyring); ok {
		for _, k := range lk.AllKeys() {
			appendUnique(k, true)
		}
	}

	cleanup := func() {
		for _, tmp := range tempAlloc {
			ZeroBytes(tmp)
		}
	}
	return out, cleanup
}

// deriveObjectKey derives a unique 256-bit DEK per object using HMAC-SHA256(masterKey, domain || salt).
func deriveObjectKey(masterKey, salt []byte) []byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("drive-bucket-dek-v1:"))
	mac.Write(salt)
	return mac.Sum(nil)
}

func makeNonce(chunkIndex uint64, final bool) [gcmNonceSz]byte {
	var nonce [gcmNonceSz]byte
	binary.BigEndian.PutUint64(nonce[0:8], chunkIndex)
	if final {
		nonce[11] = 0x01
	}
	return nonce
}

func makeAAD(header []byte, chunkIndex uint64, final bool) []byte {
	aad := make([]byte, len(header)+9)
	copy(aad, header)
	binary.BigEndian.PutUint64(aad[len(header):len(header)+8], chunkIndex)
	if final {
		aad[len(header)+8] = 0x01
	}
	return aad
}

// EncryptStream encrypts plaintext from src into dst using framed AES-256-GCM.
func (c *Cipher) EncryptStream(dst io.Writer, src io.Reader) (int64, int64, error) {
	return c.EncryptStreamContext(context.Background(), dst, src)
}

// EncryptStreamContext encrypts plaintext from src into dst using DBK2 envelope headers when a
// KMS KeyWrapper is configured or DBK1 otherwise, honoring ctx for KMS calls and streaming loops.
func (c *Cipher) EncryptStreamContext(ctx context.Context, dst io.Writer, src io.Reader) (plainBytes int64, cipherBytes int64, err error) {
	p, cb, _, err := c.EncryptStreamWithTagContext(ctx, dst, src)
	return p, cb, err
}

// EncryptStreamWithTagContext encrypts plaintext from src into dst and returns the deterministic
// key-lineage tag (key_id / KMS key version) used to protect the object.
func (c *Cipher) EncryptStreamWithTagContext(ctx context.Context, dst io.Writer, src io.Reader) (plainBytes int64, cipherBytes int64, keyTag string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var header []byte
	var dek []byte

	if c.wrapper != nil {
		dek = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, dek); err != nil {
			return 0, 0, "", fmt.Errorf("crypto: generate dek: %w", err)
		}
		defer ZeroBytes(dek)

		kctx, cancel := kmsCallContext(ctx)
		var (
			keyID      string
			keyVersion string
			wrappedDEK []byte
			werr       error
		)
		if vw, ok := c.wrapper.(kms.VersionedKeyWrapper); ok {
			keyID, keyVersion, wrappedDEK, werr = vw.WrapDEKVersioned(kctx, dek)
		} else {
			keyID, wrappedDEK, werr = c.wrapper.WrapDEK(kctx, dek)
		}
		cancel()
		if werr != nil {
			return 0, 0, "", fmt.Errorf("crypto: wrap dek: %w", werr)
		}
		if len(keyID) == 0 || len(keyID) > maxKeyIDLen || len(wrappedDEK) == 0 || len(wrappedDEK) > maxWrappedLen {
			return 0, 0, "", ErrInvalidHeader
		}
		keyTag = formatDBK2KeyTag(keyID, keyVersion, wrappedDEK)
		// DBK2 header: Magic(4) + Version(1) + ChunkSize(4) + KeyIDLen(2) + WrappedDEKLen(2) + KeyID + WrappedDEK
		header = make([]byte, 4+1+4+2+2+len(keyID)+len(wrappedDEK))
		copy(header[0:4], MagicV2)
		header[4] = FormatVersionV2
		binary.BigEndian.PutUint32(header[5:9], c.chunkSize)
		binary.BigEndian.PutUint16(header[9:11], uint16(len(keyID)))
		binary.BigEndian.PutUint16(header[11:13], uint16(len(wrappedDEK)))
		copy(header[13:13+len(keyID)], keyID)
		copy(header[13+len(keyID):], wrappedDEK)
	} else {
		if len(c.masterKey) != 32 {
			return 0, 0, "", ErrInvalidKey
		}
		keyTag = c.localKeyTag()
		salt := make([]byte, saltSize)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return 0, 0, "", fmt.Errorf("crypto: generate salt: %w", err)
		}
		dek = deriveObjectKey(c.masterKey, salt)
		defer ZeroBytes(dek)

		header = make([]byte, headerSizeV1)
		copy(header[0:4], Magic)
		header[4] = FormatVersion
		binary.BigEndian.PutUint32(header[5:9], c.chunkSize)
		copy(header[9:25], salt)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return 0, 0, "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, 0, "", err
	}

	n, err := dst.Write(header)
	cipherBytes += int64(n)
	if err != nil {
		return 0, cipherBytes, "", err
	}

	buf := make([]byte, c.chunkSize)
	var chunkIdx uint64
	var frameHdr [5]byte

	for {
		if err := ctx.Err(); err != nil {
			return plainBytes, cipherBytes, "", err
		}
		nr, readErr := io.ReadFull(src, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return plainBytes, cipherBytes, "", readErr
		}

		isFinal := errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)
		plainBytes += int64(nr)

		nonce := makeNonce(chunkIdx, isFinal)
		aad := makeAAD(header, chunkIdx, isFinal)
		sealed := aead.Seal(nil, nonce[:], buf[:nr], aad)

		// Frame format: [uint32 ciphertext_len][byte flags (bit0=final)][ciphertext+tag]
		binary.BigEndian.PutUint32(frameHdr[0:4], uint32(len(sealed)))
		if isFinal {
			frameHdr[4] = 0x01
		} else {
			frameHdr[4] = 0x00
		}

		if wn, werr := dst.Write(frameHdr[:]); werr != nil {
			return plainBytes, cipherBytes + int64(wn), "", werr
		} else {
			cipherBytes += int64(wn)
		}
		if wn, werr := dst.Write(sealed); werr != nil {
			return plainBytes, cipherBytes + int64(wn), "", werr
		} else {
			cipherBytes += int64(wn)
		}

		chunkIdx++
		if isFinal {
			return plainBytes, cipherBytes, keyTag, nil
		}
	}
}

type parsedHeader struct {
	raw        []byte
	chunkSize  uint32
	candidates [][]byte // candidate DEKs (1 for DBK2, 1+ for DBK1 with legacy keys)
}

func (p *parsedHeader) zeroCandidates() {
	if p == nil {
		return
	}
	for _, k := range p.candidates {
		ZeroBytes(k)
	}
}

func (c *Cipher) parseStreamHeader(ctx context.Context, src io.Reader) (*parsedHeader, error) {
	var prefix [9]byte
	if _, err := io.ReadFull(src, prefix[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	magic := string(prefix[0:4])
	ver := prefix[4]
	chunkSize := binary.BigEndian.Uint32(prefix[5:9])
	if chunkSize == 0 || chunkSize > MaxChunkSize {
		return nil, ErrInvalidHeader
	}

	switch {
	case magic == Magic && ver == FormatVersion:
		header := make([]byte, headerSizeV1)
		copy(header[0:9], prefix[:])
		if _, err := io.ReadFull(src, header[9:]); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
		}
		salt := header[9:25]
		localKeys, cleanup := c.snapshotUniqueLocalKeys()
		defer cleanup()
		if len(localKeys) == 0 {
			return nil, ErrAuthentication
		}
		candidates := make([][]byte, 0, len(localKeys))
		for _, k := range localKeys {
			candidates = append(candidates, deriveObjectKey(k, salt))
		}
		return &parsedHeader{raw: header, chunkSize: chunkSize, candidates: candidates}, nil

	case magic == MagicV2 && ver == FormatVersionV2:
		if c.wrapper == nil {
			return nil, ErrAuthentication
		}
		var lens [4]byte
		if _, err := io.ReadFull(src, lens[:]); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
		}
		kidLen := int(binary.BigEndian.Uint16(lens[0:2]))
		wrappedLen := int(binary.BigEndian.Uint16(lens[2:4]))
		if kidLen == 0 || kidLen > maxKeyIDLen || wrappedLen == 0 || wrappedLen > maxWrappedLen {
			return nil, ErrInvalidHeader
		}
		header := make([]byte, 13+kidLen+wrappedLen)
		copy(header[0:9], prefix[:])
		copy(header[9:13], lens[:])
		if _, err := io.ReadFull(src, header[13:]); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
		}
		keyID := string(header[13 : 13+kidLen])
		wrappedDEK := header[13+kidLen:]

		dek, err := c.unwrapDEKCached(ctx, keyID, wrappedDEK)
		if err != nil {
			return nil, err
		}
		return &parsedHeader{raw: header, chunkSize: chunkSize, candidates: [][]byte{dek}}, nil

	default:
		return nil, ErrInvalidHeader
	}
}

func openFirstChunk(candidates [][]byte, nonce, ct, aad []byte) (cipher.AEAD, []byte, error) {
	for _, dek := range candidates {
		block, err := aes.NewCipher(dek)
		if err != nil {
			continue
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			continue
		}
		if plain, err := aead.Open(nil, nonce, ct, aad); err == nil {
			return aead, plain, nil
		}
	}
	return nil, nil, ErrAuthentication
}

// DecryptStream decrypts a framed DBK1 or DBK2 AES-256-GCM stream from src into dst.
func (c *Cipher) DecryptStream(dst io.Writer, src io.Reader) (int64, error) {
	return c.DecryptStreamContext(context.Background(), dst, src)
}

// DecryptStreamContext decrypts a framed DBK1 or DBK2 AES-256-GCM stream from src into dst, honoring ctx.
func (c *Cipher) DecryptStreamContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	hdr, err := c.parseStreamHeader(ctx, src)
	if err != nil {
		return 0, err
	}
	defer hdr.zeroCandidates()

	maxFrameLen := hdr.chunkSize + gcmTagSz
	var frameHeader [5]byte
	var chunkIdx uint64
	var totalPlain int64
	var aead cipher.AEAD

	for {
		if err := ctx.Err(); err != nil {
			return totalPlain, err
		}
		if _, err := io.ReadFull(src, frameHeader[:]); err != nil {
			return totalPlain, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
		}
		ctLen := binary.BigEndian.Uint32(frameHeader[0:4])
		flag := frameHeader[4]
		if ctLen < gcmTagSz || ctLen > maxFrameLen || (flag != 0x00 && flag != 0x01) {
			return totalPlain, ErrInvalidHeader
		}
		isFinal := flag == 0x01
		// Non-final chunks must always carry an exact full chunkSize payload
		if !isFinal && ctLen != maxFrameLen {
			return totalPlain, ErrInvalidHeader
		}

		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(src, ct); err != nil {
			return totalPlain, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
		}

		nonce := makeNonce(chunkIdx, isFinal)
		aad := makeAAD(hdr.raw, chunkIdx, isFinal)
		var plain []byte
		if aead == nil {
			aead, plain, err = openFirstChunk(hdr.candidates, nonce[:], ct, aad)
			if err != nil {
				return totalPlain, ErrAuthentication
			}
		} else {
			plain, err = aead.Open(nil, nonce[:], ct, aad)
			if err != nil {
				return totalPlain, ErrAuthentication
			}
		}

		if len(plain) > 0 {
			wn, werr := dst.Write(plain)
			totalPlain += int64(wn)
			if werr != nil {
				return totalPlain, werr
			}
		}

		chunkIdx++
		if isFinal {
			// Ensure no trailing garbage bytes exist after the authenticated final chunk
			var trailing [1]byte
			n, rerr := src.Read(trailing[:])
			if n > 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
				return totalPlain, ErrAuthentication
			}
			return totalPlain, nil
		}
	}
}

// DecryptRange seeks directly to the exact encrypted frames covering [offset, offset+length)
// and streams only the requested plaintext slice into dst using O(chunkSize) constant memory.
func (c *Cipher) DecryptRange(dst io.Writer, rs io.ReadSeeker, offset, length int64) (int64, error) {
	return c.DecryptRangeContext(context.Background(), dst, rs, offset, length)
}

// DecryptRangeContext seeks directly to the exact encrypted frames covering [offset, offset+length),
// cryptographically verifying total stream geometry and the final authenticated chunk in O(chunkSize)
// so truncated, header-only, or trailing-garbage streams fail closed before emitting bytes.
func (c *Cipher) DecryptRangeContext(ctx context.Context, dst io.Writer, rs io.ReadSeeker, offset, length int64) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if offset < 0 || length < 0 {
		return 0, errors.New("crypto: negative range")
	}

	totalSize, err := rs.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	if _, err := rs.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	hdr, err := c.parseStreamHeader(ctx, rs)
	if err != nil {
		return 0, err
	}
	defer hdr.zeroCandidates()

	hdrLen := int64(len(hdr.raw))
	payloadBytes := totalSize - hdrLen
	minFinalFrame := int64(5 + gcmTagSz)
	if payloadBytes < minFinalFrame {
		return 0, ErrTruncatedStream
	}

	chunkSize64 := int64(hdr.chunkSize)
	maxFrameLen := hdr.chunkSize + gcmTagSz
	fullFrameDiskSize := int64(5) + chunkSize64 + int64(gcmTagSz)

	lastChunkIdx := uint64((payloadBytes - 1) / fullFrameDiskSize)
	finalFrameOffset := hdrLen + int64(lastChunkIdx)*fullFrameDiskSize
	finalFrameBytes := totalSize - finalFrameOffset
	if finalFrameBytes < minFinalFrame || finalFrameBytes > fullFrameDiskSize {
		return 0, ErrTruncatedStream
	}

	// Authenticate the final chunk upfront in O(chunkSize) so chunk-boundary truncations,
	// header-only files, forged final flags, and trailing garbage fail closed BEFORE writing to dst.
	if _, err := rs.Seek(finalFrameOffset, io.SeekStart); err != nil {
		return 0, err
	}
	var tailHdr [5]byte
	if _, err := io.ReadFull(rs, tailHdr[:]); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
	}
	tailCTLen := binary.BigEndian.Uint32(tailHdr[0:4])
	tailFlag := tailHdr[4]
	if tailCTLen < gcmTagSz || tailCTLen > maxFrameLen || (tailFlag != 0x00 && tailFlag != 0x01) {
		return 0, ErrInvalidHeader
	}
	expectedTailBytes := int64(5) + int64(tailCTLen)
	if expectedTailBytes > finalFrameBytes {
		return 0, ErrTruncatedStream
	}
	if tailFlag != 0x01 {
		return 0, ErrTruncatedStream
	}
	if expectedTailBytes < finalFrameBytes {
		return 0, ErrAuthentication
	}

	tailCT := make([]byte, tailCTLen)
	if _, err := io.ReadFull(rs, tailCT); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
	}
	tailNonce := makeNonce(lastChunkIdx, true)
	tailAAD := makeAAD(hdr.raw, lastChunkIdx, true)
	aead, tailPlain, err := openFirstChunk(hdr.candidates, tailNonce[:], tailCT, tailAAD)
	if err != nil {
		return 0, ErrAuthentication
	}

	totalPlainSize := int64(lastChunkIdx)*chunkSize64 + int64(len(tailPlain))
	if length == 0 || offset >= totalPlainSize {
		return 0, nil
	}

	startChunk := uint64(offset / chunkSize64)
	inChunkOffset := offset % chunkSize64

	// Fast path if the entire requested range begins inside the already-authenticated final chunk
	if startChunk == lastChunkIdx {
		slice := tailPlain[inChunkOffset:]
		if int64(len(slice)) > length {
			slice = slice[:length]
		}
		wn, werr := dst.Write(slice)
		return int64(wn), werr
	}

	seekPos := hdrLen + int64(startChunk)*fullFrameDiskSize
	if _, err := rs.Seek(seekPos, io.SeekStart); err != nil {
		return 0, err
	}

	var frameHeader [5]byte
	var written int64
	remaining := length
	chunkIdx := startChunk

	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		if chunkIdx == lastChunkIdx {
			if inChunkOffset < int64(len(tailPlain)) {
				slice := tailPlain[inChunkOffset:]
				if int64(len(slice)) > remaining {
					slice = slice[:remaining]
				}
				wn, werr := dst.Write(slice)
				written += int64(wn)
				return written, werr
			}
			break
		}

		if _, err := io.ReadFull(rs, frameHeader[:]); err != nil {
			return written, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
		}
		ctLen := binary.BigEndian.Uint32(frameHeader[0:4])
		flag := frameHeader[4]
		if ctLen < gcmTagSz || ctLen > maxFrameLen || (flag != 0x00 && flag != 0x01) {
			return written, ErrInvalidHeader
		}
		if flag == 0x01 {
			// Early final flag before lastChunkIdx indicates trailing bytes appended after the real stream
			return written, ErrAuthentication
		}
		if ctLen != maxFrameLen {
			return written, ErrInvalidHeader
		}

		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(rs, ct); err != nil {
			return written, fmt.Errorf("%w: %v", ErrTruncatedStream, err)
		}

		nonce := makeNonce(chunkIdx, false)
		aad := makeAAD(hdr.raw, chunkIdx, false)
		plain, err := aead.Open(nil, nonce[:], ct, aad)
		if err != nil {
			return written, ErrAuthentication
		}

		if inChunkOffset < int64(len(plain)) {
			slice := plain[inChunkOffset:]
			if int64(len(slice)) > remaining {
				slice = slice[:remaining]
			}
			wn, werr := dst.Write(slice)
			written += int64(wn)
			remaining -= int64(wn)
			if werr != nil {
				return written, werr
			}
		}
		inChunkOffset = 0
		chunkIdx++
	}
	return written, nil
}
