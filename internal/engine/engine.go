package engine

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

const defaultMultipartTTL = 24 * time.Hour

// ErrStorageQuotaExceeded is returned when a write would exceed the configured storage.max_storage_bytes cap.
var (
	ErrStorageQuotaExceeded  = errors.New("engine: configured storage quota exceeded")
	ErrInvalidPart           = errors.New("engine: multipart part missing or ETag mismatch")
	ErrInvalidPartOrder      = errors.New("engine: multipart parts must be in strictly ascending order")
	ErrSystemBucketProtected = errors.New("engine: system virtual drive bucket cannot be modified directly")
)

// PutOptions configures optional metadata overrides for PutObjectWithOptions.
type PutOptions struct {
	ContentType          string
	ETagOverride         string
	UserMeta             map[string]string
	LastModifiedOverride *time.Time
	cipherOverride       *crypto.Cipher
}

// CompletedPart represents a client-acknowledged multipart part for CompleteMultipartUpload verification.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

type readSeekCloser interface {
	io.Reader
	io.Seeker
	io.Closer
}

type sharedTemp struct {
	path string
	refs atomic.Int32
}

type tempFileReader struct {
	*os.File
	shared    *sharedTemp
	closeOnce sync.Once
}

func (t *tempFileReader) Close() error {
	var closeErr error
	t.closeOnce.Do(func() {
		closeErr = t.File.Close()
		if t.shared != nil && t.shared.refs.Add(-1) <= 0 {
			_ = os.Remove(t.shared.path)
		}
	})
	return closeErr
}

type inflightFetch struct {
	done         chan struct{}
	cancel       context.CancelFunc
	waiters      int
	finished     bool
	err          error
	inCache      bool
	fallbackTemp *sharedTemp
}

// Engine coordinates encryption, local SSD LRU caching, metadata indexing,
// async write-back uploading, and remote Google Drive persistence.
type Engine struct {
	cipher          *crypto.Cipher
	meta            *metadata.Store
	cache           *cache.DiskLRU
	backend         backend.BlobStore
	metrics         *metrics.Registry
	logger          *slog.Logger
	maxStorageBytes atomic.Int64 // 0 = unlimited / auto-detect Drive quota
	multipartTTL    atomic.Int64 // nanoseconds; <= 0 disables abandoned multipart sweep

	// Pool allocation and object quota reservation serialization
	poolMu             sync.Mutex
	quotaMu            sync.Mutex
	reservedQuotaBytes int64

	// Multipart stage/complete/abort serialization
	mpuMu sync.Mutex

	// Singleflight deduplication for concurrent cold cache misses
	sfMu    sync.Mutex
	sfCalls map[string]*inflightFetch

	// Async write-back worker pool and coalesced FIFO queue (guarded by wbMu)
	writeBack      bool
	writeWorkers   int
	workersStarted bool
	wbMu           sync.Mutex
	wbCond         *sync.Cond
	wbSeq          map[string]uint64
	wbQueued       map[string]bool
	wbInFlight     map[string]bool
	wbQueue        []uploadJob
	wbHead         int
	wbActive       int
	wbCounter      uint64

	// Background lifecycle (write-back + async drive purge + live restore/drive hooks)
	bgMu                 sync.Mutex
	bgCtx                context.Context
	deletingDrives       map[string]bool
	restoreCallbacks     []func()
	driveUpdateCallbacks []func(metadata.VirtualDrive)
	driveDeleteCallbacks []func(string)
	wg                   sync.WaitGroup
	stopOnce             sync.Once
	cancel               context.CancelFunc
}

type uploadJob struct {
	bucket   string
	key      string
	seq      uint64
	attempts int
}

// New creates a new storage Engine and immediately re-pins any unsynced objects and
// in-progress multipart parts discovered on disk before enforcing unpinned cache eviction.
func New(c *crypto.Cipher, meta *metadata.Store, lru *cache.DiskLRU, store backend.BlobStore, reg *metrics.Registry) *Engine {
	if reg == nil {
		reg = metrics.New()
	}
	e := &Engine{
		cipher:         c,
		meta:           meta,
		cache:          lru,
		backend:        store,
		metrics:        reg,
		logger:         slog.Default(),
		sfCalls:        make(map[string]*inflightFetch),
		wbSeq:          make(map[string]uint64),
		wbQueued:       make(map[string]bool),
		wbInFlight:     make(map[string]bool),
		deletingDrives: make(map[string]bool),
	}
	e.multipartTTL.Store(int64(defaultMultipartTTL))
	e.wbCond = sync.NewCond(&e.wbMu)
	if lru != nil {
		reg.CacheStatsFn = lru.Stats
	}
	e.repinStartupCache()
	return e
}

// repinStartupCache pins all Synced=false objects and active multipart upload parts on disk
// before triggering initial unpinned eviction so warm restarts never evict pending data.
func (e *Engine) repinStartupCache() {
	if e.meta == nil || e.cache == nil {
		return
	}
	for _, obj := range e.meta.ListUnsynced() {
		e.cache.Pin(cacheKey(obj.Bucket, obj.Key))
	}
	if uploads, err := e.meta.ListMultipartUploads(); err == nil {
		for _, u := range uploads {
			for _, p := range u.Parts {
				if p.CacheKey != "" {
					e.cache.Pin(p.CacheKey)
				}
			}
		}
	}
	e.cache.Evict()
}

// SetMultipartTTL sets the expiration age for abandoned in-progress multipart uploads (0 disables).
func (e *Engine) SetMultipartTTL(ttl time.Duration) {
	if ttl < 0 {
		ttl = 0
	}
	e.multipartTTL.Store(int64(ttl))
}

// StagingDir returns the cache-local staging directory so temporary files stay off /tmp and support O(1) rename.
func (e *Engine) StagingDir() string { return e.cache.StagingDir() }

// ClearCache removes all unpinned local SSD cache entries (used after live catalog restore).
func (e *Engine) ClearCache() { e.cache.Clear() }

func cacheKey(bucket, key string) string {
	return bucket + "\x00" + key
}

func blobName(bucket, key string) string {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	sum := sha256.Sum256([]byte(bucket + "/" + key + "/" + time.Now().UTC().Format(time.RFC3339Nano) + "/" + hex.EncodeToString(nonce[:])))
	return hex.EncodeToString(sum[:]) + ".dbkt"
}

// IsSystemBucket reports whether name is a reserved or internal system bucket (e.g. NBD block backing store)
// that must be hidden from user S3/UI listings and protected from direct user bucket/object CRUD.
func (e *Engine) IsSystemBucket(name string) bool {
	if strings.HasPrefix(name, "nbd-") {
		return true
	}
	if e.meta == nil {
		return false
	}
	if b, err := e.meta.GetBucket(name); err == nil && b.SystemInternal {
		return true
	}
	return e.isDriveBlockBucket(name)
}

// EnsureSystemBucket creates or verifies an encrypted system-internal bucket (used by NBD virtual drives).
func (e *Engine) EnsureSystemBucket(name string) error {
	return e.meta.CreateSystemBucket(name)
}

func (e *Engine) CreateBucket(name string) error {
	return e.CreateBucketWithOptions(name, true)
}

func (e *Engine) CreateBucketWithOptions(name string, encrypted bool) error {
	if strings.HasPrefix(strings.TrimSpace(name), "nbd-") {
		return fmt.Errorf("%w: bucket prefix 'nbd-' is reserved for virtual drives", metadata.ErrInvalidBucketName)
	}
	return e.meta.CreateBucketWithOptions(name, encrypted)
}

func (e *Engine) GetBucket(name string) (metadata.Bucket, error) { return e.meta.GetBucket(name) }

func (e *Engine) DeleteBucket(name string) error {
	if e.IsSystemBucket(name) {
		return ErrSystemBucketProtected
	}
	return e.meta.DeleteBucket(name)
}

func (e *Engine) BucketExists(name string) bool { return e.meta.BucketExists(name) }

// ListBuckets returns all user-visible buckets (excluding internal NBD virtual drive backing buckets).
func (e *Engine) ListBuckets() []metadata.Bucket {
	all := e.meta.ListBuckets()
	out := make([]metadata.Bucket, 0, len(all))
	for _, b := range all {
		if b.SystemInternal || strings.HasPrefix(b.Name, "nbd-") {
			continue
		}
		out = append(out, b)
	}
	return out
}

func (e *Engine) HeadObject(b, k string) (metadata.ObjectMeta, error) { return e.meta.GetObject(b, k) }

// UpdateObjectAttrs merges metadata attributes (e.g. POSIX mode/mtime) into an existing object in O(1).
func (e *Engine) UpdateObjectAttrs(b, k string, patch map[string]string, mtime *time.Time) (metadata.ObjectMeta, error) {
	return e.meta.UpdateObjectAttrs(b, k, patch, mtime)
}

func (e *Engine) ListObjects(b, prefix string) ([]metadata.ObjectMeta, error) {
	return e.meta.ListObjects(b, prefix)
}
func (e *Engine) ListObjectsPage(b, prefix, delimiter, startAfter string, maxKeys int) (metadata.ListPage, error) {
	return e.meta.ListObjectsPage(b, prefix, delimiter, startAfter, maxKeys)
}

// OnCatalogRestored registers a callback invoked after a live RestoreCatalog swap completes
// (used e.g. by NBD MultiServer to detach stale pre-restore block sessions).
func (e *Engine) OnCatalogRestored(fn func()) {
	if fn == nil {
		return
	}
	e.bgMu.Lock()
	e.restoreCallbacks = append(e.restoreCallbacks, fn)
	e.bgMu.Unlock()
}

// OnDriveUpdated registers a callback invoked whenever a virtual drive is resized or has its access/RO flags updated.
func (e *Engine) OnDriveUpdated(fn func(metadata.VirtualDrive)) {
	if fn == nil {
		return
	}
	e.bgMu.Lock()
	e.driveUpdateCallbacks = append(e.driveUpdateCallbacks, fn)
	e.bgMu.Unlock()
}

// OnDriveDeleted registers a callback invoked immediately when a virtual drive enters deleting state.
func (e *Engine) OnDriveDeleted(fn func(string)) {
	if fn == nil {
		return
	}
	e.bgMu.Lock()
	e.driveDeleteCallbacks = append(e.driveDeleteCallbacks, fn)
	e.bgMu.Unlock()
}

func (e *Engine) notifyDriveUpdated(drv metadata.VirtualDrive) {
	e.bgMu.Lock()
	cbs := make([]func(metadata.VirtualDrive), len(e.driveUpdateCallbacks))
	copy(cbs, e.driveUpdateCallbacks)
	e.bgMu.Unlock()
	for _, fn := range cbs {
		fn(drv)
	}
}

func (e *Engine) notifyDriveDeleted(name string) {
	e.bgMu.Lock()
	cbs := make([]func(string), len(e.driveDeleteCallbacks))
	copy(cbs, e.driveDeleteCallbacks)
	e.bgMu.Unlock()
	for _, fn := range cbs {
		fn(name)
	}
}

// CipherProvider returns the active encryption provider ("local", "vault-transit", or "oci-kms").
func (e *Engine) CipherProvider() string {
	if e.cipher == nil {
		return "local"
	}
	return e.cipher.Provider()
}

// ActiveKeyID returns the key identifier used to encrypt new objects.
func (e *Engine) ActiveKeyID() string {
	if e.cipher == nil {
		return "local-v1"
	}
	return e.cipher.ActiveKeyID()
}

// EnvelopeMode reports whether new objects use DBK2 envelope encryption.
func (e *Engine) EnvelopeMode() bool {
	return e.cipher != nil && e.cipher.IsEnvelopeMode()
}

// Cipher returns the underlying Cipher (used for encrypting dynamic credential stores).
func (e *Engine) Cipher() *crypto.Cipher { return e.cipher }

// Meta returns the underlying SQLite metadata store for unified config/history persistence.
func (e *Engine) Meta() *metadata.Store { return e.meta }

// RecordClientIO records live client read/write bytes (e.g. from NBD virtual drives)
// into the throughput telemetry counters.
func (e *Engine) RecordClientIO(inBytes, outBytes uint64) {
	if inBytes > 0 {
		e.metrics.ClientBytesIn.Add(inBytes)
	}
	if outBytes > 0 {
		e.metrics.ClientBytesOut.Add(outBytes)
	}
}

// SetMaxStorageBytes sets a soft/hard storage cap in bytes (0 = unlimited / auto-detect Drive quota).
// Can be freely increased or decreased across restarts without harming existing objects.
func (e *Engine) SetMaxStorageBytes(limit int64) {
	if limit < 0 {
		limit = 0
	}
	e.maxStorageBytes.Store(limit)
}

// MaxStorageBytes returns the configured storage cap in bytes (0 = auto-detect).
func (e *Engine) MaxStorageBytes() int64 { return e.maxStorageBytes.Load() }

// TotalUsedBytes returns the total plaintext bytes stored across all buckets.
func (e *Engine) TotalUsedBytes() int64 { return e.meta.TotalUsedBytes() }

// StorageQuota returns (totalBytes, usedBytes, ok) respecting MaxStorageBytes if configured,
// otherwise querying the backing cloud account's real storageQuota.
func (e *Engine) StorageQuota(ctx context.Context) (uint64, uint64, bool) {
	if capBytes := e.MaxStorageBytes(); capBytes > 0 {
		return uint64(capBytes), uint64(e.meta.TotalUsedBytes()), true
	}
	qp, ok := e.backend.(backend.QuotaProvider)
	if !ok {
		return 0, 0, false
	}
	total, used, err := qp.StorageQuota(ctx)
	if err != nil || total == 0 {
		return 0, 0, false
	}
	return total, used, true
}

func (e *Engine) isDriveBlockBucket(bucket string) bool {
	if !strings.HasPrefix(bucket, "nbd-") {
		return false
	}
	_, err := e.meta.GetDrive(strings.TrimPrefix(bucket, "nbd-"))
	return err == nil
}

// reserveQuota atomically verifies and reserves storage capacity for writing plainSize bytes
// to (bucket, key) so concurrent uploads cannot overshoot MaxStorageBytes via TOCTOU.
func (e *Engine) reserveQuota(bucket, key string, plainSize int64) (func(), error) {
	capBytes := e.MaxStorageBytes()
	if capBytes <= 0 || e.isDriveBlockBucket(bucket) {
		return func() {}, nil
	}

	e.quotaMu.Lock()
	var oldSize int64
	if prev, err := e.meta.GetObject(bucket, key); err == nil {
		oldSize = prev.Size
	}
	delta := plainSize - oldSize
	if delta > 0 {
		committed := e.meta.NonDriveUsedBytes() + e.meta.TotalAllocatedDriveBytes() + e.reservedQuotaBytes
		if committed+delta > capBytes {
			e.quotaMu.Unlock()
			return nil, ErrStorageQuotaExceeded
		}
		e.reservedQuotaBytes += delta
	}
	e.quotaMu.Unlock()

	if delta <= 0 {
		return func() {}, nil
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			e.quotaMu.Lock()
			e.reservedQuotaBytes -= delta
			if e.reservedQuotaBytes < 0 {
				e.reservedQuotaBytes = 0
			}
			e.quotaMu.Unlock()
		})
	}, nil
}

// PutObject encrypts r (or stores raw plaintext if the bucket is configured as plaintext/native Drive),
// caches the blob on local SSD, uploads it to the backend, and atomically updates the metadata index.
func (e *Engine) PutObject(ctx context.Context, bucket, key, contentType string, r io.Reader) (metadata.ObjectMeta, error) {
	return e.putObject(ctx, bucket, key, PutOptions{ContentType: contentType}, r)
}

// PutObjectWithOptions writes an object with custom user metadata (x-amz-meta-*) and/or explicit ETag override.
func (e *Engine) PutObjectWithOptions(ctx context.Context, bucket, key string, opts PutOptions, r io.Reader) (metadata.ObjectMeta, error) {
	return e.putObject(ctx, bucket, key, opts, r)
}

func cloneUserMeta(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	cp := make(map[string]string, len(in))
	for k, v := range in {
		cp[k] = v
	}
	return cp
}

func (e *Engine) putObject(ctx context.Context, bucket, key string, opts PutOptions, r io.Reader) (metadata.ObjectMeta, error) {
	bkt, err := e.meta.GetBucket(bucket)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	if err := metadata.ValidateObjectKey(key); err != nil {
		return metadata.ObjectMeta{}, err
	}
	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	etagOverride := opts.ETagOverride
	userMeta := cloneUserMeta(opts.UserMeta)

	isWriteBack := e.isWriteBackEnabled()
	if isWriteBack {
		if err := e.cache.WaitForPinSpace(ctx); err != nil {
			return metadata.ObjectMeta{}, err
		}
	}

	// Stage directly on the cache filesystem (avoids /tmp exhaustion and enables O(1) atomic rename)
	tmp, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-put-*")
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return metadata.ObjectMeta{}, err
	}

	src := r
	var md5Hash io.Writer
	var md5Hasher interface{ Sum([]byte) []byte }
	if etagOverride == "" {
		h := md5.New()
		md5Hash = h
		md5Hasher = h
		src = io.TeeReader(r, md5Hash)
	}

	var plainSize, storedSize int64
	var keyTag string
	if bkt.Encrypted {
		encCipher := e.cipher
		if opts.cipherOverride != nil {
			encCipher = opts.cipherOverride
		}
		plainSize, storedSize, keyTag, err = encCipher.EncryptStreamWithTagContext(ctx, tmp, src)
		if err != nil {
			return metadata.ObjectMeta{}, fmt.Errorf("engine: encrypt: %w", err)
		}
	} else {
		plainSize, err = io.Copy(tmp, src)
		if err != nil {
			return metadata.ObjectMeta{}, fmt.Errorf("engine: stage plaintext: %w", err)
		}
		storedSize = plainSize
	}
	if err := tmp.Sync(); err != nil {
		return metadata.ObjectMeta{}, fmt.Errorf("engine: fsync staged object: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return metadata.ObjectMeta{}, err
	}

	releaseQuota, err := e.reserveQuota(bucket, key, plainSize)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	defer releaseQuota()

	if plainSize > 0 {
		e.metrics.ClientBytesIn.Add(uint64(plainSize))
	}

	etag := etagOverride
	if etag == "" {
		etag = hex.EncodeToString(md5Hasher.Sum(nil))
	}
	ck := cacheKey(bucket, key)
	now := time.Now().UTC()
	modTime := now
	if opts.LastModifiedOverride != nil && !opts.LastModifiedOverride.IsZero() {
		modTime = opts.LastModifiedOverride.UTC()
	}

	// Async write-back path: commit pinned to local SSD, update sequence, and persist SQLite
	// metadata inside a single wbMu critical section so concurrent PutObject/DeleteObject/worker
	// transitions are strictly linearizable.
	if isWriteBack {
		var expiredNativeRemote string
		e.wbMu.Lock()
		if err := e.cache.CommitFile(ck, tmpPath, storedSize, true); err != nil {
			e.wbMu.Unlock()
			return metadata.ObjectMeta{}, fmt.Errorf("engine: cache commit: %w", err)
		}
		cleanupTmp = false

		var oldRemoteID string
		if prev, err := e.meta.GetObject(bucket, key); err == nil {
			if !bkt.Encrypted && bkt.RetentionSeconds > 0 &&
				prev.LastModified.Before(now.Add(-time.Duration(bkt.RetentionSeconds)*time.Second)) {
				expiredNativeRemote = prev.RemoteID
			} else {
				oldRemoteID = prev.RemoteID
			}
		}
		prevSeq, hadPrevSeq := e.wbSeq[ck]
		e.wbCounter++
		seq := e.wbCounter
		e.wbSeq[ck] = seq
		meta := metadata.ObjectMeta{
			Bucket:       bucket,
			Key:          key,
			Size:         plainSize,
			CipherSize:   storedSize,
			ETag:         etag,
			ContentType:  contentType,
			UserMeta:     userMeta,
			RemoteID:     oldRemoteID,
			LastModified: modTime,
			Synced:       false,
			Encrypted:    bkt.Encrypted,
			KeyID:        keyTag,
		}
		if err := e.meta.PutObject(meta); err != nil {
			if hadPrevSeq {
				e.wbSeq[ck] = prevSeq
			} else {
				delete(e.wbSeq, ck)
				e.cache.Unpin(ck)
			}
			e.wbMu.Unlock()
			return metadata.ObjectMeta{}, err
		}
		e.enqueueCoalescedLocked(bucket, key, seq)
		e.wbMu.Unlock()

		if expiredNativeRemote != "" {
			_ = e.backend.DeleteBlob(ctx, expiredNativeRemote)
		}
		return meta, nil
	}

	// Synchronous path: upload from the private staged temp file BEFORE mutating SQLite or DiskLRU
	// so a failed backend upload never poisons the local SSD cache with uncommitted bytes.
	var hintOldRemoteID string
	var expiredNativeRemote string
	if prev, err := e.meta.GetObject(bucket, key); err == nil {
		if !bkt.Encrypted && bkt.RetentionSeconds > 0 &&
			prev.LastModified.Before(now.Add(-time.Duration(bkt.RetentionSeconds)*time.Second)) {
			expiredNativeRemote = prev.RemoteID
		} else {
			hintOldRemoteID = prev.RemoteID
		}
	}

	sf, err := os.Open(tmpPath)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	var remoteID string
	if bkt.Encrypted {
		remoteID, err = e.backend.PutBlob(ctx, blobName(bucket, key), sf, storedSize)
	} else if nps, ok := e.backend.(backend.NativePathStore); ok {
		remoteID, err = nps.PutNativeBlob(ctx, bucket, key, contentType, hintOldRemoteID, sf, storedSize)
	} else {
		remoteID, err = e.backend.PutBlob(ctx, bucket+"/"+key, sf, storedSize)
	}
	_ = sf.Close()
	if err != nil {
		return metadata.ObjectMeta{}, fmt.Errorf("engine: backend upload: %w", err)
	}

	syncModTime := time.Now().UTC()
	if opts.LastModifiedOverride != nil && !opts.LastModifiedOverride.IsZero() {
		syncModTime = opts.LastModifiedOverride.UTC()
	}
	meta := metadata.ObjectMeta{
		Bucket:       bucket,
		Key:          key,
		Size:         plainSize,
		CipherSize:   storedSize,
		ETag:         etag,
		ContentType:  contentType,
		UserMeta:     userMeta,
		RemoteID:     remoteID,
		LastModified: syncModTime,
		Synced:       true,
		Encrypted:    bkt.Encrypted,
		KeyID:        keyTag,
	}

	var replacedRemote string
	e.wbMu.Lock()
	if prev, err := e.meta.GetObject(bucket, key); err == nil && prev.RemoteID != "" && prev.RemoteID != remoteID {
		replacedRemote = prev.RemoteID
	}
	if err := e.meta.PutObject(meta); err != nil {
		e.wbMu.Unlock()
		if remoteID != hintOldRemoteID && remoteID != replacedRemote {
			_ = e.backend.DeleteBlob(ctx, remoteID)
		}
		return metadata.ObjectMeta{}, err
	}
	delete(e.wbSeq, ck)
	if err := e.cache.CommitFile(ck, tmpPath, storedSize, false); err == nil {
		cleanupTmp = false
	}
	e.wbCond.Broadcast()
	e.wbMu.Unlock()

	for _, oldID := range []string{replacedRemote, expiredNativeRemote} {
		if oldID != "" && oldID != remoteID {
			_ = e.backend.DeleteBlob(ctx, oldID)
		}
	}
	return meta, nil
}

// openObjectForRead atomically snapshots ObjectMeta and opens any warm SSD cache file under wbMu
// so unsynced objects can never sync+evict between metadata lookup and cache open, and warm reads
// always receive a file handle matching the returned ObjectMeta (Size, ETag, Encrypted).
func (e *Engine) openObjectForRead(ctx context.Context, bucket, key string) (metadata.ObjectMeta, readSeekCloser, error) {
	ck := cacheKey(bucket, key)

	e.wbMu.Lock()
	meta, err := e.meta.GetObject(bucket, key)
	if err != nil {
		e.wbMu.Unlock()
		return metadata.ObjectMeta{}, nil, err
	}
	if f, _, ok := e.cache.Open(ck); ok {
		e.wbMu.Unlock()
		e.metrics.CacheHits.Add(1)
		return meta, f, nil
	}
	e.wbMu.Unlock()

	e.metrics.CacheMisses.Add(1)
	if meta.RemoteID == "" {
		return metadata.ObjectMeta{}, nil, errors.New("engine: unsynced object missing from local cache")
	}
	if err := ctx.Err(); err != nil {
		return metadata.ObjectMeta{}, nil, err
	}

	sfKey := ck + "\x00" + meta.RemoteID

	e.sfMu.Lock()
	call, inflight := e.sfCalls[sfKey]
	if inflight && !call.finished {
		call.waiters++
		e.sfMu.Unlock()
		f, ferr := e.waitOnSingleflight(ctx, ck, call)
		if ferr != nil && errors.Is(ferr, backend.ErrNotFound) {
			if _, curErr := e.meta.GetObject(bucket, key); errors.Is(curErr, metadata.ErrObjectNotFound) {
				return metadata.ObjectMeta{}, nil, metadata.ErrObjectNotFound
			}
		}
		return meta, f, ferr
	}

	fetchCtx, cancelFetch := context.WithCancel(context.Background())
	call = &inflightFetch{
		done:    make(chan struct{}),
		cancel:  cancelFetch,
		waiters: 1,
	}
	e.sfCalls[sfKey] = call
	e.sfMu.Unlock()

	go e.runSingleflightFetch(fetchCtx, sfKey, bucket, key, ck, meta.RemoteID, call)
	f, ferr := e.waitOnSingleflight(ctx, ck, call)
	if ferr != nil && errors.Is(ferr, backend.ErrNotFound) {
		if _, curErr := e.meta.GetObject(bucket, key); errors.Is(curErr, metadata.ErrObjectNotFound) {
			return metadata.ObjectMeta{}, nil, metadata.ErrObjectNotFound
		}
	}
	return meta, f, ferr
}

func (e *Engine) runSingleflightFetch(fetchCtx context.Context, sfKey, bucket, key, ck, remoteID string, call *inflightFetch) {
	defer call.cancel()

	var tmpPath string
	var stagedSize int64
	cleanupTmp := true
	defer func() {
		if cleanupTmp && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	rc, fetchErr := e.backend.GetBlob(fetchCtx, remoteID)
	if fetchErr != nil {
		fetchErr = fmt.Errorf("engine: fetch backend blob: %w", fetchErr)
	} else {
		tmp, terr := os.CreateTemp(e.cache.StagingDir(), ".dbkt-fetch-*")
		if terr != nil {
			_ = rc.Close()
			fetchErr = fmt.Errorf("engine: stage backend blob: %w", terr)
		} else {
			tmpPath = tmp.Name()
			if cerr := tmp.Chmod(0o600); cerr != nil {
				_ = tmp.Close()
				_ = rc.Close()
				fetchErr = cerr
			} else {
				n, copyErr := io.Copy(tmp, rc)
				_ = rc.Close()
				if copyErr != nil {
					_ = tmp.Close()
					fetchErr = fmt.Errorf("engine: download backend blob: %w", copyErr)
				} else if syncErr := tmp.Sync(); syncErr != nil {
					_ = tmp.Close()
					fetchErr = fmt.Errorf("engine: fsync fetched blob: %w", syncErr)
				} else if closeErr := tmp.Close(); closeErr != nil {
					fetchErr = closeErr
				} else {
					stagedSize = n
				}
			}
		}
	}

	// Lock sfMu first to freeze the remaining waiter count and detach sfKey atomically
	e.sfMu.Lock()
	call.finished = true
	delete(e.sfCalls, sfKey)
	remainingWaiters := call.waiters
	e.sfMu.Unlock()

	if fetchErr != nil || remainingWaiters <= 0 {
		call.err = fetchErr
		close(call.done)
		return
	}

	// Only populate DiskLRU if no newer write-back overwrite or delete occurred while downloading
	e.wbMu.Lock()
	_, hasPendingWB := e.wbSeq[ck]
	curMeta, metaErr := e.meta.GetObject(bucket, key)
	canPopulateCache := !hasPendingWB && metaErr == nil && curMeta.RemoteID == remoteID
	if canPopulateCache {
		committed, cerr := e.cache.CommitIfUnpinnedWithHolds(ck, tmpPath, stagedSize, remainingWaiters)
		if cerr == nil && committed {
			call.inCache = true
			cleanupTmp = false
		} else if cerr != nil {
			call.err = fmt.Errorf("engine: populate cache: %w", cerr)
		}
	}
	e.wbMu.Unlock()

	if call.err == nil && !call.inCache {
		// Serve waiting callers cleanly from the downloaded temp file without clobbering newer cache state
		st := &sharedTemp{path: tmpPath}
		st.refs.Store(int32(remainingWaiters))
		call.fallbackTemp = st
		cleanupTmp = false
	}
	close(call.done)
}

func (e *Engine) waitOnSingleflight(ctx context.Context, ck string, call *inflightFetch) (readSeekCloser, error) {
	select {
	case <-call.done:
		return e.openFinishedFetch(ck, call)
	case <-ctx.Done():
		e.sfMu.Lock()
		if call.finished {
			e.sfMu.Unlock()
			<-call.done
			e.discardFinishedFetchSlot(ck, call)
			return nil, ctx.Err()
		}
		call.waiters--
		shouldCancel := call.waiters <= 0
		e.sfMu.Unlock()
		if shouldCancel {
			call.cancel()
		}
		return nil, ctx.Err()
	}
}

func (e *Engine) openFinishedFetch(ck string, call *inflightFetch) (readSeekCloser, error) {
	if call.err != nil {
		return nil, call.err
	}
	if call.inCache {
		f, _, ok := e.cache.OpenAndReleaseHold(ck)
		if !ok {
			return nil, errors.New("engine: cached blob unavailable after singleflight fetch")
		}
		return f, nil
	}
	if call.fallbackTemp != nil {
		f, err := os.Open(call.fallbackTemp.path)
		if err != nil {
			if call.fallbackTemp.refs.Add(-1) <= 0 {
				_ = os.Remove(call.fallbackTemp.path)
			}
			return nil, err
		}
		return &tempFileReader{File: f, shared: call.fallbackTemp}, nil
	}
	return nil, errors.New("engine: singleflight fetch produced no backing file")
}

func (e *Engine) discardFinishedFetchSlot(ck string, call *inflightFetch) {
	if call.err != nil {
		return
	}
	if call.inCache {
		e.cache.ReleaseHold(ck)
		return
	}
	if call.fallbackTemp != nil && call.fallbackTemp.refs.Add(-1) <= 0 {
		_ = os.Remove(call.fallbackTemp.path)
	}
}

// GetObjectRange streams only [offset, offset+length) of the decrypted object into w
// using O(chunkSize) constant memory via seekable AEAD decryption.
func (e *Engine) GetObjectRange(ctx context.Context, bucket, key string, offset, length int64, w io.Writer) (metadata.ObjectMeta, error) {
	meta, f, err := e.openObjectForRead(ctx, bucket, key)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	defer f.Close()

	var n int64
	if meta.Encrypted {
		n, err = e.cipher.DecryptRangeContext(ctx, w, f, offset, length)
		if err != nil {
			return metadata.ObjectMeta{}, fmt.Errorf("engine: decrypt range: %w", err)
		}
	} else {
		if offset < 0 || length < 0 {
			return metadata.ObjectMeta{}, errors.New("engine: invalid range")
		}
		if offset < meta.Size {
			want := length
			if offset+want > meta.Size {
				want = meta.Size - offset
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return metadata.ObjectMeta{}, fmt.Errorf("engine: seek plaintext range: %w", err)
			}
			n, err = io.CopyN(w, f, want)
			if err != nil && !errors.Is(err, io.EOF) {
				return metadata.ObjectMeta{}, fmt.Errorf("engine: copy plaintext range: %w", err)
			}
		}
	}
	if n > 0 {
		e.metrics.ClientBytesOut.Add(uint64(n))
	}
	return meta, nil
}

// GetObject streams the object into w (decrypting if encrypted, or copying directly if plaintext),
// serving from SSD cache when warm or fetching & caching from the backend on cache miss.
func (e *Engine) GetObject(ctx context.Context, bucket, key string, w io.Writer) (metadata.ObjectMeta, error) {
	meta, f, err := e.openObjectForRead(ctx, bucket, key)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	defer f.Close()

	var n int64
	if meta.Encrypted {
		n, err = e.cipher.DecryptStreamContext(ctx, w, f)
		if err != nil {
			return metadata.ObjectMeta{}, fmt.Errorf("engine: decrypt object: %w", err)
		}
	} else {
		n, err = io.Copy(w, f)
		if err != nil {
			return metadata.ObjectMeta{}, fmt.Errorf("engine: copy plaintext object: %w", err)
		}
	}
	if n > 0 {
		e.metrics.ClientBytesOut.Add(uint64(n))
	}
	return meta, nil
}

// DeleteObject deletes the remote blob first (so network failures never orphan cloud blobs),
// then removes the local SSD cache entry and SQLite metadata record. Any in-flight background
// upload for the key is invalidated so it discards its blob instead of resurrecting the object.
func (e *Engine) DeleteObject(ctx context.Context, bucket, key string) error {
	obj, err := e.meta.GetObject(bucket, key)
	if err != nil {
		return err
	}
	if obj.RemoteID != "" {
		if err := e.backend.DeleteBlob(ctx, obj.RemoteID); err != nil && !errors.Is(err, backend.ErrNotFound) && !isNotFoundErr(err) {
			return err
		}
	}
	ck := cacheKey(bucket, key)

	e.wbMu.Lock()
	delete(e.wbSeq, ck)
	// An upload may have committed a newer RemoteID after we read obj; delete that blob too.
	var raced string
	if cur, err := e.meta.GetObject(bucket, key); err == nil && cur.RemoteID != "" && cur.RemoteID != obj.RemoteID {
		raced = cur.RemoteID
	}
	e.cache.Unpin(ck)
	e.cache.Delete(ck)
	_, derr := e.meta.DeleteObject(bucket, key)
	e.wbCond.Broadcast()
	e.wbMu.Unlock()

	if raced != "" {
		if err := e.backend.DeleteBlob(ctx, raced); err != nil && !errors.Is(err, backend.ErrNotFound) && !isNotFoundErr(err) {
			e.logger.Warn("failed to delete concurrently uploaded blob", "bucket", bucket, "key", key, "err", err)
		}
	}
	if derr != nil && !errors.Is(derr, metadata.ErrObjectNotFound) {
		return derr
	}
	return nil
}

// --- Multipart Upload Support (for Loki, Nextcloud, Restic, large files) ---

func (e *Engine) InitiateMultipart(bucket, key, contentType string) (string, error) {
	return e.InitiateMultipartWithMeta(bucket, key, contentType, nil)
}

func (e *Engine) InitiateMultipartWithMeta(bucket, key, contentType string, userMeta map[string]string) (string, error) {
	if err := metadata.ValidateObjectKey(key); err != nil {
		return "", err
	}
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	uploadID := hex.EncodeToString(raw[:])
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	u := &metadata.MultipartUpload{
		UploadID:    uploadID,
		Bucket:      bucket,
		Key:         key,
		ContentType: contentType,
		UserMeta:    cloneUserMeta(userMeta),
		CreatedAt:   time.Now().UTC(),
		Parts:       make(map[int]metadata.MultipartPart),
	}
	if err := e.meta.CreateMultipart(u); err != nil {
		return "", err
	}
	return uploadID, nil
}

// GetMultipartUpload returns an in-progress multipart upload along with its staged parts.
func (e *Engine) GetMultipartUpload(bucket, key, uploadID string) (*metadata.MultipartUpload, error) {
	u, err := e.meta.GetMultipart(uploadID)
	if err != nil {
		return nil, err
	}
	if u.Bucket != bucket || u.Key != key {
		return nil, metadata.ErrUploadNotFound
	}
	return u, nil
}

// ListBucketMultipartUploads returns active multipart uploads in bucket matching optional prefix.
func (e *Engine) ListBucketMultipartUploads(bucket, prefix string) ([]metadata.MultipartUpload, error) {
	if _, err := e.meta.GetBucket(bucket); err != nil {
		return nil, err
	}
	all, err := e.meta.ListMultipartUploads()
	if err != nil {
		return nil, err
	}
	var out []metadata.MultipartUpload
	for _, u := range all {
		if u.Bucket != bucket {
			continue
		}
		if prefix != "" && !strings.HasPrefix(u.Key, prefix) {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key == out[j].Key {
			return out[i].UploadID < out[j].UploadID
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (e *Engine) UploadPart(bucket, key, uploadID string, partNumber int, r io.Reader) (string, error) {
	u, err := e.meta.GetMultipart(uploadID)
	if err != nil {
		return "", err
	}
	if u.Bucket != bucket || u.Key != key {
		return "", metadata.ErrUploadNotFound
	}
	if partNumber < 1 || partNumber > 10000 {
		return "", errors.New("engine: invalid part number")
	}
	bkt, err := e.meta.GetBucket(bucket)
	if err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-part-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", err
	}

	md5Hash := md5.New()
	tee := io.TeeReader(r, md5Hash)
	var plainSize, storedSize int64
	if bkt.Encrypted && e.cipher != nil {
		plainSize, storedSize, err = e.cipher.EncryptStream(tmp, tee)
		if err != nil {
			return "", fmt.Errorf("engine: encrypt multipart part: %w", err)
		}
	} else {
		plainSize, err = io.Copy(tmp, tee)
		if err != nil {
			return "", fmt.Errorf("engine: stage multipart part: %w", err)
		}
		storedSize = plainSize
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("engine: fsync multipart part: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	etag := hex.EncodeToString(md5Hash.Sum(nil))
	partCacheKey := fmt.Sprintf("mpu:%s:%05d", uploadID, partNumber)

	e.mpuMu.Lock()
	defer e.mpuMu.Unlock()

	// Re-verify upload still exists (was not concurrently aborted) and check quota atomically
	curU, err := e.meta.GetMultipart(uploadID)
	if err != nil {
		return "", err
	}
	var otherPartsBytes int64
	for pn, p := range curU.Parts {
		if pn != partNumber {
			otherPartsBytes += p.Size
		}
	}
	if capBytes := e.MaxStorageBytes(); capBytes > 0 && !e.isDriveBlockBucket(bucket) {
		e.quotaMu.Lock()
		var oldSize int64
		if prev, err := e.meta.GetObject(bucket, key); err == nil {
			oldSize = prev.Size
		}
		used := e.meta.NonDriveUsedBytes() + e.meta.TotalAllocatedDriveBytes() + e.reservedQuotaBytes
		exceeds := (used - oldSize + otherPartsBytes + plainSize) > capBytes
		e.quotaMu.Unlock()
		if exceeds {
			return "", ErrStorageQuotaExceeded
		}
	}

	if err := e.cache.CommitFile(partCacheKey, tmpPath, storedSize, true); err != nil {
		return "", err
	}
	cleanupTmp = false

	if err := e.meta.PutMultipartPart(uploadID, metadata.MultipartPart{
		PartNumber: partNumber,
		ETag:       etag,
		Size:       plainSize,
		CacheKey:   partCacheKey,
	}); err != nil {
		e.cache.Unpin(partCacheKey)
		e.cache.Delete(partCacheKey)
		return "", err
	}
	return etag, nil
}

func (e *Engine) CompleteMultipart(ctx context.Context, bucket, key, uploadID string, partNumbers []int) (metadata.ObjectMeta, error) {
	parts := make([]CompletedPart, len(partNumbers))
	for i, pn := range partNumbers {
		parts[i] = CompletedPart{PartNumber: pn}
	}
	return e.CompleteMultipartWithParts(ctx, bucket, key, uploadID, parts)
}

func (e *Engine) CompleteMultipartWithParts(ctx context.Context, bucket, key, uploadID string, parts []CompletedPart) (metadata.ObjectMeta, error) {
	u, err := e.meta.GetMultipart(uploadID)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}
	if u.Bucket != bucket || u.Key != key {
		return metadata.ObjectMeta{}, metadata.ErrUploadNotFound
	}
	bkt, err := e.meta.GetBucket(bucket)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}

	if len(parts) == 0 {
		pns := make([]int, 0, len(u.Parts))
		for pn := range u.Parts {
			pns = append(pns, pn)
		}
		sort.Ints(pns)
		for _, pn := range pns {
			parts = append(parts, CompletedPart{PartNumber: pn})
		}
	}
	if len(parts) == 0 {
		return metadata.ObjectMeta{}, fmt.Errorf("%w: upload contains zero parts", ErrInvalidPart)
	}

	// Verify strictly ascending order, existence, and ETag match upfront in memory,
	// computing the AWS S3 multipart ETag (<md5-of-raw-part-md5s>-<partCount>) before PutObject.
	prevPN := 0
	var etagBuf bytes.Buffer
	selectedParts := make([]metadata.MultipartPart, 0, len(parts))
	for _, cp := range parts {
		if cp.PartNumber <= prevPN {
			return metadata.ObjectMeta{}, ErrInvalidPartOrder
		}
		prevPN = cp.PartNumber
		stored, ok := u.Parts[cp.PartNumber]
		if !ok {
			return metadata.ObjectMeta{}, fmt.Errorf("%w: part %d", ErrInvalidPart, cp.PartNumber)
		}
		if wantETag := strings.Trim(strings.TrimSpace(cp.ETag), "\""); wantETag != "" && !strings.EqualFold(wantETag, stored.ETag) {
			return metadata.ObjectMeta{}, fmt.Errorf("%w: part %d etag mismatch", ErrInvalidPart, cp.PartNumber)
		}
		b, _ := hex.DecodeString(stored.ETag)
		etagBuf.Write(b)
		selectedParts = append(selectedParts, stored)
	}
	sum := md5.Sum(etagBuf.Bytes())
	multipartETag := fmt.Sprintf("%s-%d", hex.EncodeToString(sum[:]), len(selectedParts))

	// Stream parts lazily one file descriptor at a time (O(1) open FDs even for 10,000 parts),
	// decrypting encrypted part blobs on the fly so plaintext never rests on SSD.
	pr, pw := io.Pipe()
	defer pr.Close()
	encryptedParts := bkt.Encrypted && e.cipher != nil
	go func() {
		for _, p := range selectedParts {
			if err := ctx.Err(); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			f, _, ok := e.cache.Open(p.CacheKey)
			if !ok {
				_ = pw.CloseWithError(fmt.Errorf("engine: cached part %d unavailable", p.PartNumber))
				return
			}
			var copyErr error
			if encryptedParts {
				_, copyErr = e.cipher.DecryptStreamContext(ctx, pw, f)
			} else {
				_, copyErr = io.Copy(pw, f)
			}
			_ = f.Close()
			if copyErr != nil {
				_ = pw.CloseWithError(fmt.Errorf("engine: read part %d: %w", p.PartNumber, copyErr))
				return
			}
		}
		_ = pw.Close()
	}()

	meta, err := e.putObject(ctx, bucket, key, PutOptions{
		ContentType:  u.ContentType,
		ETagOverride: multipartETag,
		UserMeta:     u.UserMeta,
	}, pr)
	if err != nil {
		return metadata.ObjectMeta{}, err
	}

	// Unpin and cleanup staging parts atomically under mpuMu
	e.mpuMu.Lock()
	removed, derr := e.meta.DeleteMultipart(uploadID)
	if derr == nil {
		for _, p := range removed.Parts {
			e.cache.Unpin(p.CacheKey)
			e.cache.Delete(p.CacheKey)
		}
	}
	e.mpuMu.Unlock()
	return meta, nil
}

func (e *Engine) AbortMultipart(uploadID string) error {
	e.mpuMu.Lock()
	defer e.mpuMu.Unlock()

	removed, err := e.meta.DeleteMultipart(uploadID)
	if err != nil {
		return err
	}
	for _, p := range removed.Parts {
		e.cache.Unpin(p.CacheKey)
		e.cache.Delete(p.CacheKey)
	}
	return nil
}
