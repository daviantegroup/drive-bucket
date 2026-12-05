package cache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultPinHeadroomMinBytes int64 = 64 * 1024 * 1024 // 64 MiB threshold before default 2x pin backpressure

type entry struct {
	hk     string        // 64-char lowercase SHA-256 hex digest of key
	path   string        // backing file path inside shard directory
	size   int64         // byte length on disk
	pinned bool          // true while awaiting write-back upload or multipart completion
	holds  int           // short-lived singleflight reader holds preventing immediate eviction
	elem   *list.Element // non-nil iff !pinned (lives in c.unpinned)
}

// DiskLRU is a thread-safe, SSD-backed LRU cache with startup shard indexing,
// crash-temp cleanup, O(1) unpinned eviction, atomic commits, and pin backpressure.
type DiskLRU struct {
	mu             sync.Mutex
	pinCond        *sync.Cond
	dir            string
	maxBytes       int64
	maxPinnedBytes int64
	curBytes       int64
	pinnedBytes    int64
	unpinned       *list.List        // Front = MRU unpinned, Back = LRU unpinned; never holds pinned entries
	items          map[string]*entry // keyed by 64-char SHA-256 hex digest
	stalePaths     []string          // open-handle files on Windows awaiting deferred unlink
	genCounter     atomic.Uint64
}

type diskScanItem struct {
	hk      string
	path    string
	size    int64
	modTime time.Time
	gen     uint64
}

// NewDiskLRU initializes a disk-backed LRU cache in dir capped at maxBytes.
// Existing shard files from a previous daemon run are indexed in mtime order
// without evicting before the storage engine has had a chance to re-pin unsynced
// write-back and multipart objects; crash leftovers in .tmp and shards are purged.
func NewDiskLRU(dir string, maxBytes int64) (*DiskLRU, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cache: mkdir %q: %w", dir, err)
	}
	stagingDir := filepath.Join(dir, ".tmp")
	_ = os.RemoveAll(stagingDir)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("cache: mkdir staging %q: %w", dir, err)
	}

	var defaultMaxPin int64
	if maxBytes >= defaultPinHeadroomMinBytes {
		defaultMaxPin = maxBytes * 2
	}

	c := &DiskLRU{
		dir:            dir,
		maxBytes:       maxBytes,
		maxPinnedBytes: defaultMaxPin,
		unpinned:       list.New(),
		items:          make(map[string]*entry),
	}
	c.pinCond = sync.NewCond(&c.mu)
	c.scanExistingOnStartup()
	return c, nil
}

func (c *DiskLRU) scanExistingOnStartup() {
	topEntries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}

	bestByHK := make(map[string]diskScanItem)
	var maxGen uint64

	for _, shardDE := range topEntries {
		name := shardDE.Name()
		if name == ".tmp" || !shardDE.IsDir() || !isHexShardDir(name) {
			continue
		}
		shardPath := filepath.Join(c.dir, name)
		files, err := os.ReadDir(shardPath)
		if err != nil {
			continue
		}
		for _, fde := range files {
			fname := fde.Name()
			fpath := filepath.Join(shardPath, fname)
			if fde.IsDir() || strings.HasPrefix(fname, ".") {
				_ = os.RemoveAll(fpath)
				continue
			}
			hk, gen, ok := parseCacheFilename(fname)
			if !ok || hk[:2] != name {
				_ = os.Remove(fpath)
				continue
			}
			fi, err := fde.Info()
			if err != nil || !fi.Mode().IsRegular() {
				_ = os.Remove(fpath)
				continue
			}
			if gen > maxGen {
				maxGen = gen
			}
			cand := diskScanItem{
				hk:      hk,
				path:    fpath,
				size:    fi.Size(),
				modTime: fi.ModTime(),
				gen:     gen,
			}
			if prev, exists := bestByHK[hk]; exists {
				// Keep the newer generation/mtime and unlink the superseded file
				if cand.gen > prev.gen || (cand.gen == prev.gen && cand.modTime.After(prev.modTime)) {
					_ = os.Remove(prev.path)
					bestByHK[hk] = cand
				} else {
					_ = os.Remove(cand.path)
				}
			} else {
				bestByHK[hk] = cand
			}
		}
	}

	if maxGen > 0 {
		c.genCounter.Store(maxGen)
	}
	if len(bestByHK) == 0 {
		return
	}

	scanned := make([]diskScanItem, 0, len(bestByHK))
	for _, item := range bestByHK {
		scanned = append(scanned, item)
	}
	// Oldest first so PushFront places oldest at Back (LRU) and newest at Front (MRU)
	sort.Slice(scanned, func(i, j int) bool {
		if scanned[i].modTime.Equal(scanned[j].modTime) {
			return scanned[i].hk < scanned[j].hk
		}
		return scanned[i].modTime.Before(scanned[j].modTime)
	})

	for _, item := range scanned {
		ent := &entry{
			hk:   item.hk,
			path: item.path,
			size: item.size,
		}
		ent.elem = c.unpinned.PushFront(ent)
		c.items[item.hk] = ent
		c.curBytes += item.size
	}
}

func isHexShardDir(name string) bool {
	if len(name) != 2 {
		return false
	}
	return isLowerHexChar(name[0]) && isLowerHexChar(name[1])
}

func isLowerHexChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func parseCacheFilename(name string) (hk string, gen uint64, ok bool) {
	base := name
	if dot := strings.IndexByte(name, '.'); dot >= 0 {
		base = name[:dot]
		g, err := strconv.ParseUint(name[dot+1:], 16, 64)
		if err != nil || g == 0 {
			return "", 0, false
		}
		gen = g
	}
	if len(base) != 64 {
		return "", 0, false
	}
	for i := 0; i < 64; i++ {
		if !isLowerHexChar(base[i]) {
			return "", 0, false
		}
	}
	return base, gen, true
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (c *DiskLRU) primaryPath(hk string) string {
	return filepath.Join(c.dir, hk[:2], hk)
}

// StagingDir returns a 0700 directory on the same filesystem as the cache for zero-copy atomic staging.
func (c *DiskLRU) StagingDir() string {
	stg := filepath.Join(c.dir, ".tmp")
	_ = os.MkdirAll(stg, 0o700)
	return stg
}

// MaxBytes returns the configured target unpinned cache capacity in bytes.
func (c *DiskLRU) MaxBytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxBytes
}

// PinnedBytes returns the total bytes currently pinned against eviction on disk.
func (c *DiskLRU) PinnedBytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pinnedBytes
}

// SetMaxPinnedBytes configures the maximum bytes allowed to be pinned simultaneously before
// WaitForPinSpace applies backpressure (0 disables pin backpressure).
func (c *DiskLRU) SetMaxPinnedBytes(limit int64) {
	c.mu.Lock()
	if limit < 0 {
		limit = 0
	}
	c.maxPinnedBytes = limit
	c.pinCond.Broadcast()
	c.mu.Unlock()
}

// MaxPinnedBytes returns the active pin backpressure ceiling in bytes (0 = disabled).
func (c *DiskLRU) MaxPinnedBytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxPinnedBytes
}

// WaitForPinSpace blocks when pinned bytes have reached maxPinnedBytes until background
// upload workers unpin space or ctx is cancelled. A single write when pinnedBytes == 0 is
// always permitted so an object larger than maxPinnedBytes never deadlocks itself.
func (c *DiskLRU) WaitForPinSpace(ctx context.Context) error {
	c.mu.Lock()
	if c.maxPinnedBytes <= 0 || c.pinnedBytes == 0 || c.pinnedBytes < c.maxPinnedBytes {
		c.mu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}

	stop := context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.pinCond.Broadcast()
		c.mu.Unlock()
	})
	defer stop()

	for c.maxPinnedBytes > 0 && c.pinnedBytes > 0 && c.pinnedBytes >= c.maxPinnedBytes {
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return err
		}
		c.pinCond.Wait()
	}
	c.mu.Unlock()
	return nil
}

// Evict enforces maxBytes across unpinned entries (called after startup re-pinning completes).
func (c *DiskLRU) Evict() {
	c.mu.Lock()
	c.sweepStalePathsLocked()
	c.evictLocked("")
	c.mu.Unlock()
}

// Put streams r into a temp file, fsyncs it, and atomically commits it into the LRU cache.
func (c *DiskLRU) Put(key string, r io.Reader) (int64, error) {
	return c.PutPinned(key, r, false)
}

// PutPinned streams r into a temp file, fsyncs it, and atomically commits it into the LRU cache with optional pinning.
func (c *DiskLRU) PutPinned(key string, r io.Reader, pin bool) (int64, error) {
	hk := hashKey(key)
	shardDir := filepath.Dir(c.primaryPath(hk))
	if err := os.MkdirAll(shardDir, 0o700); err != nil {
		return 0, err
	}

	tmp, err := os.CreateTemp(shardDir, ".dbkt-cache-*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, r)
	if err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := c.CommitFile(key, tmpName, n, pin); err != nil {
		return 0, err
	}
	cleanup = false
	return n, nil
}

// CommitFile atomically moves an already-fsynced file on the cache filesystem into the LRU under key.
func (c *DiskLRU) CommitFile(key, stagedPath string, size int64, pin bool) error {
	hk := hashKey(key)
	dst := c.primaryPath(hk)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepStalePathsLocked()
	_, err := c.commitLocked(hk, stagedPath, dst, size, pin, 0)
	return err
}

// CommitIfUnpinnedWithHolds commits stagedPath into the cache as unpinned ONLY IF key is not
// currently pinned, attaching holds short-lived reader references so concurrent cache pressure
// cannot evict the entry before waiting singleflight callers open their file handles.
// If key is currently pinned, stagedPath is left untouched and committed=false is returned.
func (c *DiskLRU) CommitIfUnpinnedWithHolds(key, stagedPath string, size int64, holds int) (bool, error) {
	hk := hashKey(key)
	dst := c.primaryPath(hk)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepStalePathsLocked()

	if existing, ok := c.items[hk]; ok && existing.pinned {
		return false, nil
	}
	if _, err := c.commitLocked(hk, stagedPath, dst, size, false, holds); err != nil {
		return false, err
	}
	return true, nil
}

func (c *DiskLRU) commitLocked(hk, stagedPath, primaryDst string, size int64, pin bool, addHolds int) (*entry, error) {
	finalDst := primaryDst
	if err := os.Rename(stagedPath, finalDst); err != nil {
		// On Windows, renaming over a path currently open for reading/uploading fails with
		// a sharing violation; fall back to a unique generation filename in the same shard.
		if _, statErr := os.Stat(stagedPath); statErr != nil {
			return nil, err
		}
		gen := c.genCounter.Add(1)
		finalDst = fmt.Sprintf("%s.%08x", primaryDst, gen)
		if err2 := os.Rename(stagedPath, finalDst); err2 != nil {
			return nil, err
		}
	}

	if old, ok := c.items[hk]; ok {
		c.unmarkStalePathLocked(finalDst)
		if old.path != finalDst {
			c.removeOrDeferLocked(old.path)
		}
		prevSize := old.size
		c.curBytes -= prevSize
		wasPinned := old.pinned
		if wasPinned {
			c.pinnedBytes -= prevSize
		}
		old.path = finalDst
		old.size = size
		if addHolds > 0 {
			old.holds += addHolds
		}
		c.curBytes += size
		if pin || wasPinned {
			if old.elem != nil {
				c.unpinned.Remove(old.elem)
				old.elem = nil
			}
			old.pinned = true
			c.pinnedBytes += size
			if wasPinned && size < prevSize {
				c.pinCond.Broadcast()
			}
		} else {
			if old.elem != nil {
				c.unpinned.MoveToFront(old.elem)
			} else {
				old.elem = c.unpinned.PushFront(old)
			}
		}
		c.evictLocked(hk)
		return old, nil
	}

	c.unmarkStalePathLocked(finalDst)
	ent := &entry{
		hk:     hk,
		path:   finalDst,
		size:   size,
		pinned: pin,
		holds:  addHolds,
	}
	if pin {
		c.pinnedBytes += size
	} else {
		ent.elem = c.unpinned.PushFront(ent)
	}
	c.items[hk] = ent
	c.curBytes += size
	c.evictLocked(hk)
	return ent, nil
}

func (c *DiskLRU) removeOrDeferLocked(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		for _, existing := range c.stalePaths {
			if existing == path {
				return
			}
		}
		c.stalePaths = append(c.stalePaths, path)
	}
}

func (c *DiskLRU) unmarkStalePathLocked(path string) {
	if len(c.stalePaths) == 0 {
		return
	}
	out := c.stalePaths[:0]
	for _, p := range c.stalePaths {
		if p != path {
			out = append(out, p)
		}
	}
	c.stalePaths = out
}

func (c *DiskLRU) sweepStalePathsLocked() {
	if len(c.stalePaths) == 0 {
		return
	}
	remaining := c.stalePaths[:0]
	for _, p := range c.stalePaths {
		if hk, _, ok := parseCacheFilename(filepath.Base(p)); ok {
			if ent, active := c.items[hk]; active && ent.path == p {
				continue
			}
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			remaining = append(remaining, p)
		}
	}
	c.stalePaths = remaining
}

// Clear removes all unpinned entries and unindexed cached files from disk (used after catalog restore).
// Pinned entries (unsynced write-back objects and active multipart parts) are preserved.
func (c *DiskLRU) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for el := c.unpinned.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*entry)
		c.unpinned.Remove(el)
		ent.elem = nil
		delete(c.items, ent.hk)
		c.curBytes -= ent.size
		c.removeOrDeferLocked(ent.path)
		el = prev
	}
	c.sweepStalePathsLocked()

	activePaths := make(map[string]bool, len(c.items))
	for _, ent := range c.items {
		activePaths[ent.path] = true
	}

	if entries, err := os.ReadDir(c.dir); err == nil {
		for _, de := range entries {
			if de.Name() == ".tmp" || !de.IsDir() {
				continue
			}
			shardPath := filepath.Join(c.dir, de.Name())
			if len(activePaths) == 0 && len(c.stalePaths) == 0 {
				_ = os.RemoveAll(shardPath)
				continue
			}
			if files, err := os.ReadDir(shardPath); err == nil {
				for _, f := range files {
					fp := filepath.Join(shardPath, f.Name())
					if !activePaths[fp] {
						c.removeOrDeferLocked(fp)
					}
				}
			}
		}
	}
	c.curBytes = c.pinnedBytes
}

// Open returns a read-only file handle if key is cached, updating LRU recency.
func (c *DiskLRU) Open(key string) (*os.File, int64, bool) {
	return c.openInternal(key, false)
}

// OpenAndReleaseHold opens key and atomically decrements one singleflight hold placed by
// CommitIfUnpinnedWithHolds, triggering deferred eviction once holds drop to zero.
func (c *DiskLRU) OpenAndReleaseHold(key string) (*os.File, int64, bool) {
	return c.openInternal(key, true)
}

// ReleaseHold releases one singleflight hold when a waiting caller cancelled before opening.
func (c *DiskLRU) ReleaseHold(key string) {
	hk := hashKey(key)
	c.mu.Lock()
	if ent, ok := c.items[hk]; ok && ent.holds > 0 {
		ent.holds--
		if ent.holds == 0 {
			c.evictLocked("")
		}
	}
	c.mu.Unlock()
}

func (c *DiskLRU) openInternal(key string, releaseHold bool) (*os.File, int64, bool) {
	hk := hashKey(key)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepStalePathsLocked()

	if ent, ok := c.items[hk]; ok {
		if releaseHold && ent.holds > 0 {
			ent.holds--
		}
		f, err := os.Open(ent.path)
		if err != nil {
			// File was externally removed; clean up the exact stale entry atomically under c.mu
			c.curBytes -= ent.size
			if ent.pinned {
				c.pinnedBytes -= ent.size
				c.pinCond.Broadcast()
			}
			if ent.elem != nil {
				c.unpinned.Remove(ent.elem)
				ent.elem = nil
			}
			delete(c.items, hk)
			return nil, 0, false
		}
		if !ent.pinned && ent.elem != nil {
			c.unpinned.MoveToFront(ent.elem)
		}
		if releaseHold && ent.holds == 0 {
			// Protect hk for this open call while allowing older entries to evict
			c.evictLocked(hk)
		}
		return f, ent.size, true
	}

	// Fallback if an unindexed primary file exists on disk
	diskPath := c.primaryPath(hk)
	f, err := os.Open(diskPath)
	if err != nil {
		return nil, 0, false
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, false
	}
	size := fi.Size()
	ent := &entry{hk: hk, path: diskPath, size: size}
	ent.elem = c.unpinned.PushFront(ent)
	c.items[hk] = ent
	c.curBytes += size
	c.evictLocked(hk)
	return f, size, true
}

// Delete removes key from the cache and deletes its backing file.
func (c *DiskLRU) Delete(key string) {
	hk := hashKey(key)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepStalePathsLocked()

	if ent, ok := c.items[hk]; ok {
		c.curBytes -= ent.size
		if ent.pinned {
			c.pinnedBytes -= ent.size
			c.pinCond.Broadcast()
		}
		if ent.elem != nil {
			c.unpinned.Remove(ent.elem)
			ent.elem = nil
		}
		delete(c.items, hk)
		c.removeOrDeferLocked(ent.path)
		return
	}
	c.removeOrDeferLocked(c.primaryPath(hk))
}

// Pin marks key as non-evictable and reports whether its backing file exists on disk.
func (c *DiskLRU) Pin(key string) bool {
	hk := hashKey(key)
	c.mu.Lock()
	defer c.mu.Unlock()

	if ent, ok := c.items[hk]; ok {
		fi, err := os.Stat(ent.path)
		if err != nil || !fi.Mode().IsRegular() {
			c.curBytes -= ent.size
			if ent.pinned {
				c.pinnedBytes -= ent.size
				c.pinCond.Broadcast()
			}
			if ent.elem != nil {
				c.unpinned.Remove(ent.elem)
				ent.elem = nil
			}
			delete(c.items, hk)
			return false
		}
		if !ent.pinned {
			if ent.elem != nil {
				c.unpinned.Remove(ent.elem)
				ent.elem = nil
			}
			ent.pinned = true
			c.pinnedBytes += ent.size
		}
		return true
	}

	diskPath := c.primaryPath(hk)
	fi, err := os.Stat(diskPath)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	size := fi.Size()
	c.items[hk] = &entry{
		hk:     hk,
		path:   diskPath,
		size:   size,
		pinned: true,
	}
	c.curBytes += size
	c.pinnedBytes += size
	return true
}

// Unpin allows key to be evicted normally once remote upload or multipart assembly completes.
func (c *DiskLRU) Unpin(key string) {
	hk := hashKey(key)
	c.mu.Lock()
	defer c.mu.Unlock()

	if ent, ok := c.items[hk]; ok && ent.pinned {
		ent.pinned = false
		c.pinnedBytes -= ent.size
		ent.elem = c.unpinned.PushFront(ent)
		c.evictLocked("")
		c.pinCond.Broadcast()
	}
}

// Stats returns (currentBytes, maxBytes, itemCount).
func (c *DiskLRU) Stats() (int64, int64, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.curBytes, c.maxBytes, len(c.items)
}

// evictLocked evicts least-recently-used unpinned entries in O(1) from c.unpinned.Back(),
// never evicting pinned entries, entries with active singleflight holds, or protectedHK.
func (c *DiskLRU) evictLocked(protectedHK string) {
	if c.maxBytes <= 0 {
		return
	}
	for el := c.unpinned.Back(); el != nil && c.curBytes > c.maxBytes; {
		prev := el.Prev()
		ent := el.Value.(*entry)
		if ent.hk == protectedHK || ent.holds > 0 {
			el = prev
			continue
		}
		// Keep a single newly cached oversized item if it is the sole entry in the entire cache
		if len(c.items) == 1 {
			break
		}
		if err := os.Remove(ent.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			// Skip files held open on Windows and continue evicting older removable entries
			el = prev
			continue
		}
		c.unpinned.Remove(el)
		ent.elem = nil
		delete(c.items, ent.hk)
		c.curBytes -= ent.size
		el = prev
	}
}
