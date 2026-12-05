package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
)

// gatedStore wraps the memory backend and can hold uploads or downloads open until released,
// or inject deterministic upload errors for sync/async failure testing.
type gatedStore struct {
	*memory.Store
	mu          sync.Mutex
	putGate     chan struct{}
	putEntered  chan struct{}
	putHoldAll  chan struct{}
	getGate     chan struct{}
	getEntered  chan struct{}
	failNextPut atomic.Bool
}

func (g *gatedStore) arm(t *testing.T) (entered chan struct{}, release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.putGate = make(chan struct{})
	g.putEntered = make(chan struct{})
	gate := g.putGate
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	return g.putEntered, release
}

// armAllPuts holds every PutBlob worker at the barrier until release() is called,
// closing entered as soon as the first worker arrives.
func (g *gatedStore) armAllPuts(t *testing.T) (entered chan struct{}, release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	hold := make(chan struct{})
	ent := make(chan struct{})
	g.putHoldAll = hold
	g.putEntered = ent
	var once sync.Once
	release = func() {
		once.Do(func() {
			g.mu.Lock()
			if g.putHoldAll == hold {
				g.putHoldAll = nil
			}
			g.mu.Unlock()
			close(hold)
		})
	}
	t.Cleanup(release)
	return ent, release
}

func (g *gatedStore) armGet(t *testing.T) (entered chan struct{}, release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.getGate = make(chan struct{})
	g.getEntered = make(chan struct{})
	gate := g.getGate
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	return g.getEntered, release
}

func (g *gatedStore) waitPut() {
	g.mu.Lock()
	holdAll := g.putHoldAll
	if holdAll != nil {
		ent := g.putEntered
		g.putEntered = nil
		g.mu.Unlock()
		if ent != nil {
			close(ent)
		}
		<-holdAll
		return
	}
	gate, entered := g.putGate, g.putEntered
	g.putGate, g.putEntered = nil, nil
	g.mu.Unlock()
	if gate != nil {
		close(entered)
		<-gate
	}
}

func (g *gatedStore) waitGet(ctx context.Context) error {
	g.mu.Lock()
	gate, entered := g.getGate, g.getEntered
	g.getGate, g.getEntered = nil, nil
	g.mu.Unlock()
	if gate != nil {
		close(entered)
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (g *gatedStore) PutBlob(ctx context.Context, name string, r io.Reader, size int64) (string, error) {
	g.waitPut()
	if g.failNextPut.CompareAndSwap(true, false) {
		return "", errors.New("simulated backend upload failure")
	}
	return g.Store.PutBlob(ctx, name, r, size)
}

func (g *gatedStore) PutNativeBlob(ctx context.Context, bucket, key, ct, existing string, r io.Reader, size int64) (string, error) {
	g.waitPut()
	if g.failNextPut.CompareAndSwap(true, false) {
		return "", errors.New("simulated native upload failure")
	}
	return g.Store.PutNativeBlob(ctx, bucket, key, ct, existing, r, size)
}

func (g *gatedStore) GetBlob(ctx context.Context, id string) (io.ReadCloser, error) {
	if err := g.waitGet(ctx); err != nil {
		return nil, err
	}
	return g.Store.GetBlob(ctx, id)
}

func newWriteBackTestEngine(t *testing.T) (*Engine, *gatedStore, *metrics.Registry) {
	t.Helper()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, err := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	lru, err := cache.NewDiskLRU(t.TempDir(), 32*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	store := &gatedStore{Store: memory.New()}
	reg := metrics.New()
	eng := New(c, meta, lru, store, reg)
	eng.EnableWriteBack(2)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		eng.Close()
	})
	eng.Start(ctx)
	return eng, store, reg
}

func waitDrained(t *testing.T, eng *Engine, reg *metrics.Registry) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := eng.Drain(ctx); err != nil {
		t.Fatalf("Engine.Drain timed out: %v (pending=%d)", err, reg.PendingUploads.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.wbMu.Lock()
		pendingSeqs := len(eng.wbSeq)
		eng.wbMu.Unlock()
		if reg.PendingUploads.Load() == 0 && pendingSeqs == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("write-back did not drain: pending=%d", reg.PendingUploads.Load())
}

func waitEntered(t *testing.T, entered chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("operation never reached backend gate")
	}
}

// TestWriteBackOverwriteDuringUploadNoOrphans covers the double-overwrite race: v2 is mid-upload
// when v3 arrives. The final state must hold exactly one remote blob containing v3, the
// Native Drive file must be updated in place (no duplicate same-named files), and wbSeq must drain.
func TestWriteBackOverwriteDuringUploadNoOrphans(t *testing.T) {
	for _, tc := range []struct {
		name      string
		encrypted bool
	}{
		{"encrypted", true},
		{"plaintext-native", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			eng, store, reg := newWriteBackTestEngine(t)
			if err := eng.CreateBucketWithOptions("wb-race", tc.encrypted); err != nil {
				t.Fatal(err)
			}

			if _, err := eng.PutObject(ctx, "wb-race", "doc.txt", "text/plain", bytes.NewReader([]byte("v1"))); err != nil {
				t.Fatal(err)
			}
			waitDrained(t, eng, reg)
			v1, _ := eng.HeadObject("wb-race", "doc.txt")
			if !v1.Synced || v1.RemoteID == "" || store.BlobCount() != 1 {
				t.Fatalf("v1 not synced cleanly: %+v blobs=%d", v1, store.BlobCount())
			}

			entered, release := store.arm(t)
			if _, err := eng.PutObject(ctx, "wb-race", "doc.txt", "text/plain", bytes.NewReader([]byte("v2"))); err != nil {
				t.Fatal(err)
			}
			waitEntered(t, entered) // v2 upload is now blocked inside the backend
			// Rapidly overwrite v3..v6 while v2 is mid-upload: must coalesce cleanly into ONE follow-up upload!
			for _, payload := range []string{"v3", "v4", "v5", "v6-final"} {
				if _, err := eng.PutObject(ctx, "wb-race", "doc.txt", "text/plain", bytes.NewReader([]byte(payload))); err != nil {
					t.Fatal(err)
				}
			}
			if cur, _ := eng.HeadObject("wb-race", "doc.txt"); cur.RemoteID != v1.RemoteID {
				t.Fatalf("unsynced overwrite must carry forward last synced RemoteID %q, got %q", v1.RemoteID, cur.RemoteID)
			}
			release()
			waitDrained(t, eng, reg)

			final, err := eng.HeadObject("wb-race", "doc.txt")
			if err != nil || !final.Synced {
				t.Fatalf("final object not synced: %+v err=%v", final, err)
			}
			if n := store.BlobCount(); n != 1 {
				t.Fatalf("expected exactly 1 remote blob after coalesced overwrites, got %d (orphaned blobs)", n)
			}
			if !tc.encrypted && final.RemoteID != v1.RemoteID {
				t.Fatalf("native Drive overwrite must update in place: v1=%q final=%q", v1.RemoteID, final.RemoteID)
			}
			rc, err := store.Store.GetBlob(ctx, final.RemoteID)
			if err != nil {
				t.Fatalf("final remote blob missing: %v", err)
			}
			raw, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !tc.encrypted && string(raw) != "v6-final" {
				t.Fatalf("native remote content = %q, want v6-final", raw)
			}
			eng.cache.Clear()
			var got bytes.Buffer
			if _, err := eng.GetObject(ctx, "wb-race", "doc.txt", &got); err != nil || got.String() != "v6-final" {
				t.Fatalf("cold read after drain = %q err=%v, want v6-final", got.String(), err)
			}
		})
	}
}

// TestWriteBackDeleteDuringUploadNoResurrection ensures deleting a key while its upload is in flight
// neither resurrects the object nor leaves the freshly uploaded blob orphaned on the backend.
func TestWriteBackDeleteDuringUploadNoResurrection(t *testing.T) {
	ctx := context.Background()
	eng, store, reg := newWriteBackTestEngine(t)
	if err := eng.CreateBucket("wb-race"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(ctx, "wb-race", "gone.bin", "", bytes.NewReader([]byte("v1"))); err != nil {
		t.Fatal(err)
	}
	waitDrained(t, eng, reg)

	entered, release := store.arm(t)
	if _, err := eng.PutObject(ctx, "wb-race", "gone.bin", "", bytes.NewReader([]byte("v2"))); err != nil {
		t.Fatal(err)
	}
	waitEntered(t, entered)
	if err := eng.DeleteObject(ctx, "wb-race", "gone.bin"); err != nil {
		t.Fatalf("DeleteObject during upload: %v", err)
	}
	release()
	waitDrained(t, eng, reg)

	if _, err := eng.HeadObject("wb-race", "gone.bin"); !errors.Is(err, metadata.ErrObjectNotFound) {
		t.Fatalf("deleted object was resurrected by in-flight upload: err=%v", err)
	}
	if n := store.BlobCount(); n != 0 {
		t.Fatalf("expected 0 remote blobs after delete-during-upload, got %d", n)
	}
}

// TestWarmCrashRecoveryRepinsUnsyncedAndMultipartParts simulates an unclean shutdown while
// Synced=false objects and multipart parts are on SSD, followed by a warm restart under heavy
// cache eviction pressure (CacheMaxBytes smaller than the pinned data).
func TestWarmCrashRecoveryRepinsUnsyncedAndMultipartParts(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	dbPath := filepath.Join(baseDir, "catalog.db")
	cacheDir := filepath.Join(baseDir, "cache")

	key, _ := crypto.GenerateMasterKey()
	ciph, _ := crypto.New(key)
	cloud := &gatedStore{Store: memory.New()}

	// Run 1: write an unsynced object (held at gate) + 2 multipart parts, then stop daemon before upload completes
	meta1, err := metadata.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	lru1, err := cache.NewDiskLRU(cacheDir, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	eng1 := New(ciph, meta1, lru1, cloud, metrics.New())
	eng1.EnableWriteBack(1)
	run1Ctx, run1Cancel := context.WithCancel(context.Background())
	eng1.Start(run1Ctx)

	if err := eng1.CreateBucket("crash-bkt"); err != nil {
		t.Fatal(err)
	}
	entered, release := cloud.arm(t)
	cloud.failNextPut.Store(true) // make first attempt fail when released on shutdown
	if _, err := eng1.PutObject(ctx, "crash-bkt", "unsynced.txt", "text/plain", bytes.NewReader([]byte("must-survive-crash-recovery"))); err != nil {
		t.Fatal(err)
	}
	waitEntered(t, entered)

	uid, err := eng1.InitiateMultipart("crash-bkt", "assembled.bin", "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}
	etag1, err := eng1.UploadPart("crash-bkt", "assembled.bin", uid, 1, bytes.NewReader([]byte("alpha-part-")))
	if err != nil {
		t.Fatal(err)
	}
	etag2, err := eng1.UploadPart("crash-bkt", "assembled.bin", uid, 2, bytes.NewReader([]byte("beta-part")))
	if err != nil {
		t.Fatal(err)
	}

	// Shut down Run 1 before unsynced.txt can upload
	run1Cancel()
	release()
	eng1.Close()
	_ = meta1.Close()

	// Run 2: restart with TINY CacheMaxBytes (64 bytes!) and thrash cache BEFORE draining
	meta2, err := metadata.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer meta2.Close()
	lru2, err := cache.NewDiskLRU(cacheDir, 64)
	if err != nil {
		t.Fatal(err)
	}
	reg2 := metrics.New()
	// Hold Run 2's recovery upload briefly while we thrash unpinned cache entries
	entered2, release2 := cloud.arm(t)
	eng2 := New(ciph, meta2, lru2, cloud, reg2)
	eng2.EnableWriteBack(2)
	eng2.Start(context.Background())
	defer eng2.Close()

	waitEntered(t, entered2)
	// Thrash unpinned cache with 25 writes/reads while unsynced.txt and multipart parts are on disk
	for i := 0; i < 25; i++ {
		_, _ = lru2.Put(fmt.Sprintf("thrash-%d", i), bytes.NewReader(bytes.Repeat([]byte("X"), 128)))
	}
	release2()
	waitDrained(t, eng2, reg2)

	// Verify unsynced.txt survived, uploaded to cloud, and reads back cleanly even after cache clear
	head, err := eng2.HeadObject("crash-bkt", "unsynced.txt")
	if err != nil || !head.Synced || head.RemoteID == "" {
		t.Fatalf("recovered unsynced.txt did not sync: %+v err=%v", head, err)
	}
	eng2.ClearCache()
	var got bytes.Buffer
	if _, err := eng2.GetObject(ctx, "crash-bkt", "unsynced.txt", &got); err != nil || got.String() != "must-survive-crash-recovery" {
		t.Fatalf("recovered unsynced.txt content = %q err=%v", got.String(), err)
	}

	// Verify multipart parts ALSO survived ClearCache() + eviction pressure and complete cleanly!
	compMeta, err := eng2.CompleteMultipartWithParts(ctx, "crash-bkt", "assembled.bin", uid, []CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
	})
	if err != nil {
		t.Fatalf("CompleteMultipart after restart failed: %v", err)
	}
	waitDrained(t, eng2, reg2)
	got.Reset()
	if _, err := eng2.GetObject(ctx, "crash-bkt", "assembled.bin", &got); err != nil || got.String() != "alpha-part-beta-part" {
		t.Fatalf("recovered multipart content = %q err=%v (meta=%+v)", got.String(), err, compMeta)
	}
}

// TestColdGetSingleflightLeaderCancelAndNoWriteBackClobber verifies two critical singleflight invariants:
// 1. If the first cold GET caller cancels its ctx, other waiting callers still succeed.
// 2. If a slow cold GET of v1 races with a concurrent write-back PutObject(v2), v2 in DiskLRU is NEVER clobbered.
func TestColdGetSingleflightLeaderCancelAndNoWriteBackClobber(t *testing.T) {
	ctx := context.Background()
	eng, store, reg := newWriteBackTestEngine(t)
	if err := eng.CreateBucket("sf-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(ctx, "sf-bkt", "item.txt", "text/plain", bytes.NewReader([]byte("version-1"))); err != nil {
		t.Fatal(err)
	}
	waitDrained(t, eng, reg)

	// 1. Leader cancels ctx while follower is waiting on the same cold GET
	eng.ClearCache()
	getEntered, releaseGet := store.armGet(t)

	leaderCtx, cancelLeader := context.WithCancel(ctx)
	leaderErrCh := make(chan error, 1)
	go func() {
		var b bytes.Buffer
		_, err := eng.GetObject(leaderCtx, "sf-bkt", "item.txt", &b)
		leaderErrCh <- err
	}()
	waitEntered(t, getEntered)

	followerDone := make(chan string, 1)
	followerErr := make(chan error, 1)
	go func() {
		var b bytes.Buffer
		_, err := eng.GetObject(ctx, "sf-bkt", "item.txt", &b)
		if err != nil {
			followerErr <- err
			return
		}
		followerDone <- b.String()
	}()
	time.Sleep(25 * time.Millisecond)

	// Cancel leader BEFORE releasing backend GetBlob!
	cancelLeader()
	if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}
	releaseGet()

	select {
	case err := <-followerErr:
		t.Fatalf("follower failed when leader cancelled: %v", err)
	case body := <-followerDone:
		if body != "version-1" {
			t.Fatalf("follower got %q, want version-1", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("follower hung")
	}

	// 2. Slow cold GET of v1 racing with write-back PutObject(v2): v2 must NEVER be clobbered!
	eng.ClearCache()
	getEntered2, releaseGet2 := store.armGet(t)
	putEntered, releasePut := store.arm(t)

	slowV1Out := make(chan string, 1)
	slowV1Err := make(chan error, 1)
	go func() {
		var b bytes.Buffer
		_, err := eng.GetObject(ctx, "sf-bkt", "item.txt", &b)
		if err != nil {
			slowV1Err <- err
			return
		}
		slowV1Out <- b.String()
	}()
	waitEntered(t, getEntered2)

	// While v1 is paused inside GetBlob, write v2 in write-back mode (pinned on SSD!)
	if _, err := eng.PutObject(ctx, "sf-bkt", "item.txt", "text/plain", bytes.NewReader([]byte("version-2-fresh"))); err != nil {
		t.Fatal(err)
	}
	waitEntered(t, putEntered)

	// Release slow v1 download while v2 is still unsynced in DiskLRU
	releaseGet2()
	select {
	case err := <-slowV1Err:
		t.Fatalf("in-flight v1 GET failed: %v", err)
	case gotV1 := <-slowV1Out:
		if gotV1 != "version-1" {
			t.Fatalf("in-flight v1 GET got %q, want version-1", gotV1)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight v1 GET timed out")
	}

	// Subsequent GET must read version-2-fresh from DiskLRU (proving cold fetch did NOT overwrite v2!)
	var curOut bytes.Buffer
	if _, err := eng.GetObject(ctx, "sf-bkt", "item.txt", &curOut); err != nil || curOut.String() != "version-2-fresh" {
		t.Fatalf("cache clobbered by stale cold GET! got %q err=%v, want version-2-fresh", curOut.String(), err)
	}
	releasePut()
	waitDrained(t, eng, reg)
}

func TestSyncPutUploadFailureNeverPoisonsCache(t *testing.T) {
	ctx := context.Background()
	key, _ := crypto.GenerateMasterKey()
	ciph, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	defer meta.Close()
	lru, _ := cache.NewDiskLRU(t.TempDir(), 8*1024*1024)
	store := &gatedStore{Store: memory.New()}
	eng := New(ciph, meta, lru, store, metrics.New()) // writeBack == false (sync mode)

	if err := eng.CreateBucket("sync-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(ctx, "sync-bkt", "cfg.json", "application/json", bytes.NewReader([]byte("v1-committed"))); err != nil {
		t.Fatal(err)
	}

	// Fail the next backend upload: SQLite AND DiskLRU must still hold v1-committed!
	store.failNextPut.Store(true)
	if _, err := eng.PutObject(ctx, "sync-bkt", "cfg.json", "application/json", bytes.NewReader([]byte("v2-uncommitted-poison"))); err == nil {
		t.Fatal("expected sync PutObject to fail when backend upload fails")
	}

	var got bytes.Buffer
	if _, err := eng.GetObject(ctx, "sync-bkt", "cfg.json", &got); err != nil || got.String() != "v1-committed" {
		t.Fatalf("warm cache poisoned after failed sync upload: got %q err=%v", got.String(), err)
	}
}

// TestMultipart1500PartsEncryptedStagingAndNoETagClobber verifies O(1) FD streaming across 1,500 parts,
// encrypted part storage at rest on SSD, and race-free <md5>-1500 ETag preservation under write-back.
func TestMultipart1500PartsEncryptedStagingAndNoETagClobber(t *testing.T) {
	ctx := context.Background()
	eng, _, reg := newWriteBackTestEngine(t)
	if err := eng.CreateBucket("mpu-bkt"); err != nil {
		t.Fatal(err)
	}

	uid, err := eng.InitiateMultipart("mpu-bkt", "huge.bin", "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}

	const partCount = 1500
	completed := make([]CompletedPart, 0, partCount)
	var expected bytes.Buffer
	secretMarker := "TOP-SECRET-PLAINTEXT-PART-MARKER"

	for pn := 1; pn <= partCount; pn++ {
		chunk := fmt.Sprintf("%s-%04d|", secretMarker, pn)
		expected.WriteString(chunk)
		etag, err := eng.UploadPart("mpu-bkt", "huge.bin", uid, pn, strings.NewReader(chunk))
		if err != nil {
			t.Fatalf("UploadPart %d: %v", pn, err)
		}
		completed = append(completed, CompletedPart{PartNumber: pn, ETag: etag})
	}

	// Verify staged part 1 on SSD is encrypted (DBK1/DBK2 header, zero raw plaintext marker on disk!)
	part1File, _, ok := eng.cache.Open(fmt.Sprintf("mpu:%s:%05d", uid, 1))
	if !ok {
		t.Fatal("part 1 missing in cache")
	}
	rawOnDisk, _ := io.ReadAll(part1File)
	_ = part1File.Close()
	if bytes.Contains(rawOnDisk, []byte(secretMarker)) {
		t.Fatal("SECURITY FAILURE: staged multipart part contains unencrypted plaintext on SSD!")
	}
	if !bytes.HasPrefix(rawOnDisk, []byte("DBK1")) && !bytes.HasPrefix(rawOnDisk, []byte("DBK2")) {
		t.Fatalf("staged part missing DBK1/DBK2 header: %x", rawOnDisk[:min(8, len(rawOnDisk))])
	}

	meta, err := eng.CompleteMultipartWithParts(ctx, "mpu-bkt", "huge.bin", uid, completed)
	if err != nil {
		t.Fatalf("CompleteMultipartWithParts(1500 parts): %v", err)
	}
	if !strings.HasSuffix(meta.ETag, "-1500") {
		t.Fatalf("expected -1500 multipart ETag, got %q", meta.ETag)
	}

	waitDrained(t, eng, reg)

	// Verify uploadWorker marking Synced=true and CompleteMultipart setting ETag did not clobber each other
	finalMeta, err := eng.HeadObject("mpu-bkt", "huge.bin")
	if err != nil || !finalMeta.Synced || finalMeta.RemoteID == "" || finalMeta.ETag != meta.ETag {
		t.Fatalf("post-drain multipart metadata corrupted: %+v err=%v", finalMeta, err)
	}

	eng.ClearCache()
	var got bytes.Buffer
	if _, err := eng.GetObject(ctx, "mpu-bkt", "huge.bin", &got); err != nil {
		t.Fatalf("cold GetObject(1500-part object): %v", err)
	}
	if !bytes.Equal(got.Bytes(), expected.Bytes()) {
		t.Fatalf("1500-part content mismatch: got %d bytes, want %d bytes", got.Len(), expected.Len())
	}
}

func TestSweepExpiredProtectsConcurrentOverwritesDirMarkersAndPurgesAbandonedMultipart(t *testing.T) {
	ctx := context.Background()
	eng, _, reg := newWriteBackTestEngine(t)
	if err := eng.CreateBucket("ttl-bkt"); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetBucketRetention("ttl-bkt", 1*time.Hour); err != nil {
		t.Fatal(err)
	}

	// 1. Directory marker and expired object
	mk, _ := eng.PutObject(ctx, "ttl-bkt", "folder/.keep", "", bytes.NewReader(nil))
	old, _ := eng.PutObject(ctx, "ttl-bkt", "expired.log", "text/plain", bytes.NewReader([]byte("old")))
	overwritten, _ := eng.PutObject(ctx, "ttl-bkt", "race.log", "text/plain", bytes.NewReader([]byte("old-race")))
	waitDrained(t, eng, reg)

	past := time.Now().UTC().Add(-2 * time.Hour)
	mk.LastModified = past
	_ = eng.meta.PutObject(mk)
	old.LastModified = past
	_ = eng.meta.PutObject(old)
	overwritten.LastModified = past
	_ = eng.meta.PutObject(overwritten)

	// Simulate DeleteObjectIfUnmodified guard when race.log is overwritten with fresh data
	if _, err := eng.PutObject(ctx, "ttl-bkt", "race.log", "text/plain", bytes.NewReader([]byte("fresh-race"))); err != nil {
		t.Fatal(err)
	}
	// Also test deleteExpiredObject directly with the stale candidate snapshot!
	if removed, err := eng.deleteExpiredObject(ctx, "ttl-bkt", overwritten); err != nil || removed {
		t.Fatalf("deleteExpiredObject deleted a concurrently overwritten object! removed=%v err=%v", removed, err)
	}

	// 2. Abandoned multipart upload older than MultipartTTL
	eng.SetMultipartTTL(10 * time.Millisecond)
	abandonedUID, _ := eng.InitiateMultipart("ttl-bkt", "abandoned.bin", "")
	_, _ = eng.UploadPart("ttl-bkt", "abandoned.bin", abandonedUID, 1, bytes.NewReader([]byte("leaked-part")))
	time.Sleep(25 * time.Millisecond)

	deleted, err := eng.SweepExpired(ctx)
	if err != nil || deleted != 1 {
		t.Fatalf("SweepExpired = (%d, %v), want (1, nil)", deleted, err)
	}
	waitDrained(t, eng, reg)

	// folder/.keep and race.log must survive; expired.log and abandonedUID must be gone
	if _, err := eng.HeadObject("ttl-bkt", "folder/.keep"); err != nil {
		t.Fatalf("SweepExpired deleted .keep directory marker: %v", err)
	}
	var raceOut bytes.Buffer
	if _, err := eng.GetObject(ctx, "ttl-bkt", "race.log", &raceOut); err != nil || raceOut.String() != "fresh-race" {
		t.Fatalf("race.log lost or corrupted: %q err=%v", raceOut.String(), err)
	}
	if _, err := eng.HeadObject("ttl-bkt", "expired.log"); !errors.Is(err, metadata.ErrObjectNotFound) {
		t.Fatalf("expected expired.log to be deleted, got %v", err)
	}
	if _, err := eng.meta.GetMultipart(abandonedUID); !errors.Is(err, metadata.ErrUploadNotFound) {
		t.Fatalf("expected abandoned multipart upload to be swept, got %v", err)
	}
	if eng.cache.PinnedBytes() != 0 {
		t.Fatalf("expected 0 pinned bytes after drain + multipart sweep, got %d", eng.cache.PinnedBytes())
	}
}

func TestEngine50GoroutineChaosStress(t *testing.T) {
	ctx := context.Background()
	key, _ := crypto.GenerateMasterKey()
	ciph, _ := crypto.New(key)
	meta, err := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()
	// Constrained cache (8 KiB) to force continuous eviction while 50 goroutines read/write/delete
	lru, err := cache.NewDiskLRU(t.TempDir(), 8*1024)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	reg := metrics.New()
	eng := New(ciph, meta, lru, store, reg)
	eng.EnableWriteBack(4)
	eng.Start(ctx)
	defer eng.Close()

	if err := eng.CreateBucket("chaos"); err != nil {
		t.Fatal(err)
	}

	const workers = 50
	const opsPerWorker = 20
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				objKey := fmt.Sprintf("k-%02d.bin", (id+i)%15)
				payload := bytes.Repeat([]byte(fmt.Sprintf("[g=%02d,i=%02d]", id, i)), 30)
				if _, err := eng.PutObject(ctx, "chaos", objKey, "application/octet-stream", bytes.NewReader(payload)); err != nil {
					errCh <- fmt.Errorf("PutObject(%s): %w", objKey, err)
					return
				}
				var out bytes.Buffer
				_, gerr := eng.GetObject(ctx, "chaos", objKey, &out)
				if gerr != nil && !errors.Is(gerr, metadata.ErrObjectNotFound) {
					errCh <- fmt.Errorf("GetObject(%s): %w", objKey, gerr)
					return
				}
				if i%6 == 5 {
					delKey := fmt.Sprintf("k-%02d.bin", (id+i+7)%15)
					if derr := eng.DeleteObject(ctx, "chaos", delKey); derr != nil && !errors.Is(derr, metadata.ErrObjectNotFound) {
						errCh <- fmt.Errorf("DeleteObject(%s): %w", delKey, derr)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	waitDrained(t, eng, reg)

	// Verify 100% consistency between SQLite catalog, cloud blob count, and cold reads
	objs, err := eng.ListObjects("chaos", "")
	if err != nil {
		t.Fatal(err)
	}
	if store.BlobCount() != len(objs) {
		t.Fatalf("remote blob leak or missing blob after chaos storm: remote=%d catalog=%d", store.BlobCount(), len(objs))
	}
	eng.ClearCache()
	for _, o := range objs {
		if !o.Synced || o.RemoteID == "" {
			t.Fatalf("object %s left unsynced after drain: %+v", o.Key, o)
		}
		var out bytes.Buffer
		if _, err := eng.GetObject(ctx, "chaos", o.Key, &out); err != nil || int64(out.Len()) != o.Size {
			t.Fatalf("cold read of %s failed after chaos storm: len=%d want=%d err=%v", o.Key, out.Len(), o.Size, err)
		}
	}
	if _, err := os.ReadDir(eng.StagingDir()); err != nil {
		t.Fatal(err)
	}
}

// TestLiveRestoreCatalogUnderActiveWriteBackAndNBDHook verifies that executing RestoreCatalog live
// while pre-restore write-back uploads are in flight neither resurrects pre-restore objects nor
// leaks remote blobs, streams via disk, and fires registered OnCatalogRestored hooks.
func TestLiveRestoreCatalogUnderActiveWriteBackAndNBDHook(t *testing.T) {
	ctx := context.Background()
	eng, store, reg := newWriteBackTestEngine(t)

	var hookCalls atomic.Int32
	eng.OnCatalogRestored(func() {
		hookCalls.Add(1)
	})

	if err := eng.CreateBucket("prod-bkt"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(ctx, "prod-bkt", "keep-1.txt", "text/plain", bytes.NewReader([]byte("snapshot-one"))); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PutObject(ctx, "prod-bkt", "keep-2.txt", "text/plain", bytes.NewReader([]byte("snapshot-two"))); err != nil {
		t.Fatal(err)
	}
	waitDrained(t, eng, reg)

	// Take clean encrypted snapshot on remote backend
	if err := eng.BackupCatalog(ctx); err != nil {
		t.Fatalf("BackupCatalog: %v", err)
	}

	// Mutate live catalog: delete keep-2 locally via metadata? Note DeleteObject deletes remote blob too,
	// whereas disaster recovery restores against intact remote blobs or divergent local state; add new synced
	// and in-flight unsynced pre-restore writes that must NOT survive RestoreCatalog!
	entered, release := store.armAllPuts(t)
	if _, err := eng.PutObject(ctx, "prod-bkt", "inflight-pre-restore.txt", "text/plain", bytes.NewReader([]byte("stale-inflight"))); err != nil {
		t.Fatal(err)
	}
	waitEntered(t, entered)
	for i := 0; i < 8; i++ {
		if _, err := eng.PutObject(ctx, "prod-bkt", fmt.Sprintf("queued-pre-restore-%d.txt", i), "text/plain", bytes.NewReader([]byte("stale-queued"))); err != nil {
			t.Fatal(err)
		}
	}

	// Run live RestoreCatalog WHILE inflight-pre-restore is mid-PutBlob!
	if err := eng.RestoreCatalog(ctx); err != nil {
		t.Fatalf("live RestoreCatalog: %v", err)
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("expected OnCatalogRestored hook to fire once, got %d", hookCalls.Load())
	}

	// Release the pre-restore worker: commitUpload must detect invalidated wbSeq and discard its orphan blob!
	release()
	waitDrained(t, eng, reg)

	if _, err := eng.HeadObject("prod-bkt", "inflight-pre-restore.txt"); !errors.Is(err, metadata.ErrObjectNotFound) {
		t.Fatalf("in-flight pre-restore upload corrupted restored catalog: err=%v", err)
	}
	if _, err := eng.HeadObject("prod-bkt", "queued-pre-restore-0.txt"); !errors.Is(err, metadata.ErrObjectNotFound) {
		t.Fatalf("queued pre-restore upload survived RestoreCatalog: err=%v", err)
	}

	for k, want := range map[string]string{
		"keep-1.txt": "snapshot-one",
		"keep-2.txt": "snapshot-two",
	} {
		var out bytes.Buffer
		if _, err := eng.GetObject(ctx, "prod-bkt", k, &out); err != nil || out.String() != want {
			t.Fatalf("restored GetObject(%s) = %q err=%v, want %q", k, out.String(), err, want)
		}
	}
	if n := store.BlobCount(); n != 2 {
		t.Fatalf("expected exactly 2 remote blobs (no leaked pre-restore upload), got %d", n)
	}
}
