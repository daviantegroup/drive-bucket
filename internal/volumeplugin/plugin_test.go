package volumeplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/fusefs"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/vfs"
)

type fakeHandle struct {
	mp        string
	done      chan struct{}
	unmounted atomic.Bool
}

func (f *fakeHandle) MountPoint() string  { return f.mp }
func (f *fakeHandle) Done() <-chan struct{} { return f.done }
func (f *fakeHandle) Unmount() error {
	if f.unmounted.CompareAndSwap(false, true) {
		close(f.done)
	}
	return nil
}

type fakeMounter struct {
	mountCalls atomic.Int32
	mu         sync.Mutex
	lastHandle *fakeHandle
}

func (m *fakeMounter) Mount(_ context.Context, _ *vfs.FS, opts fusefs.Options) (fusefs.Handle, error) {
	m.mountCalls.Add(1)
	fh := &fakeHandle{mp: opts.MountPoint, done: make(chan struct{})}
	m.mu.Lock()
	m.lastHandle = fh
	m.mu.Unlock()
	return fh, nil
}

func postPlugin(t *testing.T, h http.Handler, path string, body any) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(http.MethodPost, "http://plugin"+path, &buf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusInternalServerError && rec.Code != http.StatusNotFound && rec.Code != http.StatusConflict && rec.Code != http.StatusBadRequest {
		t.Fatalf("%s returned unexpected HTTP %d", path, rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return out
}

func TestPodmanVolumeDriverLifecycle(t *testing.T) {
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 8*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)

	fm := &fakeMounter{}
	srv, err := New(eng, reg, Config{
		MountRoot: filepath.Join(t.TempDir(), "mnt"),
		StatePath: filepath.Join(t.TempDir(), "volumes.json"),
		Mounter:   fm,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Activate
	act := postPlugin(t, h, "/Plugin.Activate", nil)
	impls := act["Implements"].([]any)
	if len(impls) != 1 || impls[0] != "VolumeDriver" {
		t.Fatalf("unexpected Activate response: %+v", act)
	}

	// 2. Create volume — mountpoint directory must exist on disk immediately and Get/Path must return it
	res := postPlugin(t, h, "/VolumeDriver.Create", map[string]any{
		"Name": "jellyfin-media",
		"Opts": map[string]string{"bucket": "media", "readonly": "true"},
	})
	if res["Err"] != "" {
		t.Fatalf("Create failed: %v", res["Err"])
	}
	pathRes := postPlugin(t, h, "/VolumeDriver.Path", map[string]string{"Name": "jellyfin-media"})
	if pathRes["Err"] != "" || pathRes["Mountpoint"] == "" {
		t.Fatalf("Path before Mount returned empty mountpoint: %+v", pathRes)
	}
	getRes := postPlugin(t, h, "/VolumeDriver.Get", map[string]string{"Name": "jellyfin-media"})
	volObj := getRes["Volume"].(map[string]any)
	if volObj["Mountpoint"] != pathRes["Mountpoint"] {
		t.Fatalf("Get before Mount mismatch: %+v", getRes)
	}

	// 3. Shared ref-counted Mount from two containers -> only 1 underlying FUSE mount
	m1 := postPlugin(t, h, "/VolumeDriver.Mount", map[string]string{"Name": "jellyfin-media", "ID": "ctr-1"})
	m2 := postPlugin(t, h, "/VolumeDriver.Mount", map[string]string{"Name": "jellyfin-media", "ID": "ctr-2"})
	if m1["Err"] != "" || m2["Err"] != "" || m1["Mountpoint"] != m2["Mountpoint"] {
		t.Fatalf("Mount failed: m1=%+v m2=%+v", m1, m2)
	}
	if fm.mountCalls.Load() != 1 || reg.ActiveMounts.Load() != 1 {
		t.Fatalf("expected 1 active mount, got calls=%d active=%d", fm.mountCalls.Load(), reg.ActiveMounts.Load())
	}

	// 4. Cannot remove while mounted
	rmBusy := postPlugin(t, h, "/VolumeDriver.Remove", map[string]string{"Name": "jellyfin-media"})
	if rmBusy["Err"] == "" {
		t.Fatalf("expected error removing mounted volume")
	}

	// 5. Unmount first container -> still mounted; unmount second -> unmounts cleanly
	_ = postPlugin(t, h, "/VolumeDriver.Unmount", map[string]string{"Name": "jellyfin-media", "ID": "ctr-1"})
	if reg.ActiveMounts.Load() != 1 {
		t.Fatalf("expected mount to remain active with 1 ref left")
	}
	_ = postPlugin(t, h, "/VolumeDriver.Unmount", map[string]string{"Name": "jellyfin-media", "ID": "ctr-2"})
	if reg.ActiveMounts.Load() != 0 {
		t.Fatalf("expected 0 active mounts after final unmount, got %d", reg.ActiveMounts.Load())
	}

	// 6. Remove succeeds now
	rmOK := postPlugin(t, h, "/VolumeDriver.Remove", map[string]string{"Name": "jellyfin-media"})
	if rmOK["Err"] != "" {
		t.Fatalf("Remove failed: %v", rmOK["Err"])
	}
}

func TestVolumePluginCrashWatchAndSystemBucketGuard(t *testing.T) {
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(t.TempDir(), 8*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)

	fm := &fakeMounter{}
	srv, err := New(eng, reg, Config{
		MountRoot: filepath.Join(t.TempDir(), "mnt"),
		StatePath: filepath.Join(t.TempDir(), "volumes.json"),
		Mounter:   fm,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Reserved nbd-* system buckets cannot be mounted as Podman FUSE volumes
	sysRes := postPlugin(t, h, "/VolumeDriver.Create", map[string]any{
		"Name": "sneaky-vol",
		"Opts": map[string]string{"bucket": "nbd-vm1"},
	})
	if sysRes["Err"] == "" {
		t.Fatal("expected error creating volume over reserved nbd-* system bucket")
	}

	// 2. Mount volume, then simulate unexpected FUSE crash (closing Done() without Unmount)
	if res := postPlugin(t, h, "/VolumeDriver.Create", map[string]any{"Name": "app-vol"}); res["Err"] != "" {
		t.Fatalf("Create app-vol: %v", res["Err"])
	}
	if m1 := postPlugin(t, h, "/VolumeDriver.Mount", map[string]string{"Name": "app-vol", "ID": "c1"}); m1["Err"] != "" {
		t.Fatalf("Mount c1: %v", m1["Err"])
	}
	if reg.ActiveMounts.Load() != 1 || fm.mountCalls.Load() != 1 {
		t.Fatalf("expected 1 active mount, got %d", reg.ActiveMounts.Load())
	}

	// Simulate fusermount3 / FUSE serveLoop crash
	fm.mu.Lock()
	crashed := fm.lastHandle
	fm.mu.Unlock()
	_ = crashed.Unmount()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if reg.ActiveMounts.Load() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if reg.ActiveMounts.Load() != 0 {
		t.Fatalf("expected watchHandle to reset ActiveMounts to 0 after crash, got %d", reg.ActiveMounts.Load())
	}

	getAfterCrash := postPlugin(t, h, "/VolumeDriver.Get", map[string]string{"Name": "app-vol"})
	status := getAfterCrash["Volume"].(map[string]any)["Status"].(map[string]any)
	if status["Mounted"].(bool) {
		t.Fatalf("expected Mounted=false after FUSE crash, got %+v", status)
	}

	// Next container Mount MUST invoke mounter.Mount again instead of returning raw host dir!
	if m2 := postPlugin(t, h, "/VolumeDriver.Mount", map[string]string{"Name": "app-vol", "ID": "c2"}); m2["Err"] != "" {
		t.Fatalf("remount after crash failed: %v", m2["Err"])
	}
	if fm.mountCalls.Load() != 2 || reg.ActiveMounts.Load() != 1 {
		t.Fatalf("expected fresh FUSE mount (calls=2, active=1), got calls=%d active=%d", fm.mountCalls.Load(), reg.ActiveMounts.Load())
	}

	// 3. Simulate daemon SIGKILL restart while volume was mounted (Podman MountCount > 0 in libpod DB):
	// New Server loading volumes.json must auto-remount FUSE3 immediately on startup!
	fm2 := &fakeMounter{}
	reg2 := metrics.New()
	srv2, err := New(eng, reg2, Config{
		MountRoot: srv.mountRoot,
		StatePath: srv.statePath,
		Mounter:   fm2,
	})
	if err != nil {
		t.Fatalf("New after SIGKILL recovery: %v", err)
	}
	defer srv2.UnmountAll()
	if fm2.mountCalls.Load() != 1 || reg2.ActiveMounts.Load() != 1 {
		t.Fatalf("expected auto-remount on startup after SIGKILL, got calls=%d active=%d", fm2.mountCalls.Load(), reg2.ActiveMounts.Load())
	}
}
