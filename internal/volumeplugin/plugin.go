package volumeplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/fusefs"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/vfs"
)

var volNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$`)

// Mounter abstracts FUSE3 mounting so the Podman VolumeDriver can be unit-tested on any OS.
type Mounter interface {
	Mount(ctx context.Context, fs *vfs.FS, opts fusefs.Options) (fusefs.Handle, error)
}

type fuseMounter struct{}

func (fuseMounter) Mount(ctx context.Context, fs *vfs.FS, opts fusefs.Options) (fusefs.Handle, error) {
	return fusefs.Mount(ctx, fs, opts)
}

type volumeRecord struct {
	Name       string            `json:"name"`
	Bucket     string            `json:"bucket"`
	Mountpoint string            `json:"mountpoint"`
	ReadOnly   bool              `json:"read_only"`
	CreatedAt  time.Time         `json:"created_at"`
	Options    map[string]string `json:"options,omitempty"`
	MountIDs   []string          `json:"mount_ids,omitempty"`

	// Runtime mount state
	mounts    map[string]struct{} `json:"-"`
	handle    fusefs.Handle       `json:"-"`
	recovered bool                `json:"-"`
}

func syncMountIDsLocked(v *volumeRecord) {
	if len(v.mounts) == 0 {
		v.MountIDs = nil
		return
	}
	ids := make([]string, 0, len(v.mounts))
	for id := range v.mounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	v.MountIDs = ids
}

// Server implements the native Podman/Docker VolumeDriver v1 plugin API.
type Server struct {
	mu            sync.Mutex
	eng           *engine.Engine
	mounter       Mounter
	metrics       *metrics.Registry
	logger        *slog.Logger
	mountRoot     string
	statePath     string
	capacityBytes uint64
	allowOther    bool
	volumes       map[string]*volumeRecord
	baseCtx       context.Context
	cancel        context.CancelFunc
}

// Config configures the Podman VolumeDriver plugin.
type Config struct {
	MountRoot     string
	StatePath     string
	CapacityBytes uint64
	AllowOther    bool
	Mounter       Mounter // optional override for testing
	Logger        *slog.Logger
}

// New creates a VolumeDriver plugin server backed by eng.
func New(eng *engine.Engine, reg *metrics.Registry, cfg Config) (*Server, error) {
	if cfg.MountRoot == "" {
		return nil, errors.New("volumeplugin: mount_root is required")
	}
	if err := os.MkdirAll(cfg.MountRoot, 0o755); err != nil {
		return nil, fmt.Errorf("volumeplugin: mkdir mount_root: %w", err)
	}
	if cfg.StatePath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
			return nil, fmt.Errorf("volumeplugin: mkdir state dir: %w", err)
		}
	}
	if cfg.Mounter == nil {
		cfg.Mounter = fuseMounter{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		eng:           eng,
		mounter:       cfg.Mounter,
		metrics:       reg,
		logger:        cfg.Logger,
		mountRoot:     cfg.MountRoot,
		statePath:     cfg.StatePath,
		capacityBytes: cfg.CapacityBytes,
		allowOther:    cfg.AllowOther,
		volumes:       make(map[string]*volumeRecord),
		baseCtx:       ctx,
		cancel:        cancel,
	}
	if err := s.loadState(); err != nil {
		cancel()
		return nil, err
	}
	return s, nil
}

// Handler returns the HTTP handler implementing all Podman VolumeDriver endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/Plugin.Activate", s.handleActivate)
	mux.HandleFunc("/VolumeDriver.Create", s.handleCreate)
	mux.HandleFunc("/VolumeDriver.Remove", s.handleRemove)
	mux.HandleFunc("/VolumeDriver.Mount", s.handleMount)
	mux.HandleFunc("/VolumeDriver.Unmount", s.handleUnmount)
	mux.HandleFunc("/VolumeDriver.Path", s.handlePath)
	mux.HandleFunc("/VolumeDriver.Get", s.handleGet)
	mux.HandleFunc("/VolumeDriver.List", s.handleList)
	mux.HandleFunc("/VolumeDriver.Capabilities", s.handleCapabilities)
	return mux
}

// ListenUnix creates a 0600 Unix domain socket at socketPath and returns an HTTP server ready to serve.
func (s *Server) ListenUnix(socketPath string) (net.Listener, *http.Server, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, nil, fmt.Errorf("volumeplugin: listen unix %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return ln, srv, nil
}

// VolumeInfo is a read-only snapshot of a registered Podman volume for status/UI reporting.
type VolumeInfo struct {
	Name       string    `json:"name"`
	Bucket     string    `json:"bucket"`
	Mountpoint string    `json:"mountpoint"`
	ReadOnly   bool      `json:"read_only"`
	Mounted    bool      `json:"mounted"`
	RefCount   int       `json:"ref_count"`
	CreatedAt  time.Time `json:"created_at"`
}

// ListVolumes returns a sorted snapshot of all registered Podman volumes.
func (s *Server) ListVolumes() []VolumeInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]VolumeInfo, 0, len(s.volumes))
	for _, v := range s.volumes {
		s.reapDeadHandleLocked(v)
		out = append(out, VolumeInfo{
			Name:       v.Name,
			Bucket:     v.Bucket,
			Mountpoint: v.Mountpoint,
			ReadOnly:   v.ReadOnly,
			Mounted:    v.handle != nil,
			RefCount:   len(v.mounts),
			CreatedAt:  v.CreatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) decrementActiveMountsLocked() {
	if s.metrics == nil {
		return
	}
	if cur := s.metrics.ActiveMounts.Add(-1); cur < 0 {
		s.metrics.ActiveMounts.Store(0)
	}
}

// reapDeadHandleLocked checks whether v.handle exited unexpectedly (e.g. crashed FUSE session
// or external unmount) and clears v.handle + stale ENOTCONN state so subsequent Mounts remount cleanly.
func (s *Server) reapDeadHandleLocked(v *volumeRecord) {
	if v == nil || v.handle == nil {
		return
	}
	select {
	case <-v.handle.Done():
		v.handle = nil
		v.mounts = make(map[string]struct{})
		v.recovered = false
		syncMountIDsLocked(v)
		_ = s.saveStateLocked()
		s.decrementActiveMountsLocked()
		fusefs.CleanupStaleMount(v.Mountpoint)
		s.logger.Warn("detected exited FUSE3 mount; cleared stale volume state", "volume", v.Name, "mountpoint", v.Mountpoint)
	default:
	}
}

func (s *Server) watchHandle(v *volumeRecord, h fusefs.Handle) {
	<-h.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.handle != h {
		return
	}
	v.handle = nil
	v.mounts = make(map[string]struct{})
	v.recovered = false
	syncMountIDsLocked(v)
	_ = s.saveStateLocked()
	s.decrementActiveMountsLocked()
	fusefs.CleanupStaleMount(v.Mountpoint)
	s.logger.Warn("fuse3 mount exited unexpectedly; volume reset for clean remount", "volume", v.Name, "mountpoint", v.Mountpoint)
}

// UnmountAll cleanly unmounts all active FUSE3 volumes on daemon shutdown.
func (s *Server) UnmountAll() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.volumes {
		if v.handle != nil {
			h := v.handle
			v.handle = nil // nil before Unmount so watchHandle preserves persisted MountIDs across daemon restarts
			_ = h.Unmount()
		}
	}
	if s.metrics != nil {
		s.metrics.ActiveMounts.Store(0)
	}
}

func validateVolumeName(name string) error {
	if !volNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid volume name %q", name)
	}
	return nil
}

func (s *Server) loadState() error {
	if s.statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var records []*volumeRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		return fmt.Errorf("volumeplugin: parse state: %w", err)
	}
	for _, r := range records {
		r.mounts = make(map[string]struct{}, len(r.MountIDs))
		for _, id := range r.MountIDs {
			if id != "" {
				r.mounts[id] = struct{}{}
			}
		}
		fusefs.CleanupStaleMount(r.Mountpoint)
		s.volumes[r.Name] = r
		if len(r.mounts) > 0 {
			r.recovered = true
			if err := s.mountVolumeLocked(r); err != nil {
				r.mounts = make(map[string]struct{})
				r.recovered = false
				syncMountIDsLocked(r)
				s.logger.Warn("failed to auto-remount previously active FUSE3 volume on startup", "volume", r.Name, "err", err)
			} else {
				s.logger.Info("auto-remounted previously active FUSE3 volume after daemon restart", "volume", r.Name, "mountpoint", r.Mountpoint)
			}
		}
	}
	return nil
}

func (s *Server) mountVolumeLocked(v *volumeRecord) error {
	if v.handle != nil {
		return nil
	}
	fusefs.CleanupStaleMount(v.Mountpoint)
	if err := os.MkdirAll(v.Mountpoint, 0o755); err != nil {
		return fmt.Errorf("mkdir mountpoint %q: %w", v.Mountpoint, err)
	}
	fs, err := vfs.New(s.eng, v.Bucket, v.ReadOnly, s.capacityBytes)
	if err != nil {
		return err
	}
	handle, err := s.mounter.Mount(s.baseCtx, fs, fusefs.Options{
		MountPoint: v.Mountpoint,
		VolumeName: v.Name,
		AllowOther: s.allowOther,
		ReadOnly:   v.ReadOnly,
		Logger:     s.logger,
	})
	if err != nil {
		fs.Close()
		return err
	}
	v.handle = handle
	if s.metrics != nil {
		s.metrics.ActiveMounts.Add(1)
	}
	go s.watchHandle(v, handle)
	return nil
}

func (s *Server) saveStateLocked() error {
	if s.statePath == "" {
		return nil
	}
	records := make([]*volumeRecord, 0, len(s.volumes))
	for _, v := range s.volumes {
		records = append(records, v)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Name < records[j].Name })
	raw, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.statePath), ".vols-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.statePath)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dst)
}

func writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/vnd.docker.plugins.v1.2+json")
	_ = json.NewEncoder(w).Encode(payload)
}

func writePluginErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/vnd.docker.plugins.v1.2+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"Err": msg})
}

func (s *Server) handleActivate(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{"Implements": []string{"VolumeDriver"}})
}

func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"Capabilities": map[string]string{"Scope": "local"},
	})
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string            `json:"Name"`
		Opts map[string]string `json:"Opts"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	if err := validateVolumeName(req.Name); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}

	bucket := strings.ToLower(req.Name)
	if b := strings.TrimSpace(req.Opts["bucket"]); b != "" {
		bucket = b
	}
	if err := metadata.ValidateBucketName(bucket); err != nil {
		writeJSON(w, map[string]string{"Err": fmt.Sprintf("invalid bucket %q: %v", bucket, err)})
		return
	}
	if s.eng.IsSystemBucket(bucket) {
		writeJSON(w, map[string]string{"Err": fmt.Sprintf("bucket %q is reserved for virtual drives", bucket)})
		return
	}
	readOnly := strings.EqualFold(req.Opts["readonly"], "true")

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.volumes[req.Name]; exists {
		writeJSON(w, map[string]string{"Err": ""})
		return
	}

	if !s.eng.BucketExists(bucket) {
		if err := s.eng.CreateBucket(bucket); err != nil && !errors.Is(err, metadata.ErrBucketExists) {
			writeJSON(w, map[string]string{"Err": err.Error()})
			return
		}
	}

	mp := filepath.Join(s.mountRoot, req.Name)
	if err := os.MkdirAll(mp, 0o755); err != nil {
		writeJSON(w, map[string]string{"Err": fmt.Sprintf("mkdir mountpoint %q: %v", mp, err)})
		return
	}
	s.volumes[req.Name] = &volumeRecord{
		Name:       req.Name,
		Bucket:     bucket,
		Mountpoint: mp,
		ReadOnly:   readOnly,
		CreatedAt:  time.Now().UTC(),
		Options:    req.Opts,
		mounts:     make(map[string]struct{}),
	}
	if err := s.saveStateLocked(); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	s.logger.Info("volume created", "volume", req.Name, "bucket", bucket, "readonly", readOnly)
	writeJSON(w, map[string]string{"Err": ""})
}

func (s *Server) handleRemove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"Name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[req.Name]
	if !ok {
		writeJSON(w, map[string]string{"Err": ""})
		return
	}
	s.reapDeadHandleLocked(v)
	if len(v.mounts) > 0 && !v.recovered {
		writePluginErr(w, http.StatusConflict, "volume is currently mounted")
		return
	}
	if v.handle != nil {
		h := v.handle
		v.handle = nil
		v.mounts = make(map[string]struct{})
		v.recovered = false
		s.decrementActiveMountsLocked()
		_ = h.Unmount()
	}
	delete(s.volumes, req.Name)
	fusefs.CleanupStaleMount(v.Mountpoint)
	_ = os.Remove(v.Mountpoint)
	if err := s.saveStateLocked(); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	s.logger.Info("volume removed (encrypted bucket preserved)", "volume", req.Name, "bucket", v.Bucket)
	writeJSON(w, map[string]string{"Err": ""})
}

func (s *Server) handleMount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"Name"`
		ID   string `json:"ID"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	if req.ID == "" {
		req.ID = "default"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[req.Name]
	if !ok {
		writePluginErr(w, http.StatusNotFound, fmt.Sprintf("volume %q not found", req.Name))
		return
	}
	s.reapDeadHandleLocked(v)
	if v.handle == nil {
		if err := s.mountVolumeLocked(v); err != nil {
			s.logger.Error("volume mount failed", "volume", v.Name, "mountpoint", v.Mountpoint, "err", err)
			writePluginErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.logger.Info("volume mounted via FUSE3", "volume", v.Name, "mountpoint", v.Mountpoint)
	}
	if v.recovered {
		v.mounts = make(map[string]struct{})
		v.recovered = false
	}
	v.mounts[req.ID] = struct{}{}
	syncMountIDsLocked(v)
	_ = s.saveStateLocked()
	writeJSON(w, map[string]string{"Mountpoint": v.Mountpoint, "Err": ""})
}

func (s *Server) handleUnmount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"Name"`
		ID   string `json:"ID"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	if req.ID == "" {
		req.ID = "default"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[req.Name]
	if !ok {
		writeJSON(w, map[string]string{"Err": ""})
		return
	}
	s.reapDeadHandleLocked(v)
	if req.ID == "SingleUnmount" {
		v.mounts = make(map[string]struct{})
		v.recovered = false
	} else if _, has := v.mounts[req.ID]; has {
		delete(v.mounts, req.ID)
	} else if v.recovered && len(v.mounts) > 0 {
		for k := range v.mounts {
			delete(v.mounts, k)
			break
		}
	}
	syncMountIDsLocked(v)
	_ = s.saveStateLocked()

	if len(v.mounts) == 0 && v.handle != nil {
		h := v.handle
		v.handle = nil
		v.recovered = false
		s.decrementActiveMountsLocked()
		if err := h.Unmount(); err != nil {
			writeJSON(w, map[string]string{"Err": err.Error()})
			return
		}
		s.logger.Info("volume unmounted", "volume", v.Name)
	}
	writeJSON(w, map[string]string{"Err": ""})
}

func (s *Server) handlePath(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"Name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[req.Name]
	if !ok {
		writePluginErr(w, http.StatusNotFound, fmt.Sprintf("volume %q not found", req.Name))
		return
	}
	s.reapDeadHandleLocked(v)
	if v.handle == nil {
		fusefs.CleanupStaleMount(v.Mountpoint)
	}
	_ = os.MkdirAll(v.Mountpoint, 0o755)
	writeJSON(w, map[string]string{"Mountpoint": v.Mountpoint, "Err": ""})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"Name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, map[string]string{"Err": err.Error()})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[req.Name]
	if !ok {
		writePluginErr(w, http.StatusNotFound, fmt.Sprintf("volume %q not found", req.Name))
		return
	}
	s.reapDeadHandleLocked(v)
	if v.handle == nil {
		fusefs.CleanupStaleMount(v.Mountpoint)
	}
	_ = os.MkdirAll(v.Mountpoint, 0o755)
	writeJSON(w, map[string]any{
		"Volume": map[string]any{
			"Name":       v.Name,
			"Mountpoint": v.Mountpoint,
			"CreatedAt":  v.CreatedAt.UTC().Format(time.RFC3339),
			"Status": map[string]any{
				"Bucket":   v.Bucket,
				"ReadOnly": v.ReadOnly,
				"Mounted":  v.handle != nil,
				"RefCount": len(v.mounts),
			},
		},
		"Err": "",
	})
}

func (s *Server) handleList(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vols := make([]map[string]string, 0, len(s.volumes))
	for _, v := range s.volumes {
		vols = append(vols, map[string]string{
			"Name":       v.Name,
			"Mountpoint": v.Mountpoint,
		})
	}
	sort.Slice(vols, func(i, j int) bool { return vols[i]["Name"] < vols[j]["Name"] })
	writeJSON(w, map[string]any{"Volumes": vols, "Err": ""})
}
