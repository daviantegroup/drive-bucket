package vfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

const (
	// RootIno is the fixed POSIX inode number of the filesystem root directory.
	RootIno uint64 = 1
	// dirMarkerSuffix marks explicitly created empty directories in object storage.
	dirMarkerSuffix  = "/.dbkt-dir"
	keepMarkerSuffix = "/.keep"
	rootMarkerKey    = ".dbkt-dir"
	maxFileNameBytes = 255
	statFSCacheTTL   = 15 * time.Second

	defaultDirPerm  uint32 = 0o755
	defaultFilePerm uint32 = 0o644

	metaKeyVFSMode  = "vfs-mode"
	metaKeyVFSMtime = "vfs-mtime-ns"
)

// Attr represents POSIX file or directory attributes.
type Attr struct {
	Ino   uint64
	IsDir bool
	Size  uint64
	Mode  uint32
	Mtime time.Time
	Nlink uint32
}

// SetAttrOpts describes requested POSIX attribute mutations (chmod, truncate, utimens).
type SetAttrOpts struct {
	Mode  *uint32
	Size  *uint64
	Mtime *time.Time
}

// DirEntry represents a directory listing item.
type DirEntry struct {
	Name  string
	Ino   uint64
	IsDir bool
}

// StatFSInfo represents filesystem capacity metrics reported to df / statfs.
type StatFSInfo struct {
	TotalBytes uint64
	FreeBytes  uint64
	BlockSize  uint32
}

type node struct {
	ino      uint64
	path     string // "" for root, otherwise clean relative path without leading/trailing '/'
	isDir    bool
	size     uint64
	perm     uint32 // lower 12 permission bits (0o7777), e.g. 0o755 or 0o644
	mtime    time.Time
	userMeta map[string]string
}

// inodeStage is a ref-counted disk-backed staging buffer shared across all open writable
// descriptors for the same inode, ensuring full POSIX multi-process O_RDWR cache coherency
// (e.g. concurrent PostgreSQL backends + bgwriter + checkpointer) and preventing stale-FD
// close clobbering.
// Lock ordering invariant: if both stage.mu and FS.mu are needed, ALWAYS acquire stage.mu BEFORE FS.mu.
type inodeStage struct {
	mu       sync.Mutex
	ino      uint64
	file     *os.File // disk-backed staging file in f.eng.StagingDir()
	filePath string
	size     int64
	dirty    atomic.Bool // transitions happen under stage.mu; atomic so FS.mu holders may read it
	unlinked atomic.Bool // set by Unlink/Rename-overwrite; Release never re-uploads an unlinked stage
	refs     int         // number of open writable handles referencing this stage (guarded by FS.mu)
}

// openHandle represents an open POSIX file descriptor.
type openHandle struct {
	fh       uint64
	ino      uint64
	path     string
	stage    *inodeStage // non-nil for writable handles; shared per inode
	readOnly bool
}

func (h *openHandle) isUnlinked() bool {
	return h.stage != nil && h.stage.unlinked.Load()
}

func (h *openHandle) isDirty() bool {
	return h.stage != nil && h.stage.dirty.Load()
}

// FS exposes a drive-bucket S3 bucket as a thread-safe POSIX filesystem.
type FS struct {
	mu       sync.RWMutex
	eng      *engine.Engine
	bucket   string
	readOnly bool
	capBytes uint64

	nextIno uint64
	nextFH  uint64
	byIno   map[uint64]*node
	byPath  map[string]*node
	handles map[uint64]*openHandle
	stages  map[uint64]*inodeStage

	statMu      sync.Mutex
	cachedStat  StatFSInfo
	statExpires time.Time
}

// New creates a POSIX VFS mounted over bucket.
func New(eng *engine.Engine, bucket string, readOnly bool, capacityBytes uint64) (*FS, error) {
	if !eng.BucketExists(bucket) {
		if err := eng.CreateBucket(bucket); err != nil && !errors.Is(err, metadata.ErrBucketExists) {
			return nil, err
		}
	}
	root := &node{
		ino:   RootIno,
		path:  "",
		isDir: true,
		perm:  defaultDirPerm,
		mtime: time.Now().UTC(),
	}
	fs := &FS{
		eng:      eng,
		bucket:   bucket,
		readOnly: readOnly,
		capBytes: capacityBytes, // 0 = auto-detect from backing cloud storageQuota
		nextIno:  RootIno + 1,
		nextFH:   1,
		byIno:    map[uint64]*node{RootIno: root},
		byPath:   map[string]*node{"": root},
		handles:  make(map[uint64]*openHandle),
		stages:   make(map[uint64]*inodeStage),
	}
	fs.refreshDirLocked(root)
	return fs, nil
}

// Close flushes any dirty non-unlinked open stages so unmounts never discard acknowledged writes,
// then closes and removes all local staging files.
func (f *FS) Close() {
	f.mu.RLock()
	dirtyStages := make([]*inodeStage, 0, len(f.stages))
	for _, st := range f.stages {
		if !st.unlinked.Load() && st.dirty.Load() {
			dirtyStages = append(dirtyStages, st)
		}
	}
	f.mu.RUnlock()

	if len(dirtyStages) > 0 && !f.readOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		for _, st := range dirtyStages {
			_ = f.flushStage(ctx, st)
		}
		cancel()
	}

	f.mu.Lock()
	seen := make(map[*inodeStage]struct{}, len(f.stages))
	allStages := make([]*inodeStage, 0, len(f.stages))
	for _, st := range f.stages {
		if _, dup := seen[st]; !dup {
			seen[st] = struct{}{}
			allStages = append(allStages, st)
		}
	}
	for fh, h := range f.handles {
		if h.stage != nil {
			if _, dup := seen[h.stage]; !dup {
				seen[h.stage] = struct{}{}
				allStages = append(allStages, h.stage)
			}
		}
		delete(f.handles, fh)
	}
	clear(f.stages)
	f.mu.Unlock()

	for _, st := range allStages {
		st.mu.Lock()
		if st.file != nil {
			_ = st.file.Close()
			st.file = nil
		}
		if st.filePath != "" {
			_ = os.Remove(st.filePath)
			st.filePath = ""
		}
		st.mu.Unlock()
	}
}

func (f *FS) newStagingFile() (*os.File, error) {
	dir := f.eng.StagingDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return os.CreateTemp(dir, ".vfs-fh-*.tmp")
}

func validateName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return syscall.EINVAL
	}
	if len(name) > maxFileNameBytes {
		return syscall.ENAMETOOLONG
	}
	return nil
}

func joinPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

func parseDirMarker(key string) (dirPath string, isMarker bool) {
	if key == rootMarkerKey || key == ".keep" {
		return "", true
	}
	if strings.HasSuffix(key, dirMarkerSuffix) {
		return strings.TrimSuffix(key, dirMarkerSuffix), true
	}
	if strings.HasSuffix(key, keepMarkerSuffix) {
		return strings.TrimSuffix(key, keepMarkerSuffix), true
	}
	return "", false
}

func sanitizePerm(mode uint32, isDir bool) uint32 {
	p := mode & 0o7777
	if p == 0 {
		if isDir {
			return defaultDirPerm
		}
		return defaultFilePerm
	}
	return p
}

func formatPermMeta(perm uint32) string {
	return fmt.Sprintf("%04o", perm&0o7777)
}

func parseMetaAttrs(userMeta map[string]string, fallbackMtime time.Time, isDir bool) (uint32, time.Time) {
	defPerm := defaultFilePerm
	if isDir {
		defPerm = defaultDirPerm
	}
	perm := defPerm
	if rawMode, ok := userMeta[metaKeyVFSMode]; ok && rawMode != "" {
		if parsed, err := strconv.ParseUint(rawMode, 8, 32); err == nil && parsed != 0 {
			perm = uint32(parsed) & 0o7777
		}
	}
	mtime := fallbackMtime
	if rawNS, ok := userMeta[metaKeyVFSMtime]; ok && rawNS != "" {
		if ns, err := strconv.ParseInt(rawNS, 10, 64); err == nil {
			mtime = time.Unix(0, ns).UTC()
		}
	}
	if mtime.IsZero() {
		mtime = time.Now().UTC()
	}
	return perm, mtime
}

func buildVFSUserMeta(existing map[string]string, perm uint32, mtime time.Time) map[string]string {
	out := make(map[string]string, len(existing)+2)
	for k, v := range existing {
		out[k] = v
	}
	out[metaKeyVFSMode] = formatPermMeta(perm)
	if !mtime.IsZero() {
		out[metaKeyVFSMtime] = strconv.FormatInt(mtime.UTC().UnixNano(), 10)
	}
	return out
}

func cloneMeta(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func (f *FS) ensureNodeLocked(p string, isDir bool, size uint64, perm uint32, mtime time.Time, userMeta map[string]string) *node {
	if existing, ok := f.byPath[p]; ok {
		existing.isDir = isDir
		existing.size = size
		if perm != 0 {
			existing.perm = perm & 0o7777
		} else if existing.perm == 0 {
			existing.perm = sanitizePerm(0, isDir)
		}
		if !mtime.IsZero() {
			existing.mtime = mtime
		}
		if userMeta != nil {
			existing.userMeta = cloneMeta(userMeta)
		}
		return existing
	}
	if perm == 0 {
		perm = sanitizePerm(0, isDir)
	}
	if mtime.IsZero() {
		mtime = time.Now().UTC()
	}
	n := &node{
		ino:      f.nextIno,
		path:     p,
		isDir:    isDir,
		size:     size,
		perm:     perm & 0o7777,
		mtime:    mtime,
		userMeta: cloneMeta(userMeta),
	}
	f.nextIno++
	f.byIno[n.ino] = n
	f.byPath[p] = n
	return n
}

func (f *FS) ensureAncestorsLocked(dir string, mtime time.Time) {
	if dir == "" || dir == "." {
		return
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = joinPath(cur, part)
		if _, exists := f.byPath[cur]; !exists {
			f.ensureNodeLocked(cur, true, 0, defaultDirPerm, mtime, nil)
		}
	}
}

// refreshDirLocked synchronizes only the immediate children of dir using O(log N) paginated
// delimiter queries in SQLite instead of full-bucket scans.
func (f *FS) refreshDirLocked(dir *node) []DirEntry {
	prefix := ""
	if dir.path != "" {
		prefix = dir.path + "/"
	}

	dirtyPaths := make(map[string]bool)
	activeDirectChildren := make(map[string]bool)
	for _, h := range f.handles {
		if h.isUnlinked() || h.path == "" {
			continue
		}
		if h.isDirty() {
			dirtyPaths[h.path] = true
		}
		if strings.HasPrefix(h.path, prefix) {
			rest := strings.TrimPrefix(h.path, prefix)
			if rest != "" {
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					childDir := joinPath(dir.path, rest[:slash])
					activeDirectChildren[childDir] = true
				} else {
					activeDirectChildren[h.path] = true
				}
			}
		}
	}

	seenChildren := make(map[string]bool)
	token := ""
	for {
		page, err := f.eng.ListObjectsPage(f.bucket, prefix, "/", token, 1000)
		if err != nil {
			break
		}
		for _, o := range page.Objects {
			if markerDir, isMarker := parseDirMarker(o.Key); isMarker {
				if markerDir == dir.path {
					perm, mt := parseMetaAttrs(o.UserMeta, o.LastModified, true)
					dir.perm = perm
					dir.mtime = mt
					dir.userMeta = cloneMeta(o.UserMeta)
				}
				continue
			}
			seenChildren[o.Key] = true
			if dirtyPaths[o.Key] {
				if _, exists := f.byPath[o.Key]; exists {
					continue
				}
			}
			perm, mt := parseMetaAttrs(o.UserMeta, o.LastModified, false)
			f.ensureNodeLocked(o.Key, false, uint64(o.Size), perm, mt, o.UserMeta)
		}
		for _, cp := range page.CommonPrefixes {
			subPath := strings.TrimSuffix(cp, "/")
			if subPath == "" || subPath == dir.path {
				continue
			}
			seenChildren[subPath] = true
			if markerMeta, merr := f.eng.HeadObject(f.bucket, subPath+dirMarkerSuffix); merr == nil {
				perm, mt := parseMetaAttrs(markerMeta.UserMeta, markerMeta.LastModified, true)
				f.ensureNodeLocked(subPath, true, 0, perm, mt, markerMeta.UserMeta)
			} else if existing, ok := f.byPath[subPath]; !ok || !existing.isDir {
				f.ensureNodeLocked(subPath, true, 0, defaultDirPerm, time.Now().UTC(), nil)
			}
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			break
		}
		token = page.NextContinuationToken
	}

	for childPath := range activeDirectChildren {
		seenChildren[childPath] = true
	}

	// Prune deleted immediate children of dir (and any stale cached descendants beneath pruned dirs).
	for p, n := range f.byPath {
		if p == "" || !strings.HasPrefix(p, prefix) {
			continue
		}
		rest := strings.TrimPrefix(p, prefix)
		if rest == "" {
			continue
		}
		topName := rest
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			topName = rest[:slash]
		}
		topPath := joinPath(dir.path, topName)
		if !seenChildren[topPath] {
			delete(f.byPath, p)
			delete(f.byIno, n.ino)
		}
	}

	out := make([]DirEntry, 0, len(seenChildren))
	for childPath := range seenChildren {
		if n, ok := f.byPath[childPath]; ok {
			name := strings.TrimPrefix(childPath, prefix)
			if name != "" && !strings.Contains(name, "/") {
				out = append(out, DirEntry{
					Name:  name,
					Ino:   n.ino,
					IsDir: n.isDir,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// resolveRemotePathLocked performs an O(log N) point/prefix check in SQLite for childPath.
func (f *FS) resolveRemotePathLocked(childPath string) (*node, bool) {
	if meta, err := f.eng.HeadObject(f.bucket, childPath); err == nil {
		if _, isMarker := parseDirMarker(meta.Key); !isMarker {
			f.ensureAncestorsLocked(path.Dir(childPath), meta.LastModified)
			perm, mt := parseMetaAttrs(meta.UserMeta, meta.LastModified, false)
			return f.ensureNodeLocked(childPath, false, uint64(meta.Size), perm, mt, meta.UserMeta), true
		}
	}
	if markerMeta, err := f.eng.HeadObject(f.bucket, childPath+dirMarkerSuffix); err == nil {
		f.ensureAncestorsLocked(path.Dir(childPath), markerMeta.LastModified)
		perm, mt := parseMetaAttrs(markerMeta.UserMeta, markerMeta.LastModified, true)
		return f.ensureNodeLocked(childPath, true, 0, perm, mt, markerMeta.UserMeta), true
	}
	if page, err := f.eng.ListObjectsPage(f.bucket, childPath+"/", "/", "", 1); err == nil {
		if len(page.Objects) > 0 || len(page.CommonPrefixes) > 0 {
			mt := time.Now().UTC()
			if len(page.Objects) > 0 {
				mt = page.Objects[0].LastModified
			}
			f.ensureAncestorsLocked(path.Dir(childPath), mt)
			return f.ensureNodeLocked(childPath, true, 0, defaultDirPerm, mt, nil), true
		}
	}
	return nil, false
}

func (f *FS) attrForNode(n *node) Attr {
	perm := n.perm & 0o7777
	if perm == 0 {
		perm = sanitizePerm(0, n.isDir)
	}
	if f.readOnly {
		perm &^= 0o222
	}
	if n.isDir {
		return Attr{
			Ino:   n.ino,
			IsDir: true,
			Size:  4096,
			Mode:  0o040000 | perm,
			Mtime: n.mtime,
			Nlink: 2,
		}
	}
	return Attr{
		Ino:   n.ino,
		IsDir: false,
		Size:  n.size,
		Mode:  0o100000 | perm,
		Mtime: n.mtime,
		Nlink: 1,
	}
}

// ParentIno returns the parent directory inode for ino (RootIno for root itself).
func (f *FS) ParentIno(ino uint64) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.byIno[ino]
	if !ok {
		return 0, syscall.ENOENT
	}
	if n.ino == RootIno || n.path == "" {
		return RootIno, nil
	}
	parentPath := path.Dir(n.path)
	if parentPath == "." {
		parentPath = ""
	}
	if pNode, exists := f.byPath[parentPath]; exists {
		return pNode.ino, nil
	}
	f.ensureAncestorsLocked(parentPath, n.mtime)
	if pNode, exists := f.byPath[parentPath]; exists {
		return pNode.ino, nil
	}
	return RootIno, nil
}

// GetAttr returns POSIX attributes for ino.
func (f *FS) GetAttr(ino uint64) (Attr, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n, ok := f.byIno[ino]
	if !ok {
		return Attr{}, syscall.ENOENT
	}
	return f.attrForNode(n), nil
}

// Lookup resolves name within parentIno using O(log N) point/prefix queries on cache miss.
func (f *FS) Lookup(parentIno uint64, name string) (Attr, error) {
	if err := validateName(name); err != nil {
		return Attr{}, err
	}
	f.mu.RLock()
	parent, ok := f.byIno[parentIno]
	if !ok || !parent.isDir {
		f.mu.RUnlock()
		return Attr{}, syscall.ENOENT
	}
	childPath := joinPath(parent.path, name)
	if child, exists := f.byPath[childPath]; exists {
		attr := f.attrForNode(child)
		f.mu.RUnlock()
		return attr, nil
	}
	f.mu.RUnlock()

	f.mu.Lock()
	defer f.mu.Unlock()
	parent, ok = f.byIno[parentIno]
	if !ok || !parent.isDir {
		return Attr{}, syscall.ENOENT
	}
	childPath = joinPath(parent.path, name)
	if child, exists := f.byPath[childPath]; exists {
		return f.attrForNode(child), nil
	}
	if child, found := f.resolveRemotePathLocked(childPath); found {
		return f.attrForNode(child), nil
	}
	return Attr{}, syscall.ENOENT
}

// ReadDir lists immediate children of dirIno using O(log N) scoped SQLite queries.
func (f *FS) ReadDir(dirIno uint64) ([]DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	dir, ok := f.byIno[dirIno]
	if !ok || !dir.isDir {
		return nil, syscall.ENOENT
	}
	return f.refreshDirLocked(dir), nil
}

// Mkdir creates a directory with default 0755 permissions.
func (f *FS) Mkdir(ctx context.Context, parentIno uint64, name string) (Attr, error) {
	return f.MkdirMode(ctx, parentIno, name, defaultDirPerm)
}

// MkdirMode creates a directory marker object with persisted POSIX permissions.
func (f *FS) MkdirMode(ctx context.Context, parentIno uint64, name string, mode uint32) (Attr, error) {
	if f.readOnly {
		return Attr{}, syscall.EROFS
	}
	if err := validateName(name); err != nil {
		return Attr{}, err
	}
	perm := sanitizePerm(mode, true)

	f.mu.Lock()
	parent, ok := f.byIno[parentIno]
	if !ok || !parent.isDir {
		f.mu.Unlock()
		return Attr{}, syscall.ENOENT
	}
	childPath := joinPath(parent.path, name)
	if _, exists := f.byPath[childPath]; exists {
		f.mu.Unlock()
		return Attr{}, syscall.EEXIST
	}
	if _, exists := f.resolveRemotePathLocked(childPath); exists {
		f.mu.Unlock()
		return Attr{}, syscall.EEXIST
	}
	f.mu.Unlock()

	now := time.Now().UTC()
	um := buildVFSUserMeta(nil, perm, now)
	if _, err := f.eng.PutObjectWithOptions(ctx, f.bucket, childPath+dirMarkerSuffix, engine.PutOptions{
		ContentType: "application/x-directory",
		UserMeta:    um,
	}, bytes.NewReader(nil)); err != nil {
		if errors.Is(err, engine.ErrStorageQuotaExceeded) {
			return Attr{}, syscall.ENOSPC
		}
		return Attr{}, syscall.EIO
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.ensureNodeLocked(childPath, true, 0, perm, now, um)
	return f.attrForNode(n), nil
}

// Create creates a new empty file with default 0644 permissions and returns its Attr and handle.
func (f *FS) Create(ctx context.Context, parentIno uint64, name string) (Attr, uint64, error) {
	return f.CreateMode(ctx, parentIno, name, defaultFilePerm)
}

// CreateMode creates a new empty file with persisted POSIX permissions and returns its Attr and handle.
func (f *FS) CreateMode(ctx context.Context, parentIno uint64, name string, mode uint32) (Attr, uint64, error) {
	if f.readOnly {
		return Attr{}, 0, syscall.EROFS
	}
	if err := validateName(name); err != nil {
		return Attr{}, 0, err
	}
	perm := sanitizePerm(mode, false)

	f.mu.Lock()
	parent, ok := f.byIno[parentIno]
	if !ok || !parent.isDir {
		f.mu.Unlock()
		return Attr{}, 0, syscall.ENOENT
	}
	childPath := joinPath(parent.path, name)
	if existing, exists := f.byPath[childPath]; exists && existing.isDir {
		f.mu.Unlock()
		return Attr{}, 0, syscall.EISDIR
	}
	if existing, exists := f.resolveRemotePathLocked(childPath); exists && existing.isDir {
		f.mu.Unlock()
		return Attr{}, 0, syscall.EISDIR
	}
	f.mu.Unlock()

	sf, err := f.newStagingFile()
	if err != nil {
		return Attr{}, 0, syscall.EIO
	}
	sfName := sf.Name()

	now := time.Now().UTC()
	um := buildVFSUserMeta(nil, perm, now)
	if _, err := f.eng.PutObjectWithOptions(ctx, f.bucket, childPath, engine.PutOptions{
		ContentType: "application/octet-stream",
		UserMeta:    um,
	}, bytes.NewReader(nil)); err != nil {
		_ = sf.Close()
		_ = os.Remove(sfName)
		if errors.Is(err, engine.ErrStorageQuotaExceeded) {
			return Attr{}, 0, syscall.ENOSPC
		}
		return Attr{}, 0, syscall.EIO
	}

	f.mu.Lock()
	n := f.ensureNodeLocked(childPath, false, 0, perm, now, um)
	var oldStage *inodeStage
	if prev, has := f.stages[n.ino]; has && prev != nil {
		oldStage = prev
	}
	st := &inodeStage{
		ino:      n.ino,
		file:     sf,
		filePath: sfName,
		size:     0,
		refs:     1,
	}
	f.stages[n.ino] = st
	fh := f.nextFH
	f.nextFH++
	f.handles[fh] = &openHandle{
		fh:       fh,
		ino:      n.ino,
		path:     childPath,
		stage:    st,
		readOnly: false,
	}
	f.invalidateStatFSCache()
	attr := f.attrForNode(n)
	f.mu.Unlock()

	if oldStage != nil {
		oldStage.mu.Lock()
		oldStage.unlinked.Store(true)
		oldStage.dirty.Store(false)
		oldStage.mu.Unlock()
	}
	return attr, fh, nil
}

// Open opens an existing file without truncating it.
func (f *FS) Open(ctx context.Context, ino uint64, write bool) (uint64, error) {
	_, fh, err := f.OpenFlags(ctx, ino, write, false)
	return fh, err
}

// OpenFlags opens an existing file; when trunc is true (O_TRUNC), the file is atomically zeroed
// without downloading the previous multi-GiB object from local cache or Google Drive.
// Multiple concurrent writable opens on the same inode share one ref-counted inodeStage for full
// POSIX O_RDWR cache coherency across processes.
func (f *FS) OpenFlags(ctx context.Context, ino uint64, write bool, trunc bool) (Attr, uint64, error) {
	if (write || trunc) && f.readOnly {
		return Attr{}, 0, syscall.EROFS
	}
	if trunc && !write {
		return Attr{}, 0, syscall.EACCES
	}

	// Fast path: read-only open OR joining an already-staged writable inode without O_TRUNC!
	f.mu.Lock()
	n, ok := f.byIno[ino]
	if !ok {
		f.mu.Unlock()
		return Attr{}, 0, syscall.ENOENT
	}
	if n.isDir {
		f.mu.Unlock()
		return Attr{}, 0, syscall.EISDIR
	}
	if !write {
		fh := f.nextFH
		f.nextFH++
		f.handles[fh] = &openHandle{
			fh:       fh,
			ino:      ino,
			path:     n.path,
			readOnly: true,
		}
		attr := f.attrForNode(n)
		f.mu.Unlock()
		return attr, fh, nil
	}
	if !trunc {
		if existing := f.stages[ino]; existing != nil && !existing.unlinked.Load() {
			existing.refs++
			fh := f.nextFH
			f.nextFH++
			f.handles[fh] = &openHandle{
				fh:       fh,
				ino:      ino,
				path:     n.path,
				stage:    existing,
				readOnly: false,
			}
			attr := f.attrForNode(n)
			f.mu.Unlock()
			return attr, fh, nil
		}
	}
	objPath := n.path
	nodePerm := n.perm
	nodeMeta := cloneMeta(n.userMeta)
	existingForTrunc := f.stages[ino]
	f.mu.Unlock()

	if trunc {
		now := time.Now().UTC()
		um := buildVFSUserMeta(nodeMeta, nodePerm, now)
		if _, err := f.eng.PutObjectWithOptions(ctx, f.bucket, objPath, engine.PutOptions{
			ContentType: "application/octet-stream",
			UserMeta:    um,
		}, bytes.NewReader(nil)); err != nil {
			if errors.Is(err, engine.ErrStorageQuotaExceeded) {
				return Attr{}, 0, syscall.ENOSPC
			}
			return Attr{}, 0, syscall.EIO
		}
		if existingForTrunc != nil {
			existingForTrunc.mu.Lock()
			if existingForTrunc.file != nil {
				_ = existingForTrunc.file.Truncate(0)
				existingForTrunc.size = 0
				existingForTrunc.dirty.Store(false)
			}
			existingForTrunc.mu.Unlock()
		}
	}

	sf, err := f.newStagingFile()
	if err != nil {
		return Attr{}, 0, syscall.EIO
	}
	sfName := sf.Name()
	var written int64
	if !trunc {
		meta, gerr := f.eng.GetObject(ctx, f.bucket, objPath, sf)
		if gerr != nil {
			_ = sf.Close()
			_ = os.Remove(sfName)
			return Attr{}, 0, syscall.EIO
		}
		written = meta.Size
	}

	var discardSF bool
	var truncConcur *inodeStage

	f.mu.Lock()
	cur, ok := f.byIno[ino]
	if !ok {
		f.mu.Unlock()
		_ = sf.Close()
		_ = os.Remove(sfName)
		return Attr{}, 0, syscall.ENOENT
	}
	if trunc {
		now := time.Now().UTC()
		cur.size = 0
		cur.mtime = now
		cur.userMeta = buildVFSUserMeta(cur.userMeta, cur.perm, now)
		f.invalidateStatFSCache()
	}
	st := f.stages[ino]
	if st != nil && !st.unlinked.Load() {
		// Reuse shared inodeStage (either truncated above or populated concurrently by another writer).
		st.refs++
		discardSF = true
		if trunc && st != existingForTrunc {
			truncConcur = st
		}
	} else {
		st = &inodeStage{
			ino:      ino,
			file:     sf,
			filePath: sfName,
			size:     written,
			refs:     1,
		}
		f.stages[ino] = st
	}
	fh := f.nextFH
	f.nextFH++
	f.handles[fh] = &openHandle{
		fh:       fh,
		ino:      ino,
		path:     cur.path,
		stage:    st,
		readOnly: false,
	}
	attr := f.attrForNode(cur)
	f.mu.Unlock()

	if discardSF {
		_ = sf.Close()
		_ = os.Remove(sfName)
	}
	if truncConcur != nil {
		truncConcur.mu.Lock()
		if truncConcur.file != nil {
			_ = truncConcur.file.Truncate(0)
			truncConcur.size = 0
			truncConcur.dirty.Store(false)
		}
		truncConcur.mu.Unlock()
	}
	return attr, fh, nil
}

// Read returns up to size bytes starting at offset from fh.
func (f *FS) Read(fh uint64, offset int64, size int) ([]byte, error) {
	if offset < 0 || size < 0 {
		return nil, syscall.EINVAL
	}
	if size == 0 {
		return nil, nil
	}

	f.mu.RLock()
	h, ok := f.handles[fh]
	if !ok {
		f.mu.RUnlock()
		return nil, syscall.EBADF
	}
	objPath := h.path
	st := h.stage
	if st == nil {
		if active := f.stages[h.ino]; active != nil && !active.unlinked.Load() {
			st = active
		}
	}
	f.mu.RUnlock()

	// Coherent POSIX read-your-writes across all O_RDWR and O_RDONLY handles on the same inode!
	if st != nil {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.file == nil {
			if !h.readOnly {
				return nil, syscall.EBADF
			}
		} else {
			if offset >= st.size {
				return nil, nil
			}
			toRead := int64(size)
			if offset+toRead > st.size {
				toRead = st.size - offset
			}
			out := make([]byte, toRead)
			n, err := st.file.ReadAt(out, offset)
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, syscall.EIO
			}
			return out[:n], nil
		}
	}

	var out bytes.Buffer
	if _, err := f.eng.GetObjectRange(context.Background(), f.bucket, objPath, offset, int64(size), &out); err != nil {
		return nil, syscall.EIO
	}
	return out.Bytes(), nil
}

// Write writes data at offset into the shared per-inode staging file and marks the stage dirty.
func (f *FS) Write(fh uint64, offset int64, data []byte) (int, error) {
	if f.readOnly {
		return 0, syscall.EROFS
	}
	if offset < 0 {
		return 0, syscall.EINVAL
	}

	f.mu.RLock()
	h, ok := f.handles[fh]
	var st *inodeStage
	if ok && !h.readOnly {
		st = h.stage
	}
	f.mu.RUnlock()
	if st == nil {
		return 0, syscall.EBADF
	}

	st.mu.Lock()
	if st.file == nil {
		st.mu.Unlock()
		return 0, syscall.EBADF
	}
	written, err := st.file.WriteAt(data, offset)
	if err != nil {
		st.mu.Unlock()
		return 0, syscall.EIO
	}
	if end := offset + int64(written); end > st.size {
		st.size = end
	}
	unlinked := st.unlinked.Load()
	if !unlinked {
		st.dirty.Store(true)
	}
	newSize := uint64(st.size)
	ino := st.ino
	st.mu.Unlock()

	if !unlinked {
		f.mu.Lock()
		if n, exists := f.byIno[ino]; exists {
			n.size = newSize
			n.mtime = time.Now().UTC()
		}
		f.mu.Unlock()
	}
	return written, nil
}

// SetAttr applies atomic or combined POSIX chmod, truncate, and utimens updates,
// persisting mode and mtime in O(1) SQLite metadata when size is unchanged.
func (f *FS) SetAttr(ctx context.Context, ino uint64, opts SetAttrOpts) (Attr, error) {
	if f.readOnly && (opts.Mode != nil || opts.Size != nil || opts.Mtime != nil) {
		return Attr{}, syscall.EROFS
	}

	if opts.Size != nil {
		if _, err := f.Truncate(ctx, ino, *opts.Size); err != nil {
			return Attr{}, err
		}
	}

	if opts.Mode == nil && opts.Mtime == nil {
		return f.GetAttr(ino)
	}

	f.mu.RLock()
	n, ok := f.byIno[ino]
	if !ok {
		f.mu.RUnlock()
		return Attr{}, syscall.ENOENT
	}
	isDir := n.isDir
	objPath := n.path
	nextPerm := n.perm
	if opts.Mode != nil {
		nextPerm = (*opts.Mode) & 0o7777
	}
	nextMtime := n.mtime
	if opts.Mtime != nil {
		nextMtime = opts.Mtime.UTC()
	}
	baseMeta := cloneMeta(n.userMeta)
	f.mu.RUnlock()

	patch := map[string]string{
		metaKeyVFSMode:  formatPermMeta(nextPerm),
		metaKeyVFSMtime: strconv.FormatInt(nextMtime.UnixNano(), 10),
	}

	if isDir {
		markerKey := rootMarkerKey
		if objPath != "" {
			markerKey = objPath + dirMarkerSuffix
		}
		if _, err := f.eng.UpdateObjectAttrs(f.bucket, markerKey, patch, &nextMtime); errors.Is(err, metadata.ErrObjectNotFound) {
			um := buildVFSUserMeta(baseMeta, nextPerm, nextMtime)
			if _, perr := f.eng.PutObjectWithOptions(ctx, f.bucket, markerKey, engine.PutOptions{
				ContentType: "application/x-directory",
				UserMeta:    um,
			}, bytes.NewReader(nil)); perr != nil {
				return Attr{}, syscall.EIO
			}
		} else if err != nil {
			return Attr{}, syscall.EIO
		}
	} else {
		if _, err := f.eng.UpdateObjectAttrs(f.bucket, objPath, patch, &nextMtime); err != nil && !errors.Is(err, metadata.ErrObjectNotFound) {
			return Attr{}, syscall.EIO
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	cur, exists := f.byIno[ino]
	if !exists {
		return Attr{}, syscall.ENOENT
	}
	cur.perm = nextPerm
	cur.mtime = nextMtime
	cur.userMeta = buildVFSUserMeta(cur.userMeta, nextPerm, nextMtime)
	return f.attrForNode(cur), nil
}

// Truncate resizes an existing file to newSize using disk-backed sparse staging (skipping downloads when newSize == 0).
func (f *FS) Truncate(ctx context.Context, ino uint64, newSize uint64) (Attr, error) {
	if f.readOnly {
		return Attr{}, syscall.EROFS
	}
	if newSize > 1<<50 {
		return Attr{}, syscall.EFBIG
	}

	f.mu.RLock()
	n, ok := f.byIno[ino]
	if !ok || n.isDir {
		f.mu.RUnlock()
		return Attr{}, syscall.ENOENT
	}
	objPath := n.path
	nodePerm := n.perm
	nodeMeta := cloneMeta(n.userMeta)
	activeStage := f.stages[ino]
	f.mu.RUnlock()

	if activeStage != nil && !activeStage.unlinked.Load() {
		activeStage.mu.Lock()
		if activeStage.file != nil {
			if err := activeStage.file.Truncate(int64(newSize)); err != nil {
				activeStage.mu.Unlock()
				return Attr{}, syscall.EIO
			}
			activeStage.size = int64(newSize)
			activeStage.dirty.Store(true)
		}
		activeStage.mu.Unlock()

		if err := f.flushStage(ctx, activeStage); err != nil {
			return Attr{}, err
		}
		f.mu.RLock()
		defer f.mu.RUnlock()
		if cur, exists := f.byIno[ino]; exists {
			return f.attrForNode(cur), nil
		}
		return Attr{}, syscall.ENOENT
	}

	sf, err := f.newStagingFile()
	if err != nil {
		return Attr{}, syscall.EIO
	}
	sfName := sf.Name()
	defer func() {
		_ = sf.Close()
		_ = os.Remove(sfName)
	}()

	if newSize > 0 {
		if _, err := f.eng.GetObject(ctx, f.bucket, objPath, sf); err != nil {
			return Attr{}, syscall.EIO
		}
	}
	if err := sf.Truncate(int64(newSize)); err != nil {
		return Attr{}, syscall.EIO
	}
	now := time.Now().UTC()
	um := buildVFSUserMeta(nodeMeta, nodePerm, now)
	sr := io.NewSectionReader(sf, 0, int64(newSize))
	meta, err := f.eng.PutObjectWithOptions(ctx, f.bucket, objPath, engine.PutOptions{
		ContentType: "application/octet-stream",
		UserMeta:    um,
	}, sr)
	if err != nil {
		if errors.Is(err, engine.ErrStorageQuotaExceeded) {
			return Attr{}, syscall.ENOSPC
		}
		return Attr{}, syscall.EIO
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, exists := f.byIno[ino]; exists {
		cur.size = uint64(meta.Size)
		cur.mtime = now
		cur.userMeta = um
		f.invalidateStatFSCache()
		return f.attrForNode(cur), nil
	}
	return Attr{}, syscall.ENOENT
}

func (f *FS) flushStage(ctx context.Context, st *inodeStage) error {
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.unlinked.Load() || !st.dirty.Load() || st.file == nil {
		return nil
	}

	f.mu.RLock()
	n, exists := f.byIno[st.ino]
	if !exists {
		f.mu.RUnlock()
		return nil
	}
	objPath := n.path
	nodePerm := n.perm
	nodeMeta := cloneMeta(n.userMeta)
	f.mu.RUnlock()

	now := time.Now().UTC()
	um := buildVFSUserMeta(nodeMeta, nodePerm, now)
	sr := io.NewSectionReader(st.file, 0, st.size)
	meta, err := f.eng.PutObjectWithOptions(ctx, f.bucket, objPath, engine.PutOptions{
		ContentType: "application/octet-stream",
		UserMeta:    um,
	}, sr)
	if err != nil {
		if errors.Is(err, engine.ErrStorageQuotaExceeded) {
			return syscall.ENOSPC
		}
		return syscall.EIO
	}

	st.dirty.Store(false)
	f.mu.Lock()
	if cur, ok := f.byIno[st.ino]; ok {
		cur.size = uint64(meta.Size)
		cur.mtime = now
		cur.userMeta = um
	}
	f.invalidateStatFSCache()
	f.mu.Unlock()
	return nil
}

// Flush streams dirty staging file contents to the storage engine while preserving POSIX mode metadata.
func (f *FS) Flush(ctx context.Context, fh uint64) error {
	f.mu.RLock()
	h, ok := f.handles[fh]
	var st *inodeStage
	if ok && !h.readOnly {
		st = h.stage
	}
	f.mu.RUnlock()
	if !ok {
		return syscall.EBADF
	}
	return f.flushStage(ctx, st)
}

// Fsync syncs the staging FD to disk and commits dirty data durably to the storage engine.
func (f *FS) Fsync(ctx context.Context, fh uint64, _ bool) error {
	f.mu.RLock()
	h, ok := f.handles[fh]
	var st *inodeStage
	if ok && !h.readOnly {
		st = h.stage
	}
	f.mu.RUnlock()
	if !ok {
		return syscall.EBADF
	}
	if st == nil {
		return nil
	}
	st.mu.Lock()
	if st.file != nil && !st.unlinked.Load() {
		if err := st.file.Sync(); err != nil {
			st.mu.Unlock()
			return syscall.EIO
		}
	}
	st.mu.Unlock()
	return f.flushStage(ctx, st)
}

// FsyncDir flushes any dirty open files residing immediately inside dirIno.
func (f *FS) FsyncDir(ctx context.Context, dirIno uint64) error {
	f.mu.RLock()
	dir, ok := f.byIno[dirIno]
	if !ok || !dir.isDir {
		f.mu.RUnlock()
		return syscall.ENOENT
	}
	dirPath := dir.path
	seen := make(map[*inodeStage]struct{})
	var stages []*inodeStage
	for _, h := range f.handles {
		if !h.readOnly && h.stage != nil && !h.isUnlinked() && h.isDirty() {
			p := path.Dir(h.path)
			if p == "." {
				p = ""
			}
			if p == dirPath {
				if _, dup := seen[h.stage]; !dup {
					seen[h.stage] = struct{}{}
					stages = append(stages, h.stage)
				}
			}
		}
	}
	f.mu.RUnlock()

	for _, st := range stages {
		if err := f.flushStage(ctx, st); err != nil {
			return err
		}
	}
	return nil
}

// Release flushes any dirty data (unless unlinked), decrements the shared inodeStage refcount,
// and closes/removes the staging file once the last writable descriptor closes.
func (f *FS) Release(ctx context.Context, fh uint64) error {
	err := f.Flush(ctx, fh)

	var closeStage *inodeStage
	f.mu.Lock()
	h, ok := f.handles[fh]
	delete(f.handles, fh)
	if ok && h.stage != nil {
		h.stage.refs--
		if h.stage.refs <= 0 {
			if f.stages[h.stage.ino] == h.stage {
				delete(f.stages, h.stage.ino)
			}
			closeStage = h.stage
		}
	}
	f.mu.Unlock()

	if closeStage != nil {
		closeStage.mu.Lock()
		if closeStage.file != nil {
			_ = closeStage.file.Close()
			closeStage.file = nil
		}
		if closeStage.filePath != "" {
			_ = os.Remove(closeStage.filePath)
			closeStage.filePath = ""
		}
		closeStage.mu.Unlock()
	}
	return err
}

// Unlink deletes a file and marks any open stage unlinked so Release never resurrects it.
func (f *FS) Unlink(ctx context.Context, parentIno uint64, name string) error {
	if f.readOnly {
		return syscall.EROFS
	}
	if err := validateName(name); err != nil {
		return err
	}
	f.mu.Lock()
	parent, ok := f.byIno[parentIno]
	if !ok || !parent.isDir {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	childPath := joinPath(parent.path, name)
	child, ok := f.byPath[childPath]
	if !ok {
		child, ok = f.resolveRemotePathLocked(childPath)
	}
	if !ok {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	if child.isDir {
		f.mu.Unlock()
		return syscall.EISDIR
	}
	childIno := child.ino
	deadStage := f.stages[childIno]
	delete(f.stages, childIno)
	f.mu.Unlock()

	if deadStage != nil {
		deadStage.mu.Lock()
		deadStage.unlinked.Store(true)
		deadStage.dirty.Store(false)
		deadStage.mu.Unlock()
	}

	if err := f.eng.DeleteObject(ctx, f.bucket, childPath); err != nil && !errors.Is(err, metadata.ErrObjectNotFound) {
		return syscall.EIO
	}

	f.mu.Lock()
	delete(f.byPath, childPath)
	delete(f.byIno, childIno)
	f.invalidateStatFSCache()
	f.mu.Unlock()
	return nil
}

func (f *FS) isDirEmptyLocked(dirPath string) bool {
	prefix := dirPath + "/"
	for _, h := range f.handles {
		if !h.isUnlinked() && strings.HasPrefix(h.path, prefix) {
			return false
		}
	}
	for p := range f.byPath {
		if strings.HasPrefix(p, prefix) {
			return false
		}
	}
	if page, err := f.eng.ListObjectsPage(f.bucket, prefix, "", "", 4); err == nil {
		for _, o := range page.Objects {
			if o.Key == dirPath+dirMarkerSuffix || o.Key == dirPath+keepMarkerSuffix {
				continue
			}
			return false
		}
	}
	return true
}

// Rmdir removes an empty directory (verifying emptiness against both open handles and SQLite).
func (f *FS) Rmdir(ctx context.Context, parentIno uint64, name string) error {
	if f.readOnly {
		return syscall.EROFS
	}
	if err := validateName(name); err != nil {
		return err
	}
	f.mu.Lock()
	parent, ok := f.byIno[parentIno]
	if !ok || !parent.isDir {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	dirPath := joinPath(parent.path, name)
	dirNode, ok := f.byPath[dirPath]
	if !ok {
		dirNode, ok = f.resolveRemotePathLocked(dirPath)
	}
	if !ok {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	if !dirNode.isDir {
		f.mu.Unlock()
		return syscall.ENOTDIR
	}
	if !f.isDirEmptyLocked(dirPath) {
		f.mu.Unlock()
		return syscall.ENOTEMPTY
	}
	f.mu.Unlock()

	_ = f.eng.DeleteObject(ctx, f.bucket, dirPath+dirMarkerSuffix)
	_ = f.eng.DeleteObject(ctx, f.bucket, dirPath+keepMarkerSuffix)

	f.mu.Lock()
	delete(f.byPath, dirPath)
	delete(f.byIno, dirNode.ino)
	f.mu.Unlock()
	return nil
}

func (f *FS) streamCopyObject(ctx context.Context, oldKey, newKey string, srcMeta metadata.ObjectMeta) (metadata.ObjectMeta, error) {
	pr, pw := io.Pipe()
	go func() {
		_, gErr := f.eng.GetObject(ctx, f.bucket, oldKey, pw)
		_ = pw.CloseWithError(gErr)
	}()
	newMeta, err := f.eng.PutObjectWithOptions(ctx, f.bucket, newKey, engine.PutOptions{
		ContentType: srcMeta.ContentType,
		UserMeta:    srcMeta.UserMeta,
	}, pr)
	_ = pr.CloseWithError(err)
	return newMeta, err
}

// Rename atomically moves files OR entire directory subtrees within the bucket, preserving inodes,
// open file handles, and POSIX permissions/timestamps.
func (f *FS) Rename(ctx context.Context, oldParentIno uint64, oldName string, newParentIno uint64, newName string) error {
	if f.readOnly {
		return syscall.EROFS
	}
	if err := validateName(oldName); err != nil {
		return err
	}
	if err := validateName(newName); err != nil {
		return err
	}

	f.mu.Lock()
	oldParent, ok1 := f.byIno[oldParentIno]
	newParent, ok2 := f.byIno[newParentIno]
	if !ok1 || !ok2 || !oldParent.isDir || !newParent.isDir {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	oldPath := joinPath(oldParent.path, oldName)
	newPath := joinPath(newParent.path, newName)
	if oldPath == newPath {
		f.mu.Unlock()
		return nil
	}
	if strings.HasPrefix(newPath, oldPath+"/") {
		f.mu.Unlock()
		return syscall.EINVAL
	}
	src, ok := f.byPath[oldPath]
	if !ok {
		src, ok = f.resolveRemotePathLocked(oldPath)
	}
	if !ok {
		f.mu.Unlock()
		return syscall.ENOENT
	}
	dst, dstExists := f.byPath[newPath]
	if !dstExists {
		dst, dstExists = f.resolveRemotePathLocked(newPath)
	}
	if src.isDir {
		if dstExists {
			if !dst.isDir {
				f.mu.Unlock()
				return syscall.ENOTDIR
			}
			if !f.isDirEmptyLocked(newPath) {
				f.mu.Unlock()
				return syscall.ENOTEMPTY
			}
		}
		var dirtyFHs []uint64
		oldPrefix := oldPath + "/"
		for fh, h := range f.handles {
			if !h.readOnly && !h.isUnlinked() && strings.HasPrefix(h.path, oldPrefix) {
				dirtyFHs = append(dirtyFHs, fh)
			}
		}
		srcPerm := src.perm
		srcMtime := src.mtime
		srcMeta := cloneMeta(src.userMeta)
		f.mu.Unlock()

		for _, fh := range dirtyFHs {
			if err := f.Flush(ctx, fh); err != nil {
				return err
			}
		}
		return f.renameDirectory(ctx, oldPath, newPath, src.ino, srcPerm, srcMtime, srcMeta, dstExists)
	}

	// Regular file rename
	if dstExists && dst.isDir {
		f.mu.Unlock()
		return syscall.EISDIR
	}
	srcIno := src.ino
	var dirtyFHs []uint64
	for fh, h := range f.handles {
		if h.ino == srcIno && !h.readOnly && !h.isUnlinked() {
			dirtyFHs = append(dirtyFHs, fh)
		}
	}
	f.mu.Unlock()

	for _, fh := range dirtyFHs {
		if err := f.Flush(ctx, fh); err != nil {
			return err
		}
	}

	srcMeta, err := f.eng.HeadObject(f.bucket, oldPath)
	if err != nil {
		return syscall.ENOENT
	}
	newMeta, err := f.streamCopyObject(ctx, oldPath, newPath, srcMeta)
	if err != nil {
		if errors.Is(err, engine.ErrStorageQuotaExceeded) {
			return syscall.ENOSPC
		}
		return syscall.EIO
	}
	_ = f.eng.DeleteObject(ctx, f.bucket, oldPath)

	var overwrittenStage *inodeStage
	f.mu.Lock()
	if curDst, exists := f.byPath[newPath]; exists && curDst.ino != srcIno {
		overwrittenStage = f.stages[curDst.ino]
		delete(f.stages, curDst.ino)
		delete(f.byIno, curDst.ino)
	}
	delete(f.byPath, oldPath)
	src.path = newPath
	src.size = uint64(newMeta.Size)
	perm, mt := parseMetaAttrs(newMeta.UserMeta, newMeta.LastModified, false)
	src.perm = perm
	src.mtime = mt
	src.userMeta = cloneMeta(newMeta.UserMeta)
	f.byPath[newPath] = src
	for _, h := range f.handles {
		if h.ino == srcIno {
			h.path = newPath
		}
	}
	f.invalidateStatFSCache()
	f.mu.Unlock()

	if overwrittenStage != nil {
		overwrittenStage.mu.Lock()
		overwrittenStage.unlinked.Store(true)
		overwrittenStage.dirty.Store(false)
		overwrittenStage.mu.Unlock()
	}
	return nil
}

func (f *FS) renameDirectory(ctx context.Context, oldPath, newPath string, srcIno uint64, srcPerm uint32, srcMtime time.Time, srcUserMeta map[string]string, hadEmptyDst bool) error {
	oldPrefix := oldPath + "/"
	objs, err := f.eng.ListObjects(f.bucket, oldPrefix)
	if err != nil {
		return syscall.EIO
	}

	createdKeys := make([]string, 0, len(objs)+1)
	rollback := func() {
		for _, k := range createdKeys {
			_ = f.eng.DeleteObject(context.Background(), f.bucket, k)
		}
	}

	hasDirMarker := false
	for _, o := range objs {
		if o.Key == oldPath+dirMarkerSuffix {
			hasDirMarker = true
		}
		dstKey := newPath + strings.TrimPrefix(o.Key, oldPath)
		if _, cerr := f.streamCopyObject(ctx, o.Key, dstKey, o); cerr != nil {
			rollback()
			if errors.Is(cerr, engine.ErrStorageQuotaExceeded) {
				return syscall.ENOSPC
			}
			return syscall.EIO
		}
		createdKeys = append(createdKeys, dstKey)
	}

	if !hasDirMarker {
		um := buildVFSUserMeta(srcUserMeta, srcPerm, srcMtime)
		markerKey := newPath + dirMarkerSuffix
		if _, cerr := f.eng.PutObjectWithOptions(ctx, f.bucket, markerKey, engine.PutOptions{
			ContentType: "application/x-directory",
			UserMeta:    um,
		}, bytes.NewReader(nil)); cerr != nil {
			rollback()
			if errors.Is(cerr, engine.ErrStorageQuotaExceeded) {
				return syscall.ENOSPC
			}
			return syscall.EIO
		}
		createdKeys = append(createdKeys, markerKey)
	}

	if hadEmptyDst {
		_ = f.eng.DeleteObject(ctx, f.bucket, newPath+keepMarkerSuffix)
	}
	for _, o := range objs {
		_ = f.eng.DeleteObject(ctx, f.bucket, o.Key)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if dst, exists := f.byPath[newPath]; exists && dst.ino != srcIno {
		delete(f.byIno, dst.ino)
		delete(f.byPath, newPath)
	}

	var moved []*node
	for p, n := range f.byPath {
		if p == oldPath || strings.HasPrefix(p, oldPrefix) {
			moved = append(moved, n)
			delete(f.byPath, p)
		}
	}
	for _, n := range moved {
		if n.path == oldPath {
			n.path = newPath
		} else {
			n.path = newPath + strings.TrimPrefix(n.path, oldPath)
		}
		f.byPath[n.path] = n
	}
	for _, h := range f.handles {
		if strings.HasPrefix(h.path, oldPrefix) {
			h.path = newPath + strings.TrimPrefix(h.path, oldPath)
		}
	}
	f.invalidateStatFSCache()
	return nil
}

func (f *FS) invalidateStatFSCache() {
	f.statMu.Lock()
	f.statExpires = time.Time{}
	f.statMu.Unlock()
}

// StatFS reports virtual filesystem capacity with short TTL caching to avoid expensive per-df queries.
func (f *FS) StatFS() StatFSInfo {
	f.statMu.Lock()
	if now := time.Now(); now.Before(f.statExpires) {
		st := f.cachedStat
		f.statMu.Unlock()
		return st
	}
	f.statMu.Unlock()

	st := f.computeStatFS()

	f.statMu.Lock()
	f.cachedStat = st
	f.statExpires = time.Now().Add(statFSCacheTTL)
	f.statMu.Unlock()
	return st
}

func (f *FS) computeStatFS() StatFSInfo {
	if f.capBytes == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		total, used, ok := f.eng.StorageQuota(ctx)
		cancel()
		if ok {
			free := uint64(0)
			if used < total {
				free = total - used
			}
			return StatFSInfo{
				TotalBytes: total,
				FreeBytes:  free,
				BlockSize:  4096,
			}
		}
	}

	capBytes := f.capBytes
	if capBytes == 0 {
		capBytes = 1 << 40 // 1 TiB fallback for non-quota backends (e.g. memory)
	}
	var used uint64
	if meta := f.eng.Meta(); meta != nil {
		if sum, ok := meta.AllBucketSummaries()[f.bucket]; ok && sum.TotalBytes > 0 {
			used = uint64(sum.TotalBytes)
		}
	}
	free := uint64(0)
	if used < capBytes {
		free = capBytes - used
	}
	return StatFSInfo{
		TotalBytes: capBytes,
		FreeBytes:  free,
		BlockSize:  4096,
	}
}
