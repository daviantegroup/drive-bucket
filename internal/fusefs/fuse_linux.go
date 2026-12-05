//go:build linux

package fusefs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/vfs"
)

// Linux kernel FUSE v7 protocol opcodes & flags (uapi/linux/fuse.h).
const (
	fuseLookup     = 1
	fuseForget     = 2
	fuseGetAttr    = 3
	fuseSetAttr    = 4
	fuseMkdir      = 9
	fuseUnlink     = 10
	fuseRmdir      = 11
	fuseRename     = 12
	fuseOpen       = 14
	fuseRead       = 15
	fuseWrite      = 16
	fuseStatFS     = 17
	fuseRelease    = 18
	fuseFsync      = 20
	fuseFlush      = 25
	fuseInit       = 26
	fuseOpenDir    = 27
	fuseReadDir    = 28
	fuseReleaseDir = 29
	fuseFsyncDir   = 30
	fuseCreate     = 35
	fuseDestroy    = 38

	fuseKernelVersion      = 7
	fuseKernelMinorVersion = 8
	fuseCompatWriteInSize  = 24
	fuseModernWriteInSize  = 40
	fuseMaxWrite           = 128 * 1024
	fuseMaxWorkers         = 16
	fuseInHeaderSize       = 40
	fuseOutHeaderSize      = 16

	// FUSE_INIT capability flags (supported in FUSE 7.8+)
	fuseInitAsyncRead    uint32 = 1 << 0
	fuseInitAtomicOTrunc uint32 = 1 << 3
	fuseInitBigWrites    uint32 = 1 << 5

	// FUSE_SETATTR valid bitmask (struct fuse_setattr_in)
	fattrMode     uint32 = 1 << 0
	fattrSize     uint32 = 1 << 3
	fattrMtime    uint32 = 1 << 5
	fattrMtimeNow uint32 = 1 << 8
)

type fuseInHeader struct {
	Len     uint32
	Opcode  uint32
	Unique  uint64
	NodeID  uint64
	UID     uint32
	GID     uint32
	PID     uint32
	Padding uint32
}

type fuseOutHeader struct {
	Len    uint32
	Error  int32
	Unique uint64
}

type fuseAttr struct {
	Ino       uint64
	Size      uint64
	Blocks    uint64
	Atime     uint64
	Mtime     uint64
	Ctime     uint64
	AtimeNsec uint32
	MtimeNsec uint32
	CtimeNsec uint32
	Mode      uint32
	Nlink     uint32
	UID       uint32
	GID       uint32
	Rdev      uint32
}

type fuseEntryOut struct {
	NodeID         uint64
	Generation     uint64
	EntryValid     uint64
	AttrValid      uint64
	EntryValidNsec uint32
	AttrValidNsec  uint32
	Attr           fuseAttr
}

type fuseAttrOut struct {
	AttrValid     uint64
	AttrValidNsec uint32
	Dummy         uint32
	Attr          fuseAttr
}

type fuseInitIn struct {
	Major        uint32
	Minor        uint32
	MaxReadahead uint32
	Flags        uint32
}

type fuseInitOut struct {
	Major        uint32
	Minor        uint32
	MaxReadahead uint32
	Flags        uint32
	Unused       uint32
	MaxWrite     uint32
}

type fuseOpenOut struct {
	FH        uint64
	OpenFlags uint32
	Padding   uint32
}

type fuseCreateOut struct {
	Entry fuseEntryOut
	Open  fuseOpenOut
}

type fuseWriteOut struct {
	Size    uint32
	Padding uint32
}

type fuseKstatfs struct {
	Blocks  uint64
	Bfree   uint64
	Bavail  uint64
	Files   uint64
	Ffree   uint64
	Bsize   uint32
	Namelen uint32
	Frsize  uint32
	Padding uint32
	Spare   [6]uint32
}

type dirSnapshot struct {
	nodeID  uint64
	entries []vfs.DirEntry
}

type linuxHandle struct {
	mountPoint string
	fd         int
	commFD     int // kept open so fusermount3 auto_unmount triggers only on unmount / process exit
	fs         *vfs.FS
	logger     *slog.Logger
	uid        uint32
	gid        uint32
	protoMinor atomic.Uint32
	writeMu    sync.Mutex
	dirMu      sync.Mutex
	nextDirFH  uint64
	dirSnaps   map[uint64]*dirSnapshot
	done       chan struct{}
	unmountMu  sync.Mutex
	unmounted  bool
}

func isStaleMountErr(err error) bool {
	return errors.Is(err, syscall.ENOTCONN) || errors.Is(err, syscall.EIO)
}

func probeMountBroken(mountPoint string) bool {
	if _, err := os.Stat(mountPoint); isStaleMountErr(err) {
		return true
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(mountPoint, &st); isStaleMountErr(err) {
		return true
	}
	d, err := os.Open(mountPoint)
	if isStaleMountErr(err) {
		return true
	}
	if d != nil {
		_, rerr := d.Readdirnames(1)
		_ = d.Close()
		if isStaleMountErr(rerr) {
			return true
		}
	}
	return false
}

func cleanupStaleMountPlatform(mountPoint string) {
	if mountPoint == "" {
		return
	}
	// Loop up to 4 times in case multiple dead FUSE superblocks were stacked on mountPoint.
	for i := 0; i < 4; i++ {
		if !probeMountBroken(mountPoint) {
			return
		}
		_ = exec.Command("fusermount3", "-uz", mountPoint).Run()
		_ = syscall.Unmount(mountPoint, syscall.MNT_DETACH)
	}
}

func mountPlatform(ctx context.Context, fs *vfs.FS, opts Options) (Handle, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	cleanupStaleMountPlatform(opts.MountPoint)
	if err := os.MkdirAll(opts.MountPoint, 0o755); err != nil {
		return nil, fmt.Errorf("fusefs: mkdir %q: %w", opts.MountPoint, err)
	}

	fd, commFD, err := openFuseViaFusermount3(opts)
	if err != nil {
		return nil, err
	}

	h := &linuxHandle{
		mountPoint: opts.MountPoint,
		fd:         fd,
		commFD:     commFD,
		fs:         fs,
		logger:     opts.Logger,
		uid:        uint32(os.Getuid()),
		gid:        uint32(os.Getgid()),
		nextDirFH:  1,
		dirSnaps:   make(map[uint64]*dirSnapshot),
		done:       make(chan struct{}),
	}
	h.protoMinor.Store(fuseKernelMinorVersion)

	go h.serveLoop(ctx)
	go func() {
		<-ctx.Done()
		_ = h.Unmount()
	}()

	return h, nil
}

func openFuseViaFusermount3(opts Options) (fuseFD int, commFD int, err error) {
	baseOpts := []string{"fsname=drive-bucket", "subtype=drive-bucket", "default_permissions"}
	if opts.AllowOther {
		baseOpts = append(baseOpts, "allow_other")
	}
	if opts.ReadOnly {
		baseOpts = append(baseOpts, "ro")
	}

	// Prefer auto_unmount so abnormal process exit (e.g. SIGKILL) cleans up the mount automatically;
	// fusermount3 stays alive polling _FUSE_COMMFD until commFD closes, so we use cmd.Start() + Recvmsg.
	withAuto := append(append([]string(nil), baseOpts...), "auto_unmount")
	fd, cfd, err := execFusermount3(opts.MountPoint, withAuto)
	if err == nil {
		return fd, cfd, nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "not connected") {
		cleanupStaleMountPlatform(opts.MountPoint)
		_ = os.MkdirAll(opts.MountPoint, 0o755)
		if fd2, cfd2, err2 := execFusermount3(opts.MountPoint, withAuto); err2 == nil {
			return fd2, cfd2, nil
		}
	}
	return execFusermount3(opts.MountPoint, baseOpts)
}

func execFusermount3(mountPoint string, mountOpts []string) (fuseFD int, commFD int, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("fusefs: socketpair: %w", err)
	}
	parentFD, childFD := fds[0], fds[1]
	childFile := os.NewFile(uintptr(childFD), "fuse-comm")

	var stderr bytes.Buffer
	cmd := exec.Command("fusermount3", "-o", strings.Join(mountOpts, ","), "--", mountPoint)
	cmd.Env = append(os.Environ(), "_FUSE_COMMFD=3")
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		_ = syscall.Close(parentFD)
		return -1, -1, fmt.Errorf("fusefs: start fusermount3: %w", err)
	}
	// Close our copy of childFD immediately so parentFD sees EOF if fusermount3 exits with an error.
	_ = childFile.Close()

	buf := make([]byte, 32)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, recvErr := syscall.Recvmsg(parentFD, buf, oob, 0)
	if recvErr != nil || (n == 0 && oobn == 0) {
		waitErr := cmd.Wait()
		_ = syscall.Close(parentFD)
		msg := strings.TrimSpace(stderr.String())
		if waitErr != nil {
			return -1, -1, fmt.Errorf("fusefs: fusermount3 failed: %w: %s", waitErr, msg)
		}
		if recvErr != nil {
			return -1, -1, fmt.Errorf("fusefs: recvmsg /dev/fuse fd: %w (%s)", recvErr, msg)
		}
		return -1, -1, fmt.Errorf("fusefs: fusermount3 closed comm socket without sending fd (%s)", msg)
	}

	// Reap fusermount3 asynchronously (it exits immediately without auto_unmount, or on unmount with auto_unmount).
	go func() { _ = cmd.Wait() }()

	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		_ = syscall.Close(parentFD)
		return -1, -1, fmt.Errorf("fusefs: parse SCM_RIGHTS: %w", err)
	}
	receivedFDs, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil || len(receivedFDs) == 0 {
		_ = syscall.Close(parentFD)
		return -1, -1, fmt.Errorf("fusefs: extract /dev/fuse fd: %w", err)
	}
	return receivedFDs[0], parentFD, nil
}

func (h *linuxHandle) MountPoint() string   { return h.mountPoint }
func (h *linuxHandle) Done() <-chan struct{} { return h.done }

func (h *linuxHandle) Unmount() error {
	h.unmountMu.Lock()
	defer h.unmountMu.Unlock()
	if h.unmounted {
		return nil
	}
	h.unmounted = true
	if h.commFD >= 0 {
		_ = syscall.Close(h.commFD)
		h.commFD = -1
	}
	_ = exec.Command("fusermount3", "-uz", h.mountPoint).Run()
	_ = syscall.Close(h.fd)
	return nil
}

func (h *linuxHandle) serveLoop(ctx context.Context) {
	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		h.fs.Close()
		close(h.done)
	}()

	sem := make(chan struct{}, fuseMaxWorkers)
	buf := make([]byte, fuseMaxWrite+4096)

	for {
		n, err := syscall.Read(h.fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EBADF) {
				return
			}
			h.logger.Error("fusefs read error", "mount", h.mountPoint, "err", err)
			return
		}
		if n < fuseInHeaderSize {
			continue
		}
		var hdr fuseInHeader
		_ = binary.Read(bytes.NewReader(buf[:fuseInHeaderSize]), binary.LittleEndian, &hdr)
		if hdr.Opcode == fuseForget {
			continue
		}
		payload := append([]byte(nil), buf[fuseInHeaderSize:n]...)

		// Complete protocol handshake and teardown synchronously before/after concurrent I/O.
		if hdr.Opcode == fuseInit || hdr.Opcode == fuseDestroy {
			h.dispatch(ctx, hdr, payload)
			continue
		}

		sem <- struct{}{}
		wg.Add(1)
		go func(reqHdr fuseInHeader, reqBody []byte) {
			defer func() {
				<-sem
				wg.Done()
			}()
			h.dispatch(ctx, reqHdr, reqBody)
		}(hdr, payload)
	}
}

func (h *linuxHandle) toFuseAttr(a vfs.Attr) fuseAttr {
	sec := uint64(a.Mtime.Unix())
	nsec := uint32(a.Mtime.Nanosecond())
	return fuseAttr{
		Ino:       a.Ino,
		Size:      a.Size,
		Blocks:    (a.Size + 511) / 512,
		Atime:     sec,
		Mtime:     sec,
		Ctime:     sec,
		AtimeNsec: nsec,
		MtimeNsec: nsec,
		CtimeNsec: nsec,
		Mode:      a.Mode,
		Nlink:     a.Nlink,
		UID:       h.uid,
		GID:       h.gid,
	}
}

func (h *linuxHandle) writeReply(unique uint64, errno syscall.Errno, body []byte) {
	var out bytes.Buffer
	out.Grow(fuseOutHeaderSize + len(body))
	hdr := fuseOutHeader{
		Len:    uint32(fuseOutHeaderSize + len(body)),
		Error:  -int32(errno),
		Unique: unique,
	}
	_ = binary.Write(&out, binary.LittleEndian, hdr)
	if len(body) > 0 {
		out.Write(body)
	}
	raw := out.Bytes()
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	for len(raw) > 0 {
		n, err := syscall.Write(h.fd, raw)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		raw = raw[n:]
	}
}

func (h *linuxHandle) replyStruct(unique uint64, v any) {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, v)
	h.writeReply(unique, 0, b.Bytes())
}

func toErrno(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return syscall.EIO
}

func extractCString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func (h *linuxHandle) snapshotDirEntries(nodeID uint64) ([]vfs.DirEntry, error) {
	entries, err := h.fs.ReadDir(nodeID)
	if err != nil {
		return nil, err
	}
	parentIno, err := h.fs.ParentIno(nodeID)
	if err != nil {
		parentIno = vfs.RootIno
	}
	all := make([]vfs.DirEntry, 0, len(entries)+2)
	all = append(all,
		vfs.DirEntry{Name: ".", Ino: nodeID, IsDir: true},
		vfs.DirEntry{Name: "..", Ino: parentIno, IsDir: true},
	)
	all = append(all, entries...)
	return all, nil
}

func (h *linuxHandle) dispatch(ctx context.Context, hdr fuseInHeader, body []byte) {
	switch hdr.Opcode {
	case fuseInit:
		var in fuseInitIn
		_ = binary.Read(bytes.NewReader(body), binary.LittleEndian, &in)
		negMinor := uint32(fuseKernelMinorVersion)
		if in.Minor < negMinor {
			negMinor = in.Minor
		}
		h.protoMinor.Store(negMinor)
		negFlags := in.Flags & (fuseInitAsyncRead | fuseInitAtomicOTrunc | fuseInitBigWrites)
		h.replyStruct(hdr.Unique, fuseInitOut{
			Major:        fuseKernelVersion,
			Minor:        negMinor,
			MaxReadahead: in.MaxReadahead,
			Flags:        negFlags,
			MaxWrite:     fuseMaxWrite,
		})

	case fuseForget:
		return

	case fuseDestroy:
		h.writeReply(hdr.Unique, 0, nil)

	case fuseGetAttr:
		attr, err := h.fs.GetAttr(hdr.NodeID)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 1, Attr: h.toFuseAttr(attr)})

	case fuseLookup:
		name := extractCString(body)
		attr, err := h.fs.Lookup(hdr.NodeID, name)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseEntryOut{
			NodeID:     attr.Ino,
			Generation: 1,
			EntryValid: 1,
			AttrValid:  1,
			Attr:       h.toFuseAttr(attr),
		})

	case fuseSetAttr:
		if len(body) < 24 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		valid := binary.LittleEndian.Uint32(body[0:4])
		var opts vfs.SetAttrOpts
		if valid&fattrSize != 0 {
			sz := binary.LittleEndian.Uint64(body[16:24])
			opts.Size = &sz
		}
		if valid&fattrMode != 0 && len(body) >= 72 {
			mode := binary.LittleEndian.Uint32(body[68:72])
			opts.Mode = &mode
		}
		if valid&fattrMtimeNow != 0 {
			now := time.Now().UTC()
			opts.Mtime = &now
		} else if valid&fattrMtime != 0 && len(body) >= 64 {
			mtSec := int64(binary.LittleEndian.Uint64(body[40:48]))
			mtNsec := int64(binary.LittleEndian.Uint32(body[60:64]))
			mt := time.Unix(mtSec, mtNsec).UTC()
			opts.Mtime = &mt
		}
		attr, err := h.fs.SetAttr(ctx, hdr.NodeID, opts)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 1, Attr: h.toFuseAttr(attr)})

	case fuseMkdir:
		if len(body) < 8 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		mode := binary.LittleEndian.Uint32(body[0:4])
		name := extractCString(body[8:])
		attr, err := h.fs.MkdirMode(ctx, hdr.NodeID, name, mode)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseEntryOut{
			NodeID:     attr.Ino,
			Generation: 1,
			EntryValid: 1,
			AttrValid:  1,
			Attr:       h.toFuseAttr(attr),
		})

	case fuseCreate:
		if len(body) < 8 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		mode := binary.LittleEndian.Uint32(body[4:8])
		name := extractCString(body[8:])
		attr, fh, err := h.fs.CreateMode(ctx, hdr.NodeID, name, mode)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseCreateOut{
			Entry: fuseEntryOut{
				NodeID:     attr.Ino,
				Generation: 1,
				EntryValid: 1,
				AttrValid:  1,
				Attr:       h.toFuseAttr(attr),
			},
			Open: fuseOpenOut{FH: fh},
		})

	case fuseOpen:
		flags := uint32(0)
		if len(body) >= 4 {
			flags = binary.LittleEndian.Uint32(body[0:4])
		}
		writeMode := (flags & (syscall.O_WRONLY | syscall.O_RDWR)) != 0
		truncMode := (flags & syscall.O_TRUNC) != 0
		_, fh, err := h.fs.OpenFlags(ctx, hdr.NodeID, writeMode, truncMode)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseOpenOut{FH: fh})

	case fuseRead:
		if len(body) < 20 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		offset := int64(binary.LittleEndian.Uint64(body[8:16]))
		size := int(binary.LittleEndian.Uint32(body[16:20]))
		data, err := h.fs.Read(fh, offset, size)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.writeReply(hdr.Unique, 0, data)

	case fuseWrite:
		if len(body) < fuseCompatWriteInSize {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		offset := int64(binary.LittleEndian.Uint64(body[8:16]))
		size := int(binary.LittleEndian.Uint32(body[16:20]))
		hdrLen := fuseCompatWriteInSize
		if h.protoMinor.Load() >= 9 {
			hdrLen = fuseModernWriteInSize
		} else if rem := len(body) - size; rem == fuseModernWriteInSize || rem == fuseCompatWriteInSize {
			hdrLen = rem
		}
		if size < 0 || hdrLen > len(body) || hdrLen+size > len(body) {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		written, err := h.fs.Write(fh, offset, body[hdrLen:hdrLen+size])
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.replyStruct(hdr.Unique, fuseWriteOut{Size: uint32(written)})

	case fuseFsync:
		if len(body) < 12 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		fsyncFlags := binary.LittleEndian.Uint32(body[8:12])
		datasync := (fsyncFlags & 1) != 0
		h.writeReply(hdr.Unique, toErrno(h.fs.Fsync(ctx, fh, datasync)), nil)

	case fuseFsyncDir:
		h.writeReply(hdr.Unique, toErrno(h.fs.FsyncDir(ctx, hdr.NodeID)), nil)

	case fuseFlush:
		if len(body) < 8 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		h.writeReply(hdr.Unique, toErrno(h.fs.Flush(ctx, fh)), nil)

	case fuseRelease:
		if len(body) < 8 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		h.writeReply(hdr.Unique, toErrno(h.fs.Release(ctx, fh)), nil)

	case fuseOpenDir:
		all, err := h.snapshotDirEntries(hdr.NodeID)
		if err != nil {
			h.writeReply(hdr.Unique, toErrno(err), nil)
			return
		}
		h.dirMu.Lock()
		dirFH := h.nextDirFH
		h.nextDirFH++
		h.dirSnaps[dirFH] = &dirSnapshot{nodeID: hdr.NodeID, entries: all}
		h.dirMu.Unlock()
		h.replyStruct(hdr.Unique, fuseOpenOut{FH: dirFH})

	case fuseReleaseDir:
		if len(body) >= 8 {
			dirFH := binary.LittleEndian.Uint64(body[0:8])
			h.dirMu.Lock()
			delete(h.dirSnaps, dirFH)
			h.dirMu.Unlock()
		}
		h.writeReply(hdr.Unique, 0, nil)

	case fuseReadDir:
		if len(body) < 20 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		dirFH := binary.LittleEndian.Uint64(body[0:8])
		offset := int(binary.LittleEndian.Uint64(body[8:16]))
		maxSize := int(binary.LittleEndian.Uint32(body[16:20]))
		if offset < 0 || maxSize < 0 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}

		var all []vfs.DirEntry
		h.dirMu.Lock()
		snap, ok := h.dirSnaps[dirFH]
		if ok {
			all = snap.entries
		}
		h.dirMu.Unlock()

		if !ok || offset == 0 {
			fresh, err := h.snapshotDirEntries(hdr.NodeID)
			if err != nil {
				h.writeReply(hdr.Unique, toErrno(err), nil)
				return
			}
			all = fresh
			if ok {
				h.dirMu.Lock()
				if cur, exists := h.dirSnaps[dirFH]; exists {
					cur.entries = fresh
				}
				h.dirMu.Unlock()
			}
		}

		var out bytes.Buffer
		for i := offset; i < len(all); i++ {
			e := all[i]
			nameBytes := []byte(e.Name)
			recLen := (24 + len(nameBytes) + 7) &^ 7
			if out.Len()+recLen > maxSize {
				break
			}
			var dtype uint32 = syscall.DT_REG
			if e.IsDir {
				dtype = syscall.DT_DIR
			}
			_ = binary.Write(&out, binary.LittleEndian, e.Ino)
			_ = binary.Write(&out, binary.LittleEndian, uint64(i+1))
			_ = binary.Write(&out, binary.LittleEndian, uint32(len(nameBytes)))
			_ = binary.Write(&out, binary.LittleEndian, dtype)
			out.Write(nameBytes)
			for pad := recLen - (24 + len(nameBytes)); pad > 0; pad-- {
				out.WriteByte(0)
			}
		}
		h.writeReply(hdr.Unique, 0, out.Bytes())

	case fuseUnlink:
		h.writeReply(hdr.Unique, toErrno(h.fs.Unlink(ctx, hdr.NodeID, extractCString(body))), nil)

	case fuseRmdir:
		h.writeReply(hdr.Unique, toErrno(h.fs.Rmdir(ctx, hdr.NodeID, extractCString(body))), nil)

	case fuseRename:
		if len(body) < 8 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		newDir := binary.LittleEndian.Uint64(body[0:8])
		rest := body[8:]
		idx := bytes.IndexByte(rest, 0)
		if idx < 0 {
			h.writeReply(hdr.Unique, syscall.EINVAL, nil)
			return
		}
		oldName := string(rest[:idx])
		newName := extractCString(rest[idx+1:])
		h.writeReply(hdr.Unique, toErrno(h.fs.Rename(ctx, hdr.NodeID, oldName, newDir, newName)), nil)

	case fuseStatFS:
		st := h.fs.StatFS()
		blocks := st.TotalBytes / uint64(st.BlockSize)
		bfree := st.FreeBytes / uint64(st.BlockSize)
		h.replyStruct(hdr.Unique, fuseKstatfs{
			Blocks:  blocks,
			Bfree:   bfree,
			Bavail:  bfree,
			Files:   1 << 24,
			Ffree:   1 << 24,
			Bsize:   st.BlockSize,
			Namelen: 255,
			Frsize:  st.BlockSize,
		})

	default:
		h.writeReply(hdr.Unique, syscall.ENOSYS, nil)
	}
}
