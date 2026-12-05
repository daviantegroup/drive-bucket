package nbd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

const (
	nbdFlagReadOnly  uint16 = 1 << 1
	nbdRepServer     uint32 = 2
	nbdRepErrPolicy  uint32 = (1 << 31) | 2
	nbdRepErrInvalid uint32 = (1 << 31) | 3
	nbdRepErrUnknown uint32 = (1 << 31) | 6
	nbdErrEPERM      uint32 = 1
)

// AttachmentInfo reports live VM attachment state for a virtual drive.
type AttachmentInfo struct {
	DriveName   string    `json:"drive_name"`
	Attached    bool      `json:"attached"`
	ClientIP    string    `json:"client_ip,omitempty"`
	ClientCount int       `json:"client_count"`
	AttachedAt  time.Time `json:"attached_at,omitempty"`
}

type activeConn struct {
	id         uint64
	driveName  string
	clientIP   string
	attachedAt time.Time
	conn       net.Conn
	store      *BlockStore
	readOnly   atomic.Bool
}

// MultiServer serves all centrally managed VirtualDrives over a single NBD TCP listener,
// enforcing per-drive VM IP/CIDR allowlists and exclusive read-write attachment locks.
type MultiServer struct {
	eng    *engine.Engine
	logger *slog.Logger

	mu               sync.Mutex
	handshakeTimeout time.Duration
	nextConnID       uint64
	attachments      map[string][]*activeConn
	wg               sync.WaitGroup
}

// NewMultiServer creates a multi-export NBD server backed by eng's virtual drive pool.
func NewMultiServer(eng *engine.Engine, logger *slog.Logger) *MultiServer {
	if logger == nil {
		logger = slog.Default()
	}
	ms := &MultiServer{
		eng:              eng,
		logger:           logger,
		handshakeTimeout: defaultHandshakeTimeout,
		attachments:      make(map[string][]*activeConn),
	}
	if eng != nil {
		eng.OnCatalogRestored(ms.ForceDetachAll)
		eng.OnDriveUpdated(ms.SyncDrive)
		eng.OnDriveDeleted(func(name string) {
			ms.ForceDetach(name)
		})
	}
	return ms
}

// SetHandshakeTimeout overrides the option-negotiation deadline for newly accepted clients.
func (m *MultiServer) SetHandshakeTimeout(d time.Duration) {
	m.mu.Lock()
	m.handshakeTimeout = d
	m.mu.Unlock()
}

func (m *MultiServer) handshakeTimeoutOrDefault() time.Duration {
	m.mu.Lock()
	d := m.handshakeTimeout
	m.mu.Unlock()
	if d <= 0 {
		return defaultHandshakeTimeout
	}
	return d
}

// Serve accepts NBD connections on ln until ctx is cancelled or ln is closed.
func (m *MultiServer) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		m.ForceDetachAll()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				m.wg.Wait()
				return nil
			}
			return err
		}
		m.wg.Add(1)
		go func(c net.Conn) {
			defer m.wg.Done()
			defer c.Close()
			if err := m.ServeConn(ctx, c); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				m.logger.Warn("nbd-pool connection closed", "remote", c.RemoteAddr().String(), "err", err)
			}
		}(conn)
	}
}

// IsAttached reports whether any client VM is currently connected to driveName.
func (m *MultiServer) IsAttached(driveName string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.attachments[driveName]) > 0
}

// AttachmentStatus returns the live attachment info for driveName.
func (m *MultiServer) AttachmentStatus(driveName string) AttachmentInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked(driveName)
}

// AllAttachments returns a snapshot map of live attachment info keyed by drive name.
func (m *MultiServer) AllAttachments() map[string]AttachmentInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]AttachmentInfo, len(m.attachments))
	for name := range m.attachments {
		if len(m.attachments[name]) > 0 {
			out[name] = m.statusLocked(name)
		}
	}
	return out
}

func (m *MultiServer) statusLocked(driveName string) AttachmentInfo {
	list := m.attachments[driveName]
	if len(list) == 0 {
		return AttachmentInfo{DriveName: driveName, Attached: false}
	}
	ips := make([]string, 0, len(list))
	earliest := list[0].attachedAt
	for _, a := range list {
		ips = append(ips, a.clientIP)
		if a.attachedAt.Before(earliest) {
			earliest = a.attachedAt
		}
	}
	return AttachmentInfo{
		DriveName:   driveName,
		Attached:    true,
		ClientIP:    strings.Join(ips, ", "),
		ClientCount: len(list),
		AttachedAt:  earliest,
	}
}

// ForceDetach immediately disconnects any client VMs attached to driveName.
func (m *MultiServer) ForceDetach(driveName string) int {
	m.mu.Lock()
	list := append([]*activeConn(nil), m.attachments[driveName]...)
	m.mu.Unlock()
	for _, a := range list {
		_ = a.conn.Close()
	}
	return len(list)
}

// ForceDetachAll disconnects all active NBD client sessions during graceful shutdown.
func (m *MultiServer) ForceDetachAll() {
	m.mu.Lock()
	var all []*activeConn
	for _, list := range m.attachments {
		all = append(all, list...)
	}
	m.mu.Unlock()
	for _, a := range all {
		_ = a.conn.Close()
	}
}

// SyncDrive propagates live online Resize, ReadOnly, and AllowedIPs updates to active sessions.
func (m *MultiServer) SyncDrive(drv metadata.VirtualDrive) {
	if drv.State == metadata.DriveStateDeleting {
		m.ForceDetach(drv.Name)
		return
	}

	m.mu.Lock()
	list := append([]*activeConn(nil), m.attachments[drv.Name]...)
	m.mu.Unlock()
	if len(list) == 0 {
		return
	}

	var toClose []*activeConn
	var kept []*activeConn
	for _, a := range list {
		if !IsIPAllowed(a.clientIP, drv.AllowedIPs) {
			toClose = append(toClose, a)
			continue
		}
		kept = append(kept, a)
	}
	// Enforce exclusive RW invariant if transitioning RO -> RW while >1 readers are connected.
	if !drv.ReadOnly && len(kept) > 1 {
		toClose = append(toClose, kept[1:]...)
		kept = kept[:1]
	}

	for _, a := range toClose {
		_ = a.conn.Close()
	}
	for _, a := range kept {
		wasRO := a.readOnly.Load()
		a.readOnly.Store(drv.ReadOnly)
		m.mu.Lock()
		bs := a.store
		m.mu.Unlock()
		if bs != nil {
			bs.SetSize(drv.SizeBytes)
			if !wasRO && drv.ReadOnly {
				flushCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_ = bs.Flush(flushCtx)
				cancel()
			}
		}
	}
}

func (m *MultiServer) acquireDrive(drv metadata.VirtualDrive, clientIP string, conn net.Conn) (*activeConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.attachments[drv.Name]
	if len(list) > 0 {
		if !drv.ReadOnly {
			return nil, fmt.Errorf("drive %q is already attached by %s", drv.Name, list[0].clientIP)
		}
		for _, existing := range list {
			if !existing.readOnly.Load() {
				return nil, fmt.Errorf("drive %q is already attached read-write by %s", drv.Name, existing.clientIP)
			}
		}
	}
	m.nextConnID++
	ac := &activeConn{
		id:         m.nextConnID,
		driveName:  drv.Name,
		clientIP:   clientIP,
		attachedAt: time.Now().UTC(),
		conn:       conn,
	}
	ac.readOnly.Store(drv.ReadOnly)
	m.attachments[drv.Name] = append(list, ac)
	return ac, nil
}

func (m *MultiServer) releaseDrive(driveName string, connID uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.attachments[driveName]
	for i, a := range list {
		if a.id == connID {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(m.attachments, driveName)
	} else {
		m.attachments[driveName] = list
	}
}

// ServeConn handles a single NBD Fixed-Newstyle client connection (multi-export negotiation + I/O).
func (m *MultiServer) ServeConn(ctx context.Context, conn net.Conn) error {
	enableTCPKeepAlive(conn)
	clientIP := extractClientIP(conn.RemoteAddr())
	_ = conn.SetDeadline(time.Now().Add(m.handshakeTimeoutOrDefault()))

	drv, ac, err := m.handshake(conn, clientIP)
	if err != nil {
		return err
	}
	defer func() {
		m.releaseDrive(drv.Name, ac.id)
		m.logger.Info("nbd virtual drive detached", "drive", drv.Name, "client_ip", clientIP)
	}()
	_ = conn.SetDeadline(time.Time{})

	bs, err := NewBlockStore(m.eng, drv.Bucket, drv.SizeBytes, drv.BlockSize)
	if err != nil {
		return fmt.Errorf("nbd open blockstore %q: %w", drv.Name, err)
	}
	m.mu.Lock()
	ac.store = bs
	m.mu.Unlock()

	// Re-sync drive metadata in case Resize/UpdateAccess/Delete fired while NewBlockStore was initializing.
	if latest, gerr := m.eng.GetVirtualDrive(drv.Name); gerr != nil || latest.State == metadata.DriveStateDeleting {
		return errors.New("nbd: virtual drive deleted during attachment")
	} else {
		if !IsIPAllowed(clientIP, latest.AllowedIPs) {
			return fmt.Errorf("nbd client IP %q no longer allowed for %q", clientIP, drv.Name)
		}
		bs.SetSize(latest.SizeBytes)
		ac.readOnly.Store(latest.ReadOnly)
	}

	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = bs.Flush(flushCtx)
		cancel()
	}()

	m.logger.Info("nbd virtual drive attached", "drive", drv.Name, "client_ip", clientIP, "size_bytes", bs.Size(), "readonly", ac.readOnly.Load())
	return m.transmit(ctx, conn, ac)
}

func (m *MultiServer) handshake(conn net.Conn, clientIP string) (metadata.VirtualDrive, *activeConn, error) {
	var greet [18]byte
	binary.BigEndian.PutUint64(greet[0:8], nbdMagic)
	binary.BigEndian.PutUint64(greet[8:16], nbdOptMagic)
	binary.BigEndian.PutUint16(greet[16:18], nbdFlagFixedNewstyle|nbdFlagNoZeroes)
	if _, err := conn.Write(greet[:]); err != nil {
		return metadata.VirtualDrive{}, nil, err
	}

	var clientFlags uint32
	if err := binary.Read(conn, binary.BigEndian, &clientFlags); err != nil {
		return metadata.VirtualDrive{}, nil, err
	}
	noZeroes := (clientFlags & uint32(nbdFlagNoZeroes)) != 0

	for {
		var optHdr [16]byte
		if _, err := io.ReadFull(conn, optHdr[:]); err != nil {
			return metadata.VirtualDrive{}, nil, err
		}
		if binary.BigEndian.Uint64(optHdr[0:8]) != nbdOptMagic {
			return metadata.VirtualDrive{}, nil, errors.New("nbd: invalid option magic")
		}
		opt := binary.BigEndian.Uint32(optHdr[8:12])
		optLen := binary.BigEndian.Uint32(optHdr[12:16])
		if optLen > 64*1024 {
			return metadata.VirtualDrive{}, nil, errors.New("nbd: option payload too large")
		}
		var payload []byte
		if optLen > 0 {
			payload = make([]byte, optLen)
			if _, err := io.ReadFull(conn, payload); err != nil {
				return metadata.VirtualDrive{}, nil, err
			}
		}

		switch opt {
		case nbdOptList:
			for _, d := range m.eng.ListVirtualDrives() {
				if d.State == metadata.DriveStateDeleting {
					continue
				}
				if !IsIPAllowed(clientIP, d.AllowedIPs) {
					continue
				}
				nameBytes := []byte(d.Name)
				buf := make([]byte, 4+len(nameBytes))
				binary.BigEndian.PutUint32(buf[0:4], uint32(len(nameBytes)))
				copy(buf[4:], nameBytes)
				if err := writeOptReply(conn, opt, nbdRepServer, buf); err != nil {
					return metadata.VirtualDrive{}, nil, err
				}
			}
			if err := writeOptReply(conn, opt, nbdRepAck, nil); err != nil {
				return metadata.VirtualDrive{}, nil, err
			}

		case nbdOptExportName:
			name := strings.TrimSpace(string(payload))
			drv, err := m.eng.GetVirtualDrive(name)
			if err != nil || drv.State == metadata.DriveStateDeleting {
				return metadata.VirtualDrive{}, nil, fmt.Errorf("nbd unknown export %q", name)
			}
			if !IsIPAllowed(clientIP, drv.AllowedIPs) {
				m.logger.Warn("nbd client IP rejected", "drive", drv.Name, "client_ip", clientIP)
				return metadata.VirtualDrive{}, nil, fmt.Errorf("nbd client IP %q not allowed for %q", clientIP, drv.Name)
			}
			ac, err := m.acquireDrive(drv, clientIP, conn)
			if err != nil {
				m.logger.Warn("nbd exclusive lock rejected", "drive", drv.Name, "client_ip", clientIP, "err", err)
				return metadata.VirtualDrive{}, nil, err
			}
			var resp [10]byte
			binary.BigEndian.PutUint64(resp[0:8], uint64(drv.SizeBytes))
			binary.BigEndian.PutUint16(resp[8:10], multiTransmissionFlags(drv.ReadOnly))
			if _, err := conn.Write(resp[:]); err != nil {
				m.releaseDrive(drv.Name, ac.id)
				return metadata.VirtualDrive{}, nil, err
			}
			if !noZeroes {
				var z [124]byte
				if _, err := conn.Write(z[:]); err != nil {
					m.releaseDrive(drv.Name, ac.id)
					return metadata.VirtualDrive{}, nil, err
				}
			}
			return drv, ac, nil

		case nbdOptInfo, nbdOptGo:
			name, ok := parseGoExportName(payload)
			if !ok {
				_ = writeOptReply(conn, opt, nbdRepErrInvalid, nil)
				continue
			}
			drv, err := m.eng.GetVirtualDrive(name)
			if err != nil || drv.State == metadata.DriveStateDeleting {
				_ = writeOptReply(conn, opt, nbdRepErrUnknown, nil)
				continue
			}
			if !IsIPAllowed(clientIP, drv.AllowedIPs) {
				m.logger.Warn("nbd client IP rejected", "drive", drv.Name, "client_ip", clientIP)
				_ = writeOptReply(conn, opt, nbdRepErrPolicy, []byte("client IP not authorized for this virtual drive"))
				continue
			}
			var ac *activeConn
			if opt == nbdOptGo {
				ac, err = m.acquireDrive(drv, clientIP, conn)
				if err != nil {
					m.logger.Warn("nbd exclusive lock rejected", "drive", drv.Name, "client_ip", clientIP, "err", err)
					_ = writeOptReply(conn, opt, nbdRepErrPolicy, []byte(err.Error()))
					continue
				}
			}

			var infoExport [12]byte
			binary.BigEndian.PutUint16(infoExport[0:2], nbdInfoExport)
			binary.BigEndian.PutUint64(infoExport[2:10], uint64(drv.SizeBytes))
			binary.BigEndian.PutUint16(infoExport[10:12], multiTransmissionFlags(drv.ReadOnly))
			if err := writeOptReply(conn, opt, nbdRepInfo, infoExport[:]); err != nil {
				if opt == nbdOptGo && ac != nil {
					m.releaseDrive(drv.Name, ac.id)
				}
				return metadata.VirtualDrive{}, nil, err
			}

			blkSz := drv.BlockSize
			if blkSz <= 0 {
				blkSz = DefaultBlockSize
			}
			var infoBlk [14]byte
			binary.BigEndian.PutUint16(infoBlk[0:2], nbdInfoBlockSize)
			binary.BigEndian.PutUint32(infoBlk[2:6], 4096)
			binary.BigEndian.PutUint32(infoBlk[6:10], 65536)
			binary.BigEndian.PutUint32(infoBlk[10:14], uint32(blkSz))
			if err := writeOptReply(conn, opt, nbdRepInfo, infoBlk[:]); err != nil {
				if opt == nbdOptGo && ac != nil {
					m.releaseDrive(drv.Name, ac.id)
				}
				return metadata.VirtualDrive{}, nil, err
			}
			if err := writeOptReply(conn, opt, nbdRepAck, nil); err != nil {
				if opt == nbdOptGo && ac != nil {
					m.releaseDrive(drv.Name, ac.id)
				}
				return metadata.VirtualDrive{}, nil, err
			}
			if opt == nbdOptGo {
				return drv, ac, nil
			}

		case nbdOptAbort:
			_ = writeOptReply(conn, opt, nbdRepAck, nil)
			return metadata.VirtualDrive{}, nil, io.EOF

		default:
			if err := writeOptReply(conn, opt, nbdRepErrUnsup, nil); err != nil {
				return metadata.VirtualDrive{}, nil, err
			}
		}
	}
}

func (m *MultiServer) transmit(ctx context.Context, conn net.Conn, ac *activeConn) error {
	store := ac.store
	var reqHdr [28]byte
	for {
		if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
			return err
		}
		if binary.BigEndian.Uint32(reqHdr[0:4]) != nbdRequestMagic {
			return errors.New("nbd: invalid request magic")
		}
		cmdFlags := binary.BigEndian.Uint16(reqHdr[4:6])
		cmdType := binary.BigEndian.Uint16(reqHdr[6:8])
		cookie := binary.BigEndian.Uint64(reqHdr[8:16])
		rawOff := binary.BigEndian.Uint64(reqHdr[16:24])
		length := binary.BigEndian.Uint32(reqHdr[24:28])
		fua := (cmdFlags & nbdCmdFlagFUA) != 0
		offOverflow := rawOff > math.MaxInt64
		offset := int64(rawOff)
		readOnly := ac.readOnly.Load()

		switch cmdType {
		case nbdCmdRead:
			if offOverflow || length > maxNBDReqBytes {
				if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			data, err := store.ReadAt(ctx, offset, int(length))
			if err != nil {
				if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			m.eng.RecordClientIO(0, uint64(len(data)))
			if werr := writeSimpleReply(conn, nbdErrNone, cookie, data); werr != nil {
				return werr
			}

		case nbdCmdWrite:
			if length > maxNBDReqBytes {
				return errors.New("nbd: write request exceeds 32 MiB safety cap")
			}
			buf := make([]byte, int(length))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return err
			}
			if readOnly {
				if werr := writeSimpleReply(conn, nbdErrEPERM, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if offOverflow {
				if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if err := store.WriteAt(ctx, offset, buf); err != nil {
				if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if fua {
				if err := store.Flush(ctx); err != nil {
					if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
						return werr
					}
					continue
				}
			}
			m.eng.RecordClientIO(uint64(len(buf)), 0)
			if werr := writeSimpleReply(conn, nbdErrNone, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdFlush:
			if !readOnly {
				if err := store.Flush(ctx); err != nil {
					if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
						return werr
					}
					continue
				}
			}
			if werr := writeSimpleReply(conn, nbdErrNone, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdTrim, nbdCmdWriteZeroes:
			if readOnly {
				if werr := writeSimpleReply(conn, nbdErrEPERM, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if offOverflow {
				if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if err := store.Trim(ctx, offset, int64(length)); err != nil {
				if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			if fua {
				if err := store.Flush(ctx); err != nil {
					if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
						return werr
					}
					continue
				}
			}
			if werr := writeSimpleReply(conn, nbdErrNone, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdDisc:
			if !readOnly {
				_ = store.Flush(ctx)
			}
			return io.EOF

		default:
			if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
				return werr
			}
		}
	}
}

func multiTransmissionFlags(readOnly bool) uint16 {
	flags := nbdFlagHasFlags | nbdFlagSendFlush | nbdFlagSendFUA | nbdFlagSendTrim | nbdFlagSendWriteZeroes
	if readOnly {
		flags |= nbdFlagReadOnly
	}
	return flags
}

func parseGoExportName(payload []byte) (string, bool) {
	if len(payload) < 6 {
		return "", false
	}
	nameLen := int(binary.BigEndian.Uint32(payload[0:4]))
	if 4+nameLen+2 > len(payload) {
		return "", false
	}
	return string(payload[4 : 4+nameLen]), true
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	raw := addr.String()
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return host
}

// IsIPAllowed checks whether clientIP matches any IP or CIDR in allowed (empty = allow all),
// stripping IPv6 interface zones (e.g. %eth0) and supporting IPv4-mapped IPv6 / ::/0 catch-alls.
func IsIPAllowed(clientIP string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	rawClient := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(clientIP), "]"), "[")
	ip, err := netip.ParseAddr(rawClient)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	ipAs6 := netip.AddrFrom16(ip.As16())

	for _, rule := range allowed {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		if addrPart, bitsPart, isCIDR := strings.Cut(rule, "/"); isCIDR {
			if idx := strings.IndexByte(addrPart, '%'); idx >= 0 {
				addrPart = addrPart[:idx]
			}
			pfx, err := netip.ParsePrefix(addrPart + "/" + bitsPart)
			if err != nil {
				continue
			}
			if pfx.Contains(ip) || (pfx.Addr().Is6() && pfx.Contains(ipAs6)) {
				return true
			}
		} else {
			if target, err := netip.ParseAddr(rule); err == nil && target.Unmap().WithZone("") == ip {
				return true
			}
		}
	}
	return false
}
