package nbd

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const defaultHandshakeTimeout = 15 * time.Second

// NBD Fixed-Newstyle protocol constants (https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md).
const (
	nbdMagic         uint64 = 0x4e42444d41474943 // "NBDMAGIC"
	nbdOptMagic      uint64 = 0x49484156454f5054 // "IHAVEOPT"
	nbdRepMagic      uint64 = 0x0003e889045565a9
	nbdRequestMagic  uint32 = 0x25609513
	nbdReplyMagic    uint32 = 0x67446698
	maxNBDReqBytes   uint32 = 32 * 1024 * 1024 // 32 MiB max single read/write request

	// Handshake flags
	nbdFlagFixedNewstyle uint16 = 1 << 0
	nbdFlagNoZeroes      uint16 = 1 << 1

	// Transmission flags
	nbdFlagHasFlags        uint16 = 1 << 0
	nbdFlagSendFlush       uint16 = 1 << 2
	nbdFlagSendFUA         uint16 = 1 << 3
	nbdFlagSendTrim        uint16 = 1 << 5
	nbdFlagSendWriteZeroes uint16 = 1 << 6

	// Command flags
	nbdCmdFlagFUA uint16 = 1 << 0

	// Options
	nbdOptExportName uint32 = 1
	nbdOptAbort      uint32 = 2
	nbdOptList       uint32 = 3
	nbdOptInfo       uint32 = 6
	nbdOptGo         uint32 = 7

	// Option replies
	nbdRepAck         uint32 = 1
	nbdRepInfo        uint32 = 3
	nbdRepErrUnsup    uint32 = (1 << 31) | 1
	nbdInfoExport     uint16 = 0
	nbdInfoBlockSize  uint16 = 3

	// Commands
	nbdCmdRead        uint16 = 0
	nbdCmdWrite       uint16 = 1
	nbdCmdDisc        uint16 = 2
	nbdCmdFlush       uint16 = 3
	nbdCmdTrim        uint16 = 4
	nbdCmdWriteZeroes uint16 = 6

	// NBD error codes
	nbdErrNone  uint32 = 0
	nbdErrEIO   uint32 = 5
	nbdErrInval uint32 = 22
)

// Server speaks the Linux kernel NBD Fixed-Newstyle protocol backed by a BlockStore.
type Server struct {
	store            *BlockStore
	logger           *slog.Logger
	readOnly         bool
	handshakeTimeout time.Duration
	active           atomic.Bool
	connsMu          sync.Mutex
	conns            map[net.Conn]struct{}
	wg               sync.WaitGroup
}

// NewServer creates an NBD server backed by store.
func NewServer(store *BlockStore, logger *slog.Logger) *Server {
	return NewServerWithOptions(store, logger, false)
}

// NewServerWithOptions creates an NBD server with optional read-only enforcement.
func NewServerWithOptions(store *BlockStore, logger *slog.Logger, readOnly bool) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:            store,
		logger:           logger,
		readOnly:         readOnly,
		handshakeTimeout: defaultHandshakeTimeout,
		conns:            make(map[net.Conn]struct{}),
	}
}

// SetHandshakeTimeout overrides the option-negotiation deadline for newly accepted clients.
func (s *Server) SetHandshakeTimeout(d time.Duration) {
	s.connsMu.Lock()
	s.handshakeTimeout = d
	s.connsMu.Unlock()
}

func (s *Server) handshakeTimeoutOrDefault() time.Duration {
	s.connsMu.Lock()
	d := s.handshakeTimeout
	s.connsMu.Unlock()
	if d <= 0 {
		return defaultHandshakeTimeout
	}
	return d
}

func (s *Server) trackConn(c net.Conn, add bool) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

func (s *Server) closeActiveConns() {
	s.connsMu.Lock()
	list := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	s.connsMu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func enableTCPKeepAlive(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ListenUnix opens a 0600 Unix socket for local nbd-client attachment.
func ListenUnix(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve accepts NBD client connections on ln until ctx is cancelled or ln is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.closeActiveConns()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				_ = s.store.Flush(context.Background())
				return nil
			}
			return err
		}
		s.trackConn(conn, true)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.trackConn(c, false)
			defer c.Close()
			if err := s.ServeConn(ctx, c); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logger.Warn("nbd connection closed with error", "err", err)
			}
		}(conn)
	}
}

// ServeConn handles a single NBD client session (handshake + transmission loop).
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	enableTCPKeepAlive(conn)
	_ = conn.SetDeadline(time.Now().Add(s.handshakeTimeoutOrDefault()))

	acquiredRW, err := s.handshake(conn)
	if err != nil {
		return err
	}
	if acquiredRW {
		defer s.active.Store(false)
	}
	_ = conn.SetDeadline(time.Time{})

	if !s.readOnly {
		defer func() {
			flushCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = s.store.Flush(flushCtx)
			cancel()
		}()
	}
	return s.transmit(ctx, conn)
}

func (s *Server) transmissionFlags() uint16 {
	flags := nbdFlagHasFlags | nbdFlagSendFlush | nbdFlagSendFUA | nbdFlagSendTrim | nbdFlagSendWriteZeroes
	if s.readOnly {
		flags |= nbdFlagReadOnly
	}
	return flags
}

func (s *Server) handshake(conn net.Conn) (bool, error) {
	// Server greeting: NBDMAGIC(8) + IHAVEOPT(8) + flags(2)
	var greet [18]byte
	binary.BigEndian.PutUint64(greet[0:8], nbdMagic)
	binary.BigEndian.PutUint64(greet[8:16], nbdOptMagic)
	binary.BigEndian.PutUint16(greet[16:18], nbdFlagFixedNewstyle|nbdFlagNoZeroes)
	if _, err := conn.Write(greet[:]); err != nil {
		return false, err
	}

	var clientFlags uint32
	if err := binary.Read(conn, binary.BigEndian, &clientFlags); err != nil {
		return false, err
	}
	noZeroes := (clientFlags & uint32(nbdFlagNoZeroes)) != 0

	// Option negotiation loop
	for {
		var optHdr [16]byte
		if _, err := io.ReadFull(conn, optHdr[:]); err != nil {
			return false, err
		}
		magic := binary.BigEndian.Uint64(optHdr[0:8])
		if magic != nbdOptMagic {
			return false, errors.New("nbd: invalid option magic")
		}
		opt := binary.BigEndian.Uint32(optHdr[8:12])
		optLen := binary.BigEndian.Uint32(optHdr[12:16])
		if optLen > 64*1024 {
			return false, errors.New("nbd: option payload too large")
		}
		if optLen > 0 {
			if _, err := io.CopyN(io.Discard, conn, int64(optLen)); err != nil {
				return false, err
			}
		}

		switch opt {
		case nbdOptExportName:
			acquired := false
			if !s.readOnly {
				if !s.active.CompareAndSwap(false, true) {
					return false, errors.New("nbd: block device is already attached read-write by another client")
				}
				acquired = true
			}
			var resp [10]byte
			binary.BigEndian.PutUint64(resp[0:8], uint64(s.store.Size()))
			binary.BigEndian.PutUint16(resp[8:10], s.transmissionFlags())
			if _, err := conn.Write(resp[:]); err != nil {
				if acquired {
					s.active.Store(false)
				}
				return false, err
			}
			if !noZeroes {
				var z [124]byte
				if _, err := conn.Write(z[:]); err != nil {
					if acquired {
						s.active.Store(false)
					}
					return false, err
				}
			}
			return acquired, nil

		case nbdOptInfo, nbdOptGo:
			acquired := false
			if opt == nbdOptGo && !s.readOnly {
				if !s.active.CompareAndSwap(false, true) {
					_ = writeOptReply(conn, opt, nbdRepErrPolicy, []byte("block device is already attached read-write by another client"))
					continue
				}
				acquired = true
			}
			// Send NBD_INFO_EXPORT
			var infoExport [12]byte
			binary.BigEndian.PutUint16(infoExport[0:2], nbdInfoExport)
			binary.BigEndian.PutUint64(infoExport[2:10], uint64(s.store.Size()))
			binary.BigEndian.PutUint16(infoExport[10:12], s.transmissionFlags())
			if err := writeOptReply(conn, opt, nbdRepInfo, infoExport[:]); err != nil {
				if acquired {
					s.active.Store(false)
				}
				return false, err
			}
			// Send NBD_INFO_BLOCK_SIZE (min=4096, preferred=65536, max=BlockSize)
			var infoBlk [14]byte
			binary.BigEndian.PutUint16(infoBlk[0:2], nbdInfoBlockSize)
			binary.BigEndian.PutUint32(infoBlk[2:6], 4096)
			binary.BigEndian.PutUint32(infoBlk[6:10], 65536)
			binary.BigEndian.PutUint32(infoBlk[10:14], uint32(s.store.BlockSize()))
			if err := writeOptReply(conn, opt, nbdRepInfo, infoBlk[:]); err != nil {
				if acquired {
					s.active.Store(false)
				}
				return false, err
			}
			if err := writeOptReply(conn, opt, nbdRepAck, nil); err != nil {
				if acquired {
					s.active.Store(false)
				}
				return false, err
			}
			if opt == nbdOptGo {
				return acquired, nil
			}

		case nbdOptAbort:
			_ = writeOptReply(conn, opt, nbdRepAck, nil)
			return false, io.EOF

		default:
			if err := writeOptReply(conn, opt, nbdRepErrUnsup, nil); err != nil {
				return false, err
			}
		}
	}
}

func writeOptReply(w io.Writer, opt, repType uint32, data []byte) error {
	var hdr [20]byte
	binary.BigEndian.PutUint64(hdr[0:8], nbdRepMagic)
	binary.BigEndian.PutUint32(hdr[8:12], opt)
	binary.BigEndian.PutUint32(hdr[12:16], repType)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(data)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		return writeAll(w, data)
	}
	return nil
}

func (s *Server) transmit(ctx context.Context, conn net.Conn) error {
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

		switch cmdType {
		case nbdCmdRead:
			if offOverflow || length > maxNBDReqBytes {
				if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
			data, err := s.store.ReadAt(ctx, offset, int(length))
			if err != nil {
				if werr := writeSimpleReply(conn, nbdErrEIO, cookie, nil); werr != nil {
					return werr
				}
				continue
			}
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
			if s.readOnly {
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
			var code uint32 = nbdErrNone
			if err := s.store.WriteAt(ctx, offset, buf); err != nil {
				code = nbdErrEIO
			} else if fua {
				if err := s.store.Flush(ctx); err != nil {
					code = nbdErrEIO
				}
			}
			if werr := writeSimpleReply(conn, code, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdFlush:
			var code uint32 = nbdErrNone
			if !s.readOnly {
				if err := s.store.Flush(ctx); err != nil {
					code = nbdErrEIO
				}
			}
			if werr := writeSimpleReply(conn, code, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdTrim, nbdCmdWriteZeroes:
			if s.readOnly {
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
			var code uint32 = nbdErrNone
			if err := s.store.Trim(ctx, offset, int64(length)); err != nil {
				code = nbdErrEIO
			} else if fua {
				if err := s.store.Flush(ctx); err != nil {
					code = nbdErrEIO
				}
			}
			if werr := writeSimpleReply(conn, code, cookie, nil); werr != nil {
				return werr
			}

		case nbdCmdDisc:
			if !s.readOnly {
				_ = s.store.Flush(ctx)
			}
			return nil

		default:
			if werr := writeSimpleReply(conn, nbdErrInval, cookie, nil); werr != nil {
				return werr
			}
		}
	}
}

func writeSimpleReply(w io.Writer, errCode uint32, cookie uint64, payload []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], nbdReplyMagic)
	binary.BigEndian.PutUint32(hdr[4:8], errCode)
	binary.BigEndian.PutUint64(hdr[8:16], cookie)
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		return writeAll(w, payload)
	}
	return nil
}
