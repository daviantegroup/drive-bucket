package nbd

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

const (
	// DefaultBlockSize is 4 MiB per encrypted cloud block (balances random I/O coalescing and API calls).
	DefaultBlockSize int64 = 4 * 1024 * 1024
	// DefaultMaxDirtyBlocks bounds RAM used by dirty blocks before forcing a flush (~64 MiB at 4 MiB/block).
	DefaultMaxDirtyBlocks = 16
	// defaultBlockIOWorkers bounds concurrent cloud block uploads/deletes during Flush and Trim.
	defaultBlockIOWorkers = 8

	compressedBlockContentType = "application/vnd.drive-bucket.block+flate"
	compressedBlockMagic       = "DBKBLK\x01\x01"
	compressedBlockHeaderLen   = 12
	minCompressionSavings      = 4096
)

// BlockStore maps a thin-provisioned virtual block device (up to 1 PiB) onto fixed-size
// encrypted blocks stored via engine.Engine, with bounded dirty-block coalescing, parallel
// cloud flushes, and O(allocated) TRIM reclamation.
type BlockStore struct {
	flushMu        sync.Mutex
	mu             sync.Mutex
	eng            *engine.Engine
	bucket         string
	diskSize       atomic.Int64
	blockSize      int64
	maxDirtyBlocks int
	ioWorkers      int
	dirty          map[uint64][]byte
	flushing       map[uint64][]byte
	allocated      map[uint64]bool
	pendingDeletes map[uint64]bool
	gen            map[uint64]uint64
	seq            uint64
}

// NewBlockStore initializes a thin-provisioned encrypted block device over bucket.
func NewBlockStore(eng *engine.Engine, bucket string, diskSize, blockSize int64) (*BlockStore, error) {
	if diskSize <= 0 {
		return nil, errors.New("nbd: diskSize must be positive")
	}
	if diskSize > engine.MaxDriveSizeBytes {
		return nil, engine.ErrDriveSizeTooLarge
	}
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize < engine.MinDriveBlockSize || blockSize > engine.MaxDriveBlockSize || blockSize%4096 != 0 {
		return nil, engine.ErrInvalidDriveBlockSize
	}
	if strings.HasPrefix(bucket, "nbd-") {
		if err := eng.EnsureSystemBucket(bucket); err != nil {
			return nil, err
		}
	} else if !eng.BucketExists(bucket) {
		if err := eng.CreateBucket(bucket); err != nil && !errors.Is(err, metadata.ErrBucketExists) {
			return nil, err
		}
	}

	allocated := make(map[uint64]bool)
	if objs, err := eng.ListObjects(bucket, "blocks/"); err == nil {
		for _, o := range objs {
			if idx, parseErr := strconv.ParseUint(strings.TrimPrefix(o.Key, "blocks/"), 16, 64); parseErr == nil {
				allocated[idx] = true
			}
		}
	}

	bs := &BlockStore{
		eng:            eng,
		bucket:         bucket,
		blockSize:      blockSize,
		maxDirtyBlocks: DefaultMaxDirtyBlocks,
		ioWorkers:      defaultBlockIOWorkers,
		dirty:          make(map[uint64][]byte),
		flushing:       make(map[uint64][]byte),
		allocated:      allocated,
		pendingDeletes: make(map[uint64]bool),
		gen:            make(map[uint64]uint64),
	}
	bs.diskSize.Store(diskSize)
	return bs, nil
}

func (b *BlockStore) Size() int64      { return b.diskSize.Load() }
func (b *BlockStore) BlockSize() int64 { return b.blockSize }

// SetSize atomically grows the exported disk capacity for live online resize.
func (b *BlockStore) SetSize(newSize int64) {
	if newSize > 0 && newSize <= engine.MaxDriveSizeBytes {
		b.diskSize.Store(newSize)
	}
}

// SetMaxDirtyBlocks overrides the dirty-block flush threshold (used in memory-pressure tests).
func (b *BlockStore) SetMaxDirtyBlocks(n int) {
	if n < 1 {
		n = 1
	}
	b.mu.Lock()
	b.maxDirtyBlocks = n
	b.mu.Unlock()
}

// DirtyBlockCount returns the current number of buffered dirty blocks in RAM.
func (b *BlockStore) DirtyBlockCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.dirty)
}

func blockKey(idx uint64) string {
	return fmt.Sprintf("blocks/%012x", idx)
}

func (b *BlockStore) blockExistsLocked(idx uint64) bool {
	if b.pendingDeletes[idx] {
		return false
	}
	return b.allocated[idx]
}

// readBlock returns an owned copy of block idx without holding b.mu across remote GetObject calls.
func (b *BlockStore) readBlock(ctx context.Context, idx uint64) ([]byte, error) {
	b.mu.Lock()
	curGen := b.gen[idx]
	if buf, ok := b.dirty[idx]; ok {
		cp := make([]byte, b.blockSize)
		copy(cp, buf)
		b.mu.Unlock()
		return cp, nil
	}
	if buf, ok := b.flushing[idx]; ok {
		cp := make([]byte, b.blockSize)
		copy(cp, buf)
		b.mu.Unlock()
		return cp, nil
	}
	if b.pendingDeletes[idx] || !b.allocated[idx] {
		b.mu.Unlock()
		return make([]byte, b.blockSize), nil
	}
	b.mu.Unlock()

	var raw bytes.Buffer
	meta, err := b.eng.GetObject(ctx, b.bucket, blockKey(idx), &raw)
	if err != nil {
		if errors.Is(err, metadata.ErrObjectNotFound) {
			b.mu.Lock()
			if b.gen[idx] == curGen {
				delete(b.allocated, idx)
			}
			b.mu.Unlock()
			return make([]byte, b.blockSize), nil
		}
		return nil, err
	}
	decoded, err := decodeBlock(raw.Bytes(), meta.ContentType, b.blockSize)
	if err != nil {
		return nil, err
	}

	// Reconcile if a concurrent write/trim mutated idx while GetObject was in flight.
	b.mu.Lock()
	if b.gen[idx] != curGen {
		if buf, ok := b.dirty[idx]; ok {
			copy(decoded, buf)
		} else if buf, ok := b.flushing[idx]; ok {
			copy(decoded, buf)
		} else if b.pendingDeletes[idx] || !b.allocated[idx] {
			clear(decoded)
		}
	}
	b.mu.Unlock()
	return decoded, nil
}

func (b *BlockStore) deleteRemoteBlock(ctx context.Context, idx uint64, delGen uint64) error {
	err := b.eng.DeleteObject(ctx, b.bucket, blockKey(idx))
	if err != nil && !errors.Is(err, metadata.ErrObjectNotFound) {
		return err
	}
	b.mu.Lock()
	if b.gen[idx] == delGen {
		delete(b.allocated, idx)
		delete(b.pendingDeletes, idx)
	}
	b.mu.Unlock()
	return nil
}

type blockDelTask struct {
	idx uint64
	gen uint64
}

type blockPutTask struct {
	idx uint64
	gen uint64
	blk []byte
}

func (b *BlockStore) runDeleteBatch(ctx context.Context, tasks []blockDelTask) error {
	if len(tasks) == 0 {
		return nil
	}
	if len(tasks) == 1 {
		return b.deleteRemoteBlock(ctx, tasks[0].idx, tasks[0].gen)
	}
	workers := b.ioWorkers
	if len(tasks) < workers {
		workers = len(tasks)
	}
	ch := make(chan blockDelTask, len(tasks))
	for _, t := range tasks {
		ch <- t
	}
	close(ch)

	var firstErr error
	var errMu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range ch {
				if err := b.deleteRemoteBlock(ctx, t.idx, t.gen); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func encodeBlock(blk []byte) ([]byte, string) {
	var buf bytes.Buffer
	buf.Grow(compressedBlockHeaderLen + 8192)
	buf.WriteString(compressedBlockMagic)
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(len(blk)))
	buf.Write(lenHdr[:])

	fw, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		return blk, "application/octet-stream"
	}
	if _, err := fw.Write(blk); err != nil {
		_ = fw.Close()
		return blk, "application/octet-stream"
	}
	if err := fw.Close(); err != nil {
		return blk, "application/octet-stream"
	}
	if buf.Len()+minCompressionSavings <= len(blk) {
		return buf.Bytes(), compressedBlockContentType
	}
	return blk, "application/octet-stream"
}

func decodeBlock(data []byte, contentType string, blockSize int64) ([]byte, error) {
	isCompressed := contentType == compressedBlockContentType ||
		(len(data) >= compressedBlockHeaderLen && int64(len(data)) < blockSize && string(data[:8]) == compressedBlockMagic)
	if isCompressed {
		if len(data) < compressedBlockHeaderLen || string(data[:8]) != compressedBlockMagic {
			return nil, errors.New("nbd: corrupt compressed block header")
		}
		origLen := int64(binary.BigEndian.Uint32(data[8:12]))
		if origLen <= 0 || origLen > blockSize {
			origLen = blockSize
		}
		fr := flate.NewReader(bytes.NewReader(data[compressedBlockHeaderLen:]))
		defer fr.Close()
		out := make([]byte, blockSize)
		if _, err := io.ReadFull(fr, out[:origLen]); err != nil {
			return nil, fmt.Errorf("nbd: truncated or corrupt compressed block: %w", err)
		}
		return out, nil
	}
	if int64(len(data)) < blockSize {
		padded := make([]byte, blockSize)
		copy(padded, data)
		return padded, nil
	}
	cp := make([]byte, blockSize)
	copy(cp, data[:blockSize])
	return cp, nil
}

// ReadAt reads length bytes starting at offset across one or more blocks without holding b.mu across WAN I/O.
func (b *BlockStore) ReadAt(ctx context.Context, offset int64, length int) ([]byte, error) {
	diskSize := b.diskSize.Load()
	if offset < 0 || length < 0 || int64(length) > diskSize-offset {
		return nil, errors.New("nbd: read out of bounds")
	}
	out := make([]byte, length)
	if length == 0 {
		return out, nil
	}

	var done int
	for done < length {
		curOff := offset + int64(done)
		idx := uint64(curOff / b.blockSize)
		inBlk := int(curOff % b.blockSize)
		chunk := int(b.blockSize) - inBlk
		if chunk > length-done {
			chunk = length - done
		}

		// Fast path: copy directly from in-memory dirty/flushing buffers without allocating a 4 MiB copy.
		b.mu.Lock()
		if buf, ok := b.dirty[idx]; ok {
			copy(out[done:done+chunk], buf[inBlk:inBlk+chunk])
			b.mu.Unlock()
			done += chunk
			continue
		}
		if buf, ok := b.flushing[idx]; ok {
			copy(out[done:done+chunk], buf[inBlk:inBlk+chunk])
			b.mu.Unlock()
			done += chunk
			continue
		}
		if b.pendingDeletes[idx] || !b.allocated[idx] {
			// out is already zero-initialized by make([]byte, length).
			b.mu.Unlock()
			done += chunk
			continue
		}
		b.mu.Unlock()

		blk, err := b.readBlock(ctx, idx)
		if err != nil {
			return nil, err
		}
		copy(out[done:done+chunk], blk[inBlk:inBlk+chunk])
		done += chunk
	}
	return out, nil
}

func (b *BlockStore) zeroSubBlock(ctx context.Context, idx uint64, inBlk, chunk int) error {
	b.mu.Lock()
	_, isDirty := b.dirty[idx]
	_, isFlushing := b.flushing[idx]
	exists := b.blockExistsLocked(idx)
	if !isDirty && !isFlushing && !exists {
		b.mu.Unlock()
		return nil
	}
	if existing, ok := b.dirty[idx]; ok {
		clear(existing[inBlk : inBlk+chunk])
		b.seq++
		g := b.seq
		b.gen[idx] = g
		if isAllZero(existing) {
			needsDel := b.allocated[idx] || b.pendingDeletes[idx] || isFlushing
			delete(b.dirty, idx)
			delete(b.flushing, idx)
			if needsDel {
				b.pendingDeletes[idx] = true
			}
			b.mu.Unlock()
			if needsDel {
				return b.deleteRemoteBlock(ctx, idx, g)
			}
			return nil
		}
		needFlush := len(b.dirty) >= b.maxDirtyBlocks
		b.mu.Unlock()
		if needFlush {
			return b.Flush(ctx)
		}
		return nil
	}
	b.mu.Unlock()

	blk, err := b.readBlock(ctx, idx)
	if err != nil {
		return err
	}

	b.mu.Lock()
	if existing, ok := b.dirty[idx]; ok {
		blk = existing
	}
	clear(blk[inBlk : inBlk+chunk])
	b.seq++
	g := b.seq
	b.gen[idx] = g
	if isAllZero(blk) {
		_, stillFlushing := b.flushing[idx]
		needsDel := b.allocated[idx] || b.pendingDeletes[idx] || stillFlushing
		delete(b.dirty, idx)
		delete(b.flushing, idx)
		if needsDel {
			b.pendingDeletes[idx] = true
		}
		b.mu.Unlock()
		if needsDel {
			return b.deleteRemoteBlock(ctx, idx, g)
		}
		return nil
	}
	b.dirty[idx] = blk
	needFlush := len(b.dirty) >= b.maxDirtyBlocks
	b.mu.Unlock()
	if needFlush {
		return b.Flush(ctx)
	}
	return nil
}

// WriteAt writes data starting at offset, coalescing sub-block writes into bounded dirty 4 MiB buffers.
func (b *BlockStore) WriteAt(ctx context.Context, offset int64, data []byte) error {
	diskSize := b.diskSize.Load()
	if offset < 0 || int64(len(data)) > diskSize-offset {
		return errors.New("nbd: write out of bounds")
	}
	if len(data) == 0 {
		return nil
	}

	var done int
	for done < len(data) {
		curOff := offset + int64(done)
		idx := uint64(curOff / b.blockSize)
		inBlk := int(curOff % b.blockSize)
		chunk := int(b.blockSize) - inBlk
		if chunk > len(data)-done {
			chunk = len(data) - done
		}

		slice := data[done : done+chunk]
		if isAllZero(slice) {
			if inBlk == 0 && int64(chunk) == b.blockSize {
				b.mu.Lock()
				_, isDirty := b.dirty[idx]
				_, isFlushing := b.flushing[idx]
				needsDel := b.allocated[idx] || b.pendingDeletes[idx] || isFlushing
				delete(b.dirty, idx)
				delete(b.flushing, idx)
				if !isDirty && !needsDel {
					b.mu.Unlock()
					done += chunk
					continue
				}
				b.seq++
				g := b.seq
				b.gen[idx] = g
				if needsDel {
					b.pendingDeletes[idx] = true
				}
				b.mu.Unlock()
				if needsDel {
					if err := b.deleteRemoteBlock(ctx, idx, g); err != nil {
						return err
					}
				}
				done += chunk
				continue
			}
			if err := b.zeroSubBlock(ctx, idx, inBlk, chunk); err != nil {
				return err
			}
			done += chunk
			continue
		}

		// Non-zero write path
		if inBlk == 0 && int64(chunk) == b.blockSize {
			blk := make([]byte, b.blockSize)
			copy(blk, slice)
			b.mu.Lock()
			b.seq++
			b.gen[idx] = b.seq
			delete(b.pendingDeletes, idx)
			b.dirty[idx] = blk
			needFlush := len(b.dirty) >= b.maxDirtyBlocks
			b.mu.Unlock()
			if needFlush {
				if err := b.Flush(ctx); err != nil {
					return err
				}
			}
			done += chunk
			continue
		}

		b.mu.Lock()
		if existing, ok := b.dirty[idx]; ok {
			copy(existing[inBlk:inBlk+chunk], slice)
			b.seq++
			b.gen[idx] = b.seq
			delete(b.pendingDeletes, idx)
			needFlush := len(b.dirty) >= b.maxDirtyBlocks
			b.mu.Unlock()
			if needFlush {
				if err := b.Flush(ctx); err != nil {
					return err
				}
			}
			done += chunk
			continue
		}
		if fl, ok := b.flushing[idx]; ok {
			blk := make([]byte, b.blockSize)
			copy(blk, fl)
			copy(blk[inBlk:inBlk+chunk], slice)
			b.seq++
			b.gen[idx] = b.seq
			delete(b.pendingDeletes, idx)
			b.dirty[idx] = blk
			needFlush := len(b.dirty) >= b.maxDirtyBlocks
			b.mu.Unlock()
			if needFlush {
				if err := b.Flush(ctx); err != nil {
					return err
				}
			}
			done += chunk
			continue
		}
		b.mu.Unlock()

		blk, err := b.readBlock(ctx, idx)
		if err != nil {
			return err
		}
		b.mu.Lock()
		if existing, ok := b.dirty[idx]; ok {
			blk = existing
		}
		copy(blk[inBlk:inBlk+chunk], slice)
		b.seq++
		b.gen[idx] = b.seq
		delete(b.pendingDeletes, idx)
		b.dirty[idx] = blk
		needFlush := len(b.dirty) >= b.maxDirtyBlocks
		b.mu.Unlock()
		if needFlush {
			if err := b.Flush(ctx); err != nil {
				return err
			}
		}
		done += chunk
	}
	return nil
}

// Trim zeroes the requested range, enforces maxDirtyBlocks on partial-block trims, and deletes
// full blocks concurrently in O(min(rangeBlocks, allocatedBlocks)) without holding b.mu across WAN I/O.
func (b *BlockStore) Trim(ctx context.Context, offset int64, length int64) error {
	diskSize := b.diskSize.Load()
	if offset < 0 || length < 0 || length > diskSize-offset {
		return errors.New("nbd: trim out of bounds")
	}
	if length == 0 {
		return nil
	}

	b.mu.Lock()
	if len(b.dirty) == 0 && len(b.flushing) == 0 && len(b.allocated) == 0 && len(b.pendingDeletes) == 0 {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()

	cur := offset
	end := offset + length

	// 1. Optional unaligned head block
	if headRem := cur % b.blockSize; headRem != 0 {
		idx := uint64(cur / b.blockSize)
		chunk := b.blockSize - headRem
		if chunk > end-cur {
			chunk = end - cur
		}
		if err := b.zeroSubBlock(ctx, idx, int(headRem), int(chunk)); err != nil {
			return err
		}
		cur += chunk
	}
	if cur >= end {
		return nil
	}

	// 2. Contiguous full-block interior [firstFull .. lastFullExcl)
	fullBlocks := (end - cur) / b.blockSize
	if fullBlocks > 0 {
		firstIdx := uint64(cur / b.blockSize)
		lastIdx := firstIdx + uint64(fullBlocks) - 1

		var delTasks []blockDelTask
		b.mu.Lock()
		tracked := len(b.dirty) + len(b.flushing) + len(b.allocated) + len(b.pendingDeletes)
		markFullDelete := func(idx uint64) {
			_, isDirty := b.dirty[idx]
			_, isFlushing := b.flushing[idx]
			needsDel := b.allocated[idx] || b.pendingDeletes[idx] || isFlushing
			if !isDirty && !needsDel {
				return
			}
			delete(b.dirty, idx)
			delete(b.flushing, idx)
			b.seq++
			g := b.seq
			b.gen[idx] = g
			if needsDel {
				b.pendingDeletes[idx] = true
				delTasks = append(delTasks, blockDelTask{idx: idx, gen: g})
			}
		}

		if uint64(fullBlocks) <= uint64(tracked)*2 {
			for idx := firstIdx; idx <= lastIdx; idx++ {
				markFullDelete(idx)
			}
		} else {
			// Sparse fast path: scan only tracked map keys instead of iterating millions of unallocated blocks.
			candidates := make(map[uint64]struct{}, tracked)
			for idx := range b.dirty {
				if idx >= firstIdx && idx <= lastIdx {
					candidates[idx] = struct{}{}
				}
			}
			for idx := range b.flushing {
				if idx >= firstIdx && idx <= lastIdx {
					candidates[idx] = struct{}{}
				}
			}
			for idx := range b.allocated {
				if idx >= firstIdx && idx <= lastIdx {
					candidates[idx] = struct{}{}
				}
			}
			for idx := range b.pendingDeletes {
				if idx >= firstIdx && idx <= lastIdx {
					candidates[idx] = struct{}{}
				}
			}
			for idx := range candidates {
				markFullDelete(idx)
			}
		}
		b.mu.Unlock()

		if err := b.runDeleteBatch(ctx, delTasks); err != nil {
			return err
		}
		cur += fullBlocks * b.blockSize
	}

	// 3. Optional unaligned tail block
	if cur < end {
		idx := uint64(cur / b.blockSize)
		chunk := end - cur
		if err := b.zeroSubBlock(ctx, idx, 0, int(chunk)); err != nil {
			return err
		}
	}
	return nil
}

// Flush compresses, encrypts, and commits all dirty blocks and pending block deletions
// concurrently using a bounded worker pool without holding b.mu across cloud I/O.
func (b *BlockStore) Flush(ctx context.Context) error {
	b.flushMu.Lock()
	defer b.flushMu.Unlock()

	var delTasks []blockDelTask
	var putTasks []blockPutTask

	b.mu.Lock()
	for idx := range b.pendingDeletes {
		if _, hasDirty := b.dirty[idx]; hasDirty {
			continue
		}
		delTasks = append(delTasks, blockDelTask{idx: idx, gen: b.gen[idx]})
	}
	for idx, blk := range b.dirty {
		delete(b.dirty, idx)
		if isAllZero(blk) {
			b.seq++
			g := b.seq
			b.gen[idx] = g
			if b.allocated[idx] || b.pendingDeletes[idx] {
				b.pendingDeletes[idx] = true
				delTasks = append(delTasks, blockDelTask{idx: idx, gen: g})
			}
			continue
		}
		// Move immutable slice into flushing so concurrent ReadAt still hits RAM in O(1),
		// while any concurrent WriteAt clones flushing[idx] into a fresh dirty[idx] slice.
		b.flushing[idx] = blk
		putTasks = append(putTasks, blockPutTask{idx: idx, gen: b.gen[idx], blk: blk})
	}
	b.mu.Unlock()

	var firstErr error
	if err := b.runDeleteBatch(ctx, delTasks); err != nil {
		firstErr = err
	}

	if len(putTasks) > 0 {
		workers := b.ioWorkers
		if len(putTasks) < workers {
			workers = len(putTasks)
		}
		type putOutcome struct {
			task blockPutTask
			err  error
		}
		ch := make(chan blockPutTask, len(putTasks))
		for _, t := range putTasks {
			ch <- t
		}
		close(ch)

		results := make([]putOutcome, 0, len(putTasks))
		var resMu sync.Mutex
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for t := range ch {
					payload, contentType := encodeBlock(t.blk)
					_, err := b.eng.PutObject(ctx, b.bucket, blockKey(t.idx), contentType, bytes.NewReader(payload))
					resMu.Lock()
					results = append(results, putOutcome{task: t, err: err})
					resMu.Unlock()
				}
			}()
		}
		wg.Wait()

		b.mu.Lock()
		var followUpDeletes []blockDelTask
		for _, r := range results {
			t := r.task
			delete(b.flushing, t.idx)
			if r.err != nil {
				if firstErr == nil {
					firstErr = r.err
				}
				// Restore dirty buffer unless a newer write or trim superseded t.gen while uploading.
				if b.gen[t.idx] == t.gen {
					b.dirty[t.idx] = t.blk
				}
				continue
			}
			if b.gen[t.idx] == t.gen {
				b.allocated[t.idx] = true
				delete(b.pendingDeletes, t.idx)
			} else if b.pendingDeletes[t.idx] {
				// A concurrent Trim arrived while PutObject was in flight: ensure the newly created blob is deleted!
				b.allocated[t.idx] = true
				followUpDeletes = append(followUpDeletes, blockDelTask{idx: t.idx, gen: b.gen[t.idx]})
			} else {
				b.allocated[t.idx] = true
			}
		}
		b.mu.Unlock()

		if len(followUpDeletes) > 0 {
			if derr := b.runDeleteBatch(ctx, followUpDeletes); derr != nil && firstErr == nil {
				firstErr = derr
			}
		}
	}

	return firstErr
}

func isAllZero(b []byte) bool {
	i := 0
	n := len(b)
	for ; i+8 <= n; i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < n; i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}
