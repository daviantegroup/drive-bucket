package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

const (
	MinDriveSizeBytes  int64 = 16 * 1024 * 1024 // 16 MiB minimum virtual disk
	MaxDriveSizeBytes  int64 = 1 << 50          // 1 PiB maximum virtual disk (prevents int64 sector-align overflow)
	MinDriveBlockSize  int64 = 4096             // 4 KiB minimum block size
	MaxDriveBlockSize  int64 = 32 * 1024 * 1024 // 32 MiB maximum block size (matches NBD max request size)
	DefaultDriveBlock  int64 = 4 * 1024 * 1024  // 4 MiB encrypted cloud block size
	driveDeleteWorkers       = 12               // bounded concurrent chunk delete workers
)

var (
	ErrPoolCapacityExceeded  = errors.New("engine: insufficient unallocated storage pool capacity")
	ErrPoolQuotaUnavailable  = errors.New("engine: unable to verify cloud storage quota; set max_storage_bytes or check Drive connectivity")
	ErrDriveShrinkNotAllowed = errors.New("engine: shrinking a virtual drive is not supported (grow only)")
	ErrDriveDeleting         = errors.New("engine: virtual drive is currently being deleted")
	ErrDriveSizeTooLarge     = errors.New("engine: virtual drive size cannot exceed 1 PiB")
	ErrInvalidDriveBlockSize = errors.New("engine: virtual drive block size must be a 4 KiB multiple between 4 KiB and 32 MiB")
)

// ValidateDriveGeometry validates and sector-aligns sizeBytes and blockSize without int64 overflow.
func ValidateDriveGeometry(sizeBytes, blockSize int64) (int64, int64, error) {
	if sizeBytes < MinDriveSizeBytes {
		return 0, 0, fmt.Errorf("engine: virtual drive size must be at least %d bytes (16 MiB)", MinDriveSizeBytes)
	}
	if sizeBytes > MaxDriveSizeBytes {
		return 0, 0, ErrDriveSizeTooLarge
	}
	if rem := sizeBytes % 4096; rem != 0 {
		sizeBytes += 4096 - rem
	}
	if blockSize <= 0 {
		blockSize = DefaultDriveBlock
	}
	if blockSize < MinDriveBlockSize || blockSize > MaxDriveBlockSize || blockSize%4096 != 0 {
		return 0, 0, ErrInvalidDriveBlockSize
	}
	return sizeBytes, blockSize, nil
}

// PoolSummary describes the storage pool's hard allocation accounting.
type PoolSummary struct {
	TotalBytes       int64 `json:"total_bytes"`
	AllocatedBytes   int64 `json:"allocated_bytes"`
	UnallocatedBytes int64 `json:"unallocated_bytes"`
	UsedBytes        int64 `json:"used_bytes"`
	AutoDetected     bool  `json:"auto_detected"`
}

// VirtualDriveInfo pairs a persisted VirtualDrive with its live cloud usage.
type VirtualDriveInfo struct {
	metadata.VirtualDrive
	UsedBytes int64 `json:"used_bytes"`
}

// TotalAllocatedDriveBytes returns the sum of hard-allocated bytes across all virtual drives.
func (e *Engine) TotalAllocatedDriveBytes() int64 {
	return e.meta.TotalAllocatedDriveBytes()
}

// PoolSummary calculates total pool capacity, hard-allocated bytes, remaining unallocated bytes,
// and actual plaintext bytes stored across the engine.
func (e *Engine) PoolSummary(ctx context.Context) PoolSummary {
	used := e.meta.TotalUsedBytes()
	allocated := e.meta.TotalAllocatedDriveBytes()
	total := e.MaxStorageBytes()
	autoDetected := false

	if total <= 0 {
		if qTotal, qUsed, ok := e.StorageQuota(ctx); ok && qTotal > 0 {
			total = int64(qTotal)
			if int64(qUsed) > used {
				used = int64(qUsed)
			}
			autoDetected = true
		}
	}

	var unalloc int64
	if total > allocated {
		unalloc = total - allocated
	}
	return PoolSummary{
		TotalBytes:       total,
		AllocatedBytes:   allocated,
		UnallocatedBytes: unalloc,
		UsedBytes:        used,
		AutoDetected:     autoDetected,
	}
}

// CreateVirtualDrive carves a new hard-allocated virtual drive out of the storage pool.
// Strict hard allocation is always enforced: Allocated + sizeBytes cannot exceed TotalBytes.
func (e *Engine) CreateVirtualDrive(ctx context.Context, name string, sizeBytes, blockSize int64, allowedIPs []string, readOnly bool, notes string) (metadata.VirtualDrive, error) {
	name = strings.TrimSpace(name)
	if err := metadata.ValidateDriveName(name); err != nil {
		return metadata.VirtualDrive{}, err
	}
	alignedSize, resolvedBlock, err := ValidateDriveGeometry(sizeBytes, blockSize)
	if err != nil {
		return metadata.VirtualDrive{}, err
	}
	sizeBytes = alignedSize
	blockSize = resolvedBlock

	e.poolMu.Lock()
	defer e.poolMu.Unlock()

	pool := e.PoolSummary(ctx)
	if pool.TotalBytes <= 0 {
		if _, hasQuota := e.backend.(backend.QuotaProvider); hasQuota && e.MaxStorageBytes() <= 0 {
			return metadata.VirtualDrive{}, ErrPoolQuotaUnavailable
		}
	}
	e.quotaMu.Lock()
	nonDriveBytes := e.meta.NonDriveUsedBytes() + e.reservedQuotaBytes
	avail := pool.TotalBytes - pool.AllocatedBytes - nonDriveBytes
	exceeds := pool.TotalBytes > 0 && sizeBytes > avail
	e.quotaMu.Unlock()
	if exceeds {
		if avail < 0 {
			avail = 0
		}
		return metadata.VirtualDrive{}, fmt.Errorf("%w: requested %d bytes, only %d bytes available in %d byte pool",
			ErrPoolCapacityExceeded, sizeBytes, avail, pool.TotalBytes)
	}

	bucket := "nbd-" + name
	if err := e.EnsureSystemBucket(bucket); err != nil {
		return metadata.VirtualDrive{}, err
	}

	drv := metadata.VirtualDrive{
		Name:       name,
		Bucket:     bucket,
		SizeBytes:  sizeBytes,
		BlockSize:  blockSize,
		AllowedIPs: allowedIPs,
		ReadOnly:   readOnly,
		Notes:      strings.TrimSpace(notes),
		State:      metadata.DriveStateActive,
		CreatedAt:  time.Now().UTC(),
	}
	if err := e.meta.CreateDrive(drv); err != nil {
		return metadata.VirtualDrive{}, err
	}
	return e.meta.GetDrive(name)
}

// ResizeVirtualDrive grows an existing virtual drive while strictly enforcing pool hard allocation.
func (e *Engine) ResizeVirtualDrive(ctx context.Context, name string, newSizeBytes int64) (metadata.VirtualDrive, error) {
	if newSizeBytes < MinDriveSizeBytes {
		return metadata.VirtualDrive{}, ErrDriveShrinkNotAllowed
	}
	if newSizeBytes > MaxDriveSizeBytes {
		return metadata.VirtualDrive{}, ErrDriveSizeTooLarge
	}

	e.poolMu.Lock()
	drv, err := e.meta.GetDrive(name)
	if err != nil {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, err
	}
	if drv.State == metadata.DriveStateDeleting {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, ErrDriveDeleting
	}
	alignedSize, _, err := ValidateDriveGeometry(newSizeBytes, drv.BlockSize)
	if err != nil {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, err
	}
	newSizeBytes = alignedSize
	if newSizeBytes <= drv.SizeBytes {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, ErrDriveShrinkNotAllowed
	}
	delta := newSizeBytes - drv.SizeBytes
	pool := e.PoolSummary(ctx)
	if pool.TotalBytes <= 0 {
		if _, hasQuota := e.backend.(backend.QuotaProvider); hasQuota && e.MaxStorageBytes() <= 0 {
			e.poolMu.Unlock()
			return metadata.VirtualDrive{}, ErrPoolQuotaUnavailable
		}
	}
	e.quotaMu.Lock()
	nonDriveBytes := e.meta.NonDriveUsedBytes() + e.reservedQuotaBytes
	avail := pool.TotalBytes - pool.AllocatedBytes - nonDriveBytes
	exceeds := pool.TotalBytes > 0 && delta > avail
	e.quotaMu.Unlock()
	if exceeds {
		e.poolMu.Unlock()
		if avail < 0 {
			avail = 0
		}
		return metadata.VirtualDrive{}, fmt.Errorf("%w: grow by %d bytes exceeds %d available bytes",
			ErrPoolCapacityExceeded, delta, avail)
	}
	drv.SizeBytes = newSizeBytes
	if err := e.meta.UpdateDrive(drv); err != nil {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, err
	}
	e.poolMu.Unlock()

	e.notifyDriveUpdated(drv)
	return drv, nil
}

// UpdateVirtualDriveAccess updates allowed VM IPs, read-only mode, and notes on a virtual drive.
func (e *Engine) UpdateVirtualDriveAccess(name string, allowedIPs []string, readOnly bool, notes string) (metadata.VirtualDrive, error) {
	e.poolMu.Lock()
	drv, err := e.meta.GetDrive(name)
	if err != nil {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, err
	}
	if drv.State == metadata.DriveStateDeleting {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, ErrDriveDeleting
	}
	drv.AllowedIPs = allowedIPs
	drv.ReadOnly = readOnly
	drv.Notes = strings.TrimSpace(notes)
	if err := e.meta.UpdateDrive(drv); err != nil {
		e.poolMu.Unlock()
		return metadata.VirtualDrive{}, err
	}
	updated, err := e.meta.GetDrive(name)
	e.poolMu.Unlock()
	if err != nil {
		return metadata.VirtualDrive{}, err
	}
	e.notifyDriveUpdated(updated)
	return updated, nil
}

// StartDriveDeletion persists the drive's state as "deleting" (preventing new NBD attaches
// and immediately freeing pool allocation), detaches any active NBD sessions, and launches a
// crash-resilient background purge worker pool decoupled from any HTTP request context.
func (e *Engine) StartDriveDeletion(name string) error {
	drv, err := e.meta.GetDrive(name)
	if err != nil {
		return err
	}
	if drv.State != metadata.DriveStateDeleting {
		if err := e.meta.SetDriveState(name, metadata.DriveStateDeleting); err != nil {
			return err
		}
	}
	e.notifyDriveDeleted(drv.Name)
	e.spawnDrivePurge(drv.Name, drv.Bucket)
	return nil
}

// ResumeDriveDeletions scans the SQLite catalog for any virtual drives still in "deleting"
// state from before a restart/crash and resumes purging their remote chunks in the background.
func (e *Engine) ResumeDriveDeletions() {
	for _, d := range e.meta.ListDrives() {
		if d.State == metadata.DriveStateDeleting {
			e.logger.Info("resuming interrupted virtual drive deletion", "drive", d.Name, "bucket", d.Bucket)
			e.spawnDrivePurge(d.Name, d.Bucket)
		}
	}
}

func (e *Engine) spawnDrivePurge(name, bucket string) {
	e.bgMu.Lock()
	if e.deletingDrives[name] {
		e.bgMu.Unlock()
		return
	}
	e.deletingDrives[name] = true
	bgCtx := e.backgroundContextLocked()
	e.wg.Add(1)
	e.bgMu.Unlock()

	go func() {
		defer e.wg.Done()
		defer func() {
			e.bgMu.Lock()
			delete(e.deletingDrives, name)
			e.bgMu.Unlock()
		}()
		e.purgeDriveLoop(bgCtx, name, bucket)
	}()
}

func (e *Engine) purgeDriveLoop(ctx context.Context, name, bucket string) {
	start := time.Now()
	var totalDeleted int64

	for {
		if ctx.Err() != nil {
			e.logger.Info("virtual drive background purge paused on shutdown (will resume on restart)",
				"drive", name, "deleted_chunks", totalDeleted)
			return
		}

		deleted, failed, err := e.purgeDriveBucketPass(ctx, bucket)
		totalDeleted += deleted
		if err != nil {
			e.logger.Warn("virtual drive purge pass error; retrying", "drive", name, "err", err)
		} else if failed == 0 {
			if e.meta.BucketExists(bucket) {
				if err := e.meta.DeleteBucket(bucket); err != nil && !errors.Is(err, metadata.ErrBucketNotFound) {
					e.logger.Warn("failed to remove drive bucket after purge; retrying", "drive", name, "err", err)
					failed = 1
				}
			}
			if failed == 0 {
				if err := e.meta.DeleteDrive(name); err != nil && !errors.Is(err, metadata.ErrDriveNotFound) {
					e.logger.Warn("failed to remove drive record after purge; retrying", "drive", name, "err", err)
					failed = 1
				}
			}
			if failed == 0 {
				e.logger.Info("virtual drive background purge complete",
					"drive", name,
					"deleted_chunks", totalDeleted,
					"elapsed", time.Since(start).Round(time.Millisecond).String(),
				)
				return
			}
		} else {
			e.logger.Warn("virtual drive purge pass had retryable chunk failures; continuing after backoff",
				"drive", name, "deleted", deleted, "failed", failed)
		}

		timer := time.NewTimer(15 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (e *Engine) purgeDriveBucketPass(ctx context.Context, bucket string) (deleted int64, failed int64, err error) {
	if !e.meta.BucketExists(bucket) {
		return 0, 0, nil
	}
	objs, err := e.meta.ListObjects(bucket, "")
	if err != nil {
		return 0, 0, err
	}
	if len(objs) == 0 {
		return 0, 0, nil
	}

	workers := driveDeleteWorkers
	if len(objs) < workers {
		workers = len(objs)
	}

	jobs := make(chan metadata.ObjectMeta, workers*2)
	var delCount atomic.Int64
	var failCount atomic.Int64
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				if ctx.Err() != nil {
					failCount.Add(1)
					continue
				}
				if err := e.purgeChunkWithRetry(ctx, bucket, obj); err != nil {
					failCount.Add(1)
					e.logger.Warn("failed to purge drive chunk", "bucket", bucket, "key", obj.Key, "err", err)
				} else {
					delCount.Add(1)
				}
			}
		}()
	}

	for _, o := range objs {
		if ctx.Err() != nil {
			failCount.Add(1)
			break
		}
		jobs <- o
	}
	close(jobs)
	wg.Wait()
	return delCount.Load(), failCount.Load(), nil
}

// purgeChunkWithRetry deletes the remote cloud blob first (with exponential backoff on
// Google Drive 429/5xx rate limits), then removes local cache and SQLite metadata so a
// crash or restart never orphans remote chunks.
func (e *Engine) purgeChunkWithRetry(ctx context.Context, bucket string, obj metadata.ObjectMeta) error {
	if obj.RemoteID != "" {
		const maxAttempts = 5
		backoff := 500 * time.Millisecond
		var lastErr error
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			err := e.backend.DeleteBlob(ctx, obj.RemoteID)
			if err == nil || errors.Is(err, backend.ErrNotFound) || isNotFoundErr(err) {
				lastErr = nil
				break
			}
			lastErr = err
			if ctx.Err() != nil || attempt == maxAttempts {
				break
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
		}
		if lastErr != nil {
			return lastErr
		}
	}
	e.cache.Delete(cacheKey(bucket, obj.Key))
	if _, err := e.meta.DeleteObject(bucket, obj.Key); err != nil && !errors.Is(err, metadata.ErrObjectNotFound) {
		return err
	}
	return nil
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, backend.ErrNotFound) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "file not found")
}

// DeleteVirtualDrive transitions the drive to "deleting" state (blocking new NBD attaches),
// synchronously removes all encrypted blocks backing the drive using a bounded concurrent
// worker pool, and returns its capacity to the pool.
func (e *Engine) DeleteVirtualDrive(ctx context.Context, name string) error {
	drv, err := e.meta.GetDrive(name)
	if err != nil {
		return err
	}
	if drv.State != metadata.DriveStateDeleting {
		if err := e.meta.SetDriveState(name, metadata.DriveStateDeleting); err != nil {
			return err
		}
	}
	e.notifyDriveDeleted(drv.Name)
	if _, failed, err := e.purgeDriveBucketPass(ctx, drv.Bucket); err != nil {
		return err
	} else if failed > 0 {
		return fmt.Errorf("failed to delete %d drive block(s)", failed)
	}
	if e.meta.BucketExists(drv.Bucket) {
		if err := e.meta.DeleteBucket(drv.Bucket); err != nil && !errors.Is(err, metadata.ErrBucketNotFound) {
			return err
		}
	}
	return e.meta.DeleteDrive(name)
}

// GetVirtualDrive fetches a single virtual drive definition.
func (e *Engine) GetVirtualDrive(name string) (metadata.VirtualDrive, error) {
	return e.meta.GetDrive(name)
}

// ListVirtualDrives returns all virtual drives along with their current used bytes on cloud storage.
func (e *Engine) ListVirtualDrives() []VirtualDriveInfo {
	drives := e.meta.ListDrives()
	out := make([]VirtualDriveInfo, 0, len(drives))
	for _, d := range drives {
		out = append(out, VirtualDriveInfo{
			VirtualDrive: d,
			UsedBytes:    e.meta.BucketUsedBytes(d.Bucket),
		})
	}
	return out
}
