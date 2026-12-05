package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/quota"
)

const (
	catalogSnapshotName  = "catalog.dbkt.snap"
	maxWriteBackAttempts = 12
)

// SetLogger attaches a structured logger to the storage engine.
func (e *Engine) SetLogger(l *slog.Logger) {
	if l != nil {
		e.logger = l
	}
}

// EnableWriteBack activates crash-safe asynchronous uploading from local SSD cache.
func (e *Engine) EnableWriteBack(workers int) {
	if workers <= 0 {
		workers = 2
	}
	e.wbMu.Lock()
	e.writeBack = true
	e.writeWorkers = workers
	e.wbMu.Unlock()
}

func (e *Engine) isWriteBackEnabled() bool {
	e.wbMu.Lock()
	enabled := e.writeBack
	e.wbMu.Unlock()
	return enabled
}

// Start launches background workers (write-back uploaders if enabled, plus
// crash-resilient recovery of any virtual drives left in "deleting" state).
func (e *Engine) Start(ctx context.Context) {
	e.bgMu.Lock()
	if e.bgCtx == nil {
		workerCtx, cancel := context.WithCancel(ctx)
		e.bgCtx = workerCtx
		e.cancel = cancel
	}
	workerCtx := e.bgCtx
	e.bgMu.Unlock()

	// Re-pin any warm unsynced objects and active multipart parts on disk
	e.repinStartupCache()

	// Always resume any virtual drives interrupted mid-deletion before restart
	e.ResumeDriveDeletions()

	e.wbMu.Lock()
	if !e.writeBack || e.workersStarted {
		e.wbMu.Unlock()
		return
	}
	e.workersStarted = true
	workers := e.writeWorkers
	e.wbMu.Unlock()

	// Watch workerCtx cancellation so blocked workers wake immediately from wbCond.Wait()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		<-workerCtx.Done()
		e.wbMu.Lock()
		// Drop any unstarted queued jobs from PendingUploads on shutdown (they remain Synced=false on SSD)
		queuedCount := len(e.wbQueue) - e.wbHead
		if queuedCount > 0 {
			e.metrics.PendingUploads.Add(-int64(queuedCount))
			for i := e.wbHead; i < len(e.wbQueue); i++ {
				j := e.wbQueue[i]
				delete(e.wbQueued, cacheKey(j.bucket, j.key))
			}
			e.wbQueue = nil
			e.wbHead = 0
		}
		e.wbCond.Broadcast()
		e.wbMu.Unlock()
	}()

	for i := 0; i < workers; i++ {
		e.wg.Add(1)
		go e.uploadWorker(workerCtx)
	}

	// Crash recovery: re-enqueue any Synced==false objects persisted before shutdown
	unsynced := e.meta.ListUnsynced()
	recovered := 0
	for _, obj := range unsynced {
		ck := cacheKey(obj.Bucket, obj.Key)
		e.wbMu.Lock()
		if !e.cache.Pin(ck) {
			e.metrics.WriteBackFailed.Add(1)
			e.logger.Error("startup recovery: unsynced cached blob missing on disk",
				"bucket", obj.Bucket, "key", obj.Key)
			if cur, err := e.meta.GetObject(obj.Bucket, obj.Key); err == nil && !cur.Synced {
				if cur.RemoteID != "" {
					cur.Synced = true
					_ = e.meta.PutObject(cur)
				} else {
					_, _ = e.meta.DeleteObject(obj.Bucket, obj.Key)
				}
			}
			e.wbMu.Unlock()
			continue
		}

		seq, exists := e.wbSeq[ck]
		if !exists {
			e.wbCounter++
			seq = e.wbCounter
			e.wbSeq[ck] = seq
		}
		e.enqueueCoalescedLocked(obj.Bucket, obj.Key, seq)
		e.wbMu.Unlock()
		recovered++
	}
	if recovered > 0 {
		e.logger.Info("recovered unsynced objects for background upload", "count", recovered)
	}
}

func (e *Engine) backgroundContextLocked() context.Context {
	if e.bgCtx == nil {
		e.bgCtx, e.cancel = context.WithCancel(context.Background())
	}
	return e.bgCtx
}

// Drain waits for all currently queued and in-flight write-back uploads to finish
// or until ctx expires, allowing clean SIGTERM drains before engine shutdown.
func (e *Engine) Drain(ctx context.Context) error {
	e.wbMu.Lock()
	if !e.writeBack || !e.workersStarted {
		e.wbMu.Unlock()
		return nil
	}
	stop := context.AfterFunc(ctx, func() {
		e.wbMu.Lock()
		e.wbCond.Broadcast()
		e.wbMu.Unlock()
	})
	defer stop()

	for (len(e.wbQueue)-e.wbHead) > 0 || e.wbActive > 0 {
		if err := ctx.Err(); err != nil {
			e.wbMu.Unlock()
			return err
		}
		e.wbCond.Wait()
	}
	e.wbMu.Unlock()
	return nil
}

// Close gracefully stops background workers and waits for in-flight jobs to settle.
func (e *Engine) Close() {
	e.stopOnce.Do(func() {
		e.bgMu.Lock()
		cancel := e.cancel
		e.bgMu.Unlock()
		if cancel != nil {
			cancel()
		}
		e.wbMu.Lock()
		e.wbCond.Broadcast()
		e.wbMu.Unlock()
		e.wg.Wait()
	})
}

// isCurrentWriteSeqLocked reports whether seq is still the newest pending write for ck.
// A missing entry means the key was deleted or already synced, so the job is stale.
// Callers must hold e.wbMu. seq == 0 denotes an untracked job and is always current.
func (e *Engine) isCurrentWriteSeqLocked(ck string, seq uint64) bool {
	if seq == 0 {
		return true
	}
	cur, ok := e.wbSeq[ck]
	return ok && cur == seq
}

// enqueueCoalescedLocked appends (bucket, key) to the FIFO upload queue if not already queued
// or marks ck dirty so the currently in-flight worker for ck re-queues once upon completion.
// Callers must hold e.wbMu.
func (e *Engine) enqueueCoalescedLocked(bucket, key string, seq uint64) {
	if !e.workersStarted {
		return
	}
	e.bgMu.Lock()
	shuttingDown := e.bgCtx != nil && e.bgCtx.Err() != nil
	e.bgMu.Unlock()
	if shuttingDown {
		return
	}

	ck := cacheKey(bucket, key)
	if e.wbQueued[ck] {
		return
	}
	e.wbQueued[ck] = true
	e.metrics.PendingUploads.Add(1)
	if e.wbInFlight[ck] {
		// Another worker is currently uploading an older snapshot of ck; finishKeyUpload will
		// push ck onto wbQueue as soon as the in-flight upload finishes.
		return
	}
	e.wbQueue = append(e.wbQueue, uploadJob{
		bucket: bucket,
		key:    key,
		seq:    seq,
	})
	e.wbCond.Signal()
}

func (e *Engine) enqueueRetry(job uploadJob) {
	ck := cacheKey(job.bucket, job.key)
	e.wbMu.Lock()
	defer e.wbMu.Unlock()

	e.bgMu.Lock()
	shuttingDown := e.bgCtx != nil && e.bgCtx.Err() != nil
	e.bgMu.Unlock()
	if shuttingDown {
		return
	}
	if !e.isCurrentWriteSeqLocked(ck, job.seq) || e.wbQueued[ck] {
		return
	}
	e.wbQueued[ck] = true
	e.metrics.PendingUploads.Add(1)
	if e.wbInFlight[ck] {
		return
	}
	e.wbQueue = append(e.wbQueue, job)
	e.wbCond.Signal()
}

func (e *Engine) popUploadJob(ctx context.Context) (uploadJob, bool) {
	e.wbMu.Lock()
	defer e.wbMu.Unlock()

	for (len(e.wbQueue) - e.wbHead) == 0 {
		if ctx.Err() != nil {
			return uploadJob{}, false
		}
		e.wbCond.Wait()
	}
	if ctx.Err() != nil {
		return uploadJob{}, false
	}

	job := e.wbQueue[e.wbHead]
	e.wbQueue[e.wbHead] = uploadJob{}
	e.wbHead++
	if e.wbHead == len(e.wbQueue) {
		e.wbQueue = e.wbQueue[:0]
		e.wbHead = 0
	} else if e.wbHead >= 1024 && e.wbHead*2 >= len(e.wbQueue) {
		n := copy(e.wbQueue, e.wbQueue[e.wbHead:])
		for i := n; i < len(e.wbQueue); i++ {
			e.wbQueue[i] = uploadJob{}
		}
		e.wbQueue = e.wbQueue[:n]
		e.wbHead = 0
	}

	ck := cacheKey(job.bucket, job.key)
	delete(e.wbQueued, ck)
	e.wbInFlight[ck] = true
	if latestSeq, ok := e.wbSeq[ck]; ok && latestSeq != job.seq {
		job.seq = latestSeq
		job.attempts = 0
	}
	e.wbActive++
	return job, true
}

func (e *Engine) finishKeyUpload(job uploadJob) {
	ck := cacheKey(job.bucket, job.key)
	e.bgMu.Lock()
	shuttingDown := e.bgCtx != nil && e.bgCtx.Err() != nil
	e.bgMu.Unlock()

	e.wbMu.Lock()
	delete(e.wbInFlight, ck)
	if e.wbQueued[ck] {
		latestSeq, hasSeq := e.wbSeq[ck]
		if shuttingDown || !hasSeq {
			delete(e.wbQueued, ck)
			e.metrics.PendingUploads.Add(-1)
		} else {
			e.wbQueue = append(e.wbQueue, uploadJob{
				bucket: job.bucket,
				key:    job.key,
				seq:    latestSeq,
			})
			e.wbCond.Signal()
		}
	}
	if e.wbActive > 0 {
		e.wbActive--
	}
	e.wbCond.Broadcast()
	e.wbMu.Unlock()
}

func (e *Engine) finishRetryWait() {
	e.wbMu.Lock()
	if e.wbActive > 0 {
		e.wbActive--
	}
	e.wbCond.Broadcast()
	e.wbMu.Unlock()
}

func (e *Engine) uploadWorker(ctx context.Context) {
	defer e.wg.Done()
	for {
		job, ok := e.popUploadJob(ctx)
		if !ok {
			return
		}
		e.processUploadJob(ctx, job)
		e.finishKeyUpload(job)
	}
}

func (e *Engine) processUploadJob(ctx context.Context, job uploadJob) {
	defer e.metrics.PendingUploads.Add(-1)

	ck := cacheKey(job.bucket, job.key)

	e.wbMu.Lock()
	if job.seq > 0 && !e.isCurrentWriteSeqLocked(ck, job.seq) {
		e.wbMu.Unlock()
		return
	}
	curObj, err := e.meta.GetObject(job.bucket, job.key)
	if err != nil {
		delete(e.wbSeq, ck)
		e.cache.Unpin(ck)
		e.wbMu.Unlock()
		return
	}
	if curObj.Synced {
		delete(e.wbSeq, ck)
		e.cache.Unpin(ck)
		e.wbMu.Unlock()
		return
	}
	f, sz, ok := e.cache.Open(ck)
	if !ok {
		e.metrics.WriteBackFailed.Add(1)
		e.logger.Error("writeback failed permanently: unsynced cached blob missing on disk",
			"bucket", job.bucket, "key", job.key)
		if curObj.RemoteID != "" {
			curObj.Synced = true
			_ = e.meta.PutObject(curObj)
		} else {
			_, _ = e.meta.DeleteObject(job.bucket, job.key)
		}
		delete(e.wbSeq, ck)
		e.wbMu.Unlock()
		return
	}
	e.wbMu.Unlock()
	defer f.Close()

	var remoteID string
	if curObj.Encrypted {
		remoteID, err = e.backend.PutBlob(ctx, blobName(job.bucket, job.key), f, sz)
	} else if nps, ok := e.backend.(backend.NativePathStore); ok {
		remoteID, err = nps.PutNativeBlob(ctx, job.bucket, job.key, curObj.ContentType, curObj.RemoteID, f, sz)
	} else {
		remoteID, err = e.backend.PutBlob(ctx, job.bucket+"/"+job.key, f, sz)
	}
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		isQuota := errors.Is(err, quota.ErrDailyQuotaExceeded)
		if !isQuota {
			job.attempts++
			if job.attempts >= maxWriteBackAttempts {
				e.metrics.WriteBackFailed.Add(1)
				e.logger.Error("background upload exceeded max retries; leaving pinned on local SSD for next restart",
					"bucket", job.bucket, "key", job.key, "attempts", job.attempts, "err", err)
				return
			}
			e.logger.Error("background upload failed; backing off",
				"bucket", job.bucket, "key", job.key, "attempt", job.attempts, "err", err)
		} else {
			e.logger.Warn("daily upload quota reached; deferring upload", "bucket", job.bucket, "key", job.key)
		}

		backoff := time.Duration(1<<min(job.attempts, 4)) * 5 * time.Second // 5s -> 10s -> 20s -> 40s -> 80s cap
		if isQuota {
			backoff = 60 * time.Second
		}
		e.bgMu.Lock()
		if ctx.Err() != nil {
			e.bgMu.Unlock()
			return
		}
		e.wg.Add(1)
		e.bgMu.Unlock()

		e.wbMu.Lock()
		e.wbActive++
		e.wbMu.Unlock()

		go func() {
			defer e.wg.Done()
			defer e.finishRetryWait()
			timer := time.NewTimer(backoff)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
				e.enqueueRetry(job)
			}
		}()
		return
	}

	e.commitUpload(ctx, job, ck, remoteID)
}

// commitUpload atomically (under wbMu) verifies the job is still the newest write for the key and
// marks the object synced. Stale or deleted jobs discard their freshly uploaded blob; successful
// commits delete the previously synced remote copy, unpin inside wbMu, and drop the sequence entry.
func (e *Engine) commitUpload(ctx context.Context, job uploadJob, ck, remoteID string) {
	var orphan, replaced string

	e.wbMu.Lock()
	if !e.isCurrentWriteSeqLocked(ck, job.seq) {
		// Superseded by a newer overwrite, or deleted while uploading
		if cur, err := e.meta.GetObject(job.bucket, job.key); err != nil || cur.RemoteID != remoteID {
			orphan = remoteID
		}
	} else if obj, err := e.meta.GetObject(job.bucket, job.key); err != nil {
		orphan = remoteID // object deleted while upload was in flight
	} else {
		prevRemote := obj.RemoteID
		obj.RemoteID = remoteID
		obj.Synced = true
		if err := e.meta.PutObject(obj); err != nil {
			e.logger.Error("failed to mark object synced", "bucket", job.bucket, "key", job.key, "err", err)
			if remoteID != prevRemote {
				orphan = remoteID
			}
		} else {
			delete(e.wbSeq, ck)
			e.cache.Unpin(ck)
			if prevRemote != "" && prevRemote != remoteID {
				replaced = prevRemote
			}
		}
	}
	e.wbCond.Broadcast()
	e.wbMu.Unlock()

	delCtx := ctx
	if delCtx.Err() != nil {
		var cancel context.CancelFunc
		delCtx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
	}
	for _, id := range []string{orphan, replaced} {
		if id == "" {
			continue
		}
		if err := e.backend.DeleteBlob(delCtx, id); err != nil && !errors.Is(err, backend.ErrNotFound) && !isNotFoundErr(err) {
			e.logger.Warn("failed to delete superseded remote blob", "bucket", job.bucket, "key", job.key, "remote_id", id, "err", err)
		}
	}
}

// BackupCatalog streams a clean VACUUM INTO SQLite snapshot through AEAD encryption on local
// staging disk (O(chunk) constant RAM) and uploads it to the remote backend as "catalog.dbkt.snap".
func (e *Engine) BackupCatalog(ctx context.Context) error {
	ss, ok := e.backend.(backend.SnapshotStore)
	if !ok {
		return errors.New("engine: backend does not support catalog snapshots")
	}

	rawTmp, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-snap-raw-*.db")
	if err != nil {
		return fmt.Errorf("engine: stage raw snapshot: %w", err)
	}
	rawPath := rawTmp.Name()
	_ = rawTmp.Close()
	_ = os.Remove(rawPath)
	defer os.Remove(rawPath)

	if err := e.meta.ExportSnapshotToFile(rawPath); err != nil {
		return err
	}

	rawFile, err := os.Open(rawPath)
	if err != nil {
		return err
	}
	defer rawFile.Close()

	encFile, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-snap-enc-*.dbkt")
	if err != nil {
		return fmt.Errorf("engine: stage encrypted snapshot: %w", err)
	}
	encPath := encFile.Name()
	defer func() {
		_ = encFile.Close()
		_ = os.Remove(encPath)
	}()
	if err := encFile.Chmod(0o600); err != nil {
		return err
	}

	_, encSize, err := e.cipher.EncryptStreamContext(ctx, encFile, rawFile)
	_ = rawFile.Close()
	_ = os.Remove(rawPath)
	if err != nil {
		return fmt.Errorf("engine: encrypt catalog snapshot: %w", err)
	}
	if err := encFile.Sync(); err != nil {
		return err
	}
	if _, err := encFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return ss.PutSnapshot(ctx, catalogSnapshotName, encFile, encSize)
}

// RestoreCatalog streams and decrypts "catalog.dbkt.snap" onto local staging disk in O(chunk) RAM,
// invalidates stale pre-restore write-back sequences, atomically swaps the SQLite catalog,
// clears stale unpinned cache files, and re-initializes unsynced/drive recovery + NBD listeners.
func (e *Engine) RestoreCatalog(ctx context.Context) error {
	ss, ok := e.backend.(backend.SnapshotStore)
	if !ok {
		return errors.New("engine: backend does not support catalog snapshots")
	}
	rc, err := ss.GetSnapshot(ctx, catalogSnapshotName)
	if err != nil {
		return fmt.Errorf("engine: fetch catalog snapshot: %w", err)
	}
	defer rc.Close()

	decFile, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-snap-dec-*.db")
	if err != nil {
		return fmt.Errorf("engine: stage decrypted snapshot: %w", err)
	}
	decPath := decFile.Name()
	defer func() {
		_ = decFile.Close()
		_ = os.Remove(decPath)
	}()
	if err := decFile.Chmod(0o600); err != nil {
		return err
	}
	if _, err := e.cipher.DecryptStreamContext(ctx, decFile, rc); err != nil {
		return fmt.Errorf("engine: decrypt catalog snapshot: %w", err)
	}
	if err := decFile.Sync(); err != nil {
		return err
	}
	if err := decFile.Close(); err != nil {
		return err
	}

	// Invalidate queued/in-flight pre-restore write-back state under wbMu so pre-restore workers
	// mid-PutBlob discard their stale uploads instead of mutating the restored catalog.
	e.wbMu.Lock()
	queuedCount := len(e.wbQueue) - e.wbHead
	if queuedCount > 0 {
		e.metrics.PendingUploads.Add(-int64(queuedCount))
	}
	for k := range e.wbQueued {
		if e.wbInFlight[k] {
			e.metrics.PendingUploads.Add(-1)
		}
		delete(e.wbQueued, k)
	}
	e.wbQueue = nil
	e.wbHead = 0
	for ck := range e.wbSeq {
		delete(e.wbSeq, ck)
		e.cache.Unpin(ck)
	}
	for _, obj := range e.meta.ListUnsynced() {
		e.cache.Unpin(cacheKey(obj.Bucket, obj.Key))
	}
	if uploads, uerr := e.meta.ListMultipartUploads(); uerr == nil {
		for _, u := range uploads {
			for _, p := range u.Parts {
				if p.CacheKey != "" {
					e.cache.Unpin(p.CacheKey)
				}
			}
		}
	}

	importErr := e.meta.ImportSnapshotFromFile(decPath)
	if importErr != nil {
		e.wbMu.Unlock()
		return importErr
	}

	e.cache.Clear()
	e.repinStartupCache()

	// Re-enqueue any unsynced rows present in the restored snapshot if workers are running
	if e.workersStarted {
		for _, obj := range e.meta.ListUnsynced() {
			ck := cacheKey(obj.Bucket, obj.Key)
			if e.cache.Pin(ck) {
				e.wbCounter++
				seq := e.wbCounter
				e.wbSeq[ck] = seq
				e.enqueueCoalescedLocked(obj.Bucket, obj.Key, seq)
			}
		}
	}
	e.wbCond.Broadcast()
	e.wbMu.Unlock()

	e.ResumeDriveDeletions()

	e.bgMu.Lock()
	hooks := make([]func(), len(e.restoreCallbacks))
	copy(hooks, e.restoreCallbacks)
	e.bgMu.Unlock()
	for _, fn := range hooks {
		fn()
	}
	return nil
}
