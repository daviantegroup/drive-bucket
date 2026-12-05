package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
)

// SetBucketRetention configures automatic TTL expiration for objects in bucket (0 disables).
func (e *Engine) SetBucketRetention(bucket string, ttl time.Duration) error {
	if e.IsSystemBucket(bucket) {
		return ErrSystemBucketProtected
	}
	secs := int64(ttl.Seconds())
	if secs < 0 {
		secs = 0
	}
	return e.meta.SetBucketRetention(bucket, secs)
}

func isDirMarkerKey(key string) bool {
	return key == ".keep" || key == ".dbkt-dir" ||
		strings.HasSuffix(key, "/.keep") || strings.HasSuffix(key, "/.dbkt-dir")
}

// SweepExpired deletes all objects whose age exceeds their bucket's configured RetentionSeconds
// (without ever deleting objects overwritten mid-sweep, directory markers, or virtual drive blocks)
// and aborts abandoned multipart uploads older than MultipartTTL.
func (e *Engine) SweepExpired(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	var deleted int
	var sweepErrs []error

	for _, b := range e.meta.ListBuckets() {
		if err := ctx.Err(); err != nil {
			sweepErrs = append(sweepErrs, err)
			return deleted, errors.Join(sweepErrs...)
		}
		if b.RetentionSeconds <= 0 || b.SystemInternal || e.IsSystemBucket(b.Name) {
			continue
		}
		cutoff := now.Add(-time.Duration(b.RetentionSeconds) * time.Second)
		objs, err := e.meta.ListObjects(b.Name, "")
		if err != nil {
			sweepErrs = append(sweepErrs, err)
			continue
		}
		for _, o := range objs {
			if err := ctx.Err(); err != nil {
				sweepErrs = append(sweepErrs, err)
				return deleted, errors.Join(sweepErrs...)
			}
			if isDirMarkerKey(o.Key) || !o.LastModified.Before(cutoff) {
				continue
			}
			removed, derr := e.deleteExpiredObject(ctx, b.Name, o)
			if derr != nil {
				sweepErrs = append(sweepErrs, derr)
				continue
			}
			if removed {
				deleted++
			}
		}
	}

	if ttl := time.Duration(e.multipartTTL.Load()); ttl > 0 {
		mpuCutoff := now.Add(-ttl)
		uploads, err := e.meta.ListMultipartUploads()
		if err != nil {
			sweepErrs = append(sweepErrs, err)
		} else {
			for _, u := range uploads {
				if err := ctx.Err(); err != nil {
					sweepErrs = append(sweepErrs, err)
					return deleted, errors.Join(sweepErrs...)
				}
				if u.CreatedAt.Before(mpuCutoff) {
					if err := e.AbortMultipart(u.UploadID); err != nil && !errors.Is(err, metadata.ErrUploadNotFound) {
						sweepErrs = append(sweepErrs, err)
					}
				}
			}
		}
	}

	return deleted, errors.Join(sweepErrs...)
}

func (e *Engine) deleteExpiredObject(ctx context.Context, bucket string, candidate metadata.ObjectMeta) (bool, error) {
	ck := cacheKey(bucket, candidate.Key)

	e.wbMu.Lock()
	if _, pending := e.wbSeq[ck]; pending {
		// A write-back upload is pending or just overwrote this key; never delete
		e.wbMu.Unlock()
		return false, nil
	}
	cur, err := e.meta.GetObject(bucket, candidate.Key)
	if err != nil {
		e.wbMu.Unlock()
		if errors.Is(err, metadata.ErrObjectNotFound) {
			return false, nil
		}
		return false, err
	}
	if !cur.LastModified.Equal(candidate.LastModified) {
		e.wbMu.Unlock()
		return false, nil
	}
	targetRemoteID := cur.RemoteID
	e.wbMu.Unlock()

	if targetRemoteID != "" {
		if err := e.backend.DeleteBlob(ctx, targetRemoteID); err != nil && !errors.Is(err, backend.ErrNotFound) && !isNotFoundErr(err) {
			return false, err
		}
	}

	e.wbMu.Lock()
	defer e.wbMu.Unlock()
	if _, pending := e.wbSeq[ck]; pending {
		return false, nil
	}
	_, removed, derr := e.meta.DeleteObjectIfUnmodified(bucket, candidate.Key, candidate.LastModified)
	if derr != nil && !errors.Is(derr, metadata.ErrObjectNotFound) {
		return false, derr
	}
	if !removed {
		return false, nil
	}
	e.cache.Unpin(ck)
	e.cache.Delete(ck)
	return true, nil
}

// RotateMasterKey re-encrypts all encrypted objects in the catalog under newCipher, updates the
// local SSD cache and remote backend blobs, and switches the engine to newCipher.
// Objects whose persisted KeyID already matches newCipher's active key-lineage tag are skipped in O(1),
// making multi-day >750 GiB rotations cleanly resumable while preserving LastModified, ETag, and UserMeta.
// Each object is staged through a temp file in the cache staging directory so memory use stays
// O(chunk) regardless of object size. The engine must not be serving traffic concurrently.
func (e *Engine) RotateMasterKey(ctx context.Context, newCipher *crypto.Cipher) (int, error) {
	if newCipher == nil {
		return 0, errors.New("engine: target cipher is required")
	}
	targetTag, err := newCipher.ProbeActiveKeyTag(ctx)
	if err != nil {
		return 0, fmt.Errorf("engine: probe target key lineage: %w", err)
	}

	var rotated int
	var skipped int

	rotateOne := func(bucket string, o metadata.ObjectMeta) error {
		tmp, err := os.CreateTemp(e.cache.StagingDir(), ".dbkt-rotate-*")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}()
		if err := tmp.Chmod(0o600); err != nil {
			return err
		}
		if _, err := e.GetObject(ctx, bucket, o.Key, tmp); err != nil {
			return fmt.Errorf("rotate read %s/%s: %w", bucket, o.Key, err)
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		origMod := o.LastModified
		_, err = e.putObject(ctx, bucket, o.Key, PutOptions{
			ContentType:          o.ContentType,
			ETagOverride:         o.ETag,
			UserMeta:             o.UserMeta,
			LastModifiedOverride: &origMod,
			cipherOverride:       newCipher,
		}, tmp)
		if err != nil {
			return fmt.Errorf("rotate write %s/%s: %w", bucket, o.Key, err)
		}
		return nil
	}

	for _, b := range e.meta.ListBuckets() {
		objs, err := e.meta.ListObjects(b.Name, "")
		if err != nil {
			return rotated, err
		}
		for _, o := range objs {
			if !o.Encrypted {
				continue // plaintext/native Drive objects do not use master key encryption
			}
			if err := ctx.Err(); err != nil {
				return rotated, err
			}
			if targetTag != "" && o.KeyID == targetTag {
				skipped++
				continue
			}
			if err := rotateOne(b.Name, o); err != nil {
				return rotated, err
			}
			rotated++
			if rotated%100 == 0 {
				e.logger.Info("key rotation progress", "rotated", rotated, "skipped", skipped)
			}
		}
	}
	if e.isWriteBackEnabled() {
		if err := e.Drain(ctx); err != nil {
			return rotated, fmt.Errorf("rotate drain pending uploads: %w", err)
		}
	}
	e.cipher = newCipher
	return rotated, nil
}
