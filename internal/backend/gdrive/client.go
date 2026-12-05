package gdrive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/quota"
)

const (
	defaultAPIBase         = "https://www.googleapis.com"
	folderMIME             = "application/vnd.google-apps.folder"
	googleChunkGranularity = 256 * 1024 // Google Drive requires resumable chunks to be multiples of 256 KiB
	defaultChunkSize       = 16 * 1024 * 1024
	maxRetries             = 5
)

// Client is a native, zero-dependency Google Drive REST API v3 BlobStore.
type Client struct {
	tokens      *TokenSource
	httpClient  *http.Client
	limiter     *quota.Limiter
	metrics     *metrics.Registry
	rootName    string
	chunkSize   int64
	apiBase     string
	backoffBase time.Duration
	chunkPool   sync.Pool

	folderMu     sync.Mutex
	rootFolderID string
	shardIDs     map[string]string
	pathIDs      map[string]string

	quotaMu      sync.Mutex
	cachedTotal  uint64
	cachedUsed   uint64
	quotaFetched time.Time
}

func newStreamingHTTPClient() *http.Client {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DialContext = (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = 90 * time.Second
	tr.ExpectContinueTimeout = 2 * time.Second
	tr.IdleConnTimeout = 90 * time.Second
	tr.MaxIdleConns = 64
	tr.MaxIdleConnsPerHost = 32
	// Intentionally omit http.Client.Timeout so multi-hour streaming downloads in GetBlob
	// are never killed after 5 minutes while dial/TLS/header phases remain strictly bounded.
	return &http.Client{Transport: tr}
}

// NewClient initializes a native Google Drive v3 client.
func NewClient(tokens *TokenSource, limiter *quota.Limiter, reg *metrics.Registry, rootFolder string, chunkSize int64) *Client {
	if chunkSize < googleChunkGranularity {
		chunkSize = defaultChunkSize
	} else if rem := chunkSize % googleChunkGranularity; rem != 0 {
		chunkSize -= rem
	}
	if reg == nil {
		reg = metrics.New()
	}
	if strings.TrimSpace(rootFolder) == "" {
		rootFolder = "drive-bucket-vault"
	}
	c := &Client{
		tokens:      tokens,
		httpClient:  newStreamingHTTPClient(),
		limiter:     limiter,
		metrics:     reg,
		rootName:    rootFolder,
		chunkSize:   chunkSize,
		apiBase:     defaultAPIBase,
		backoffBase: 500 * time.Millisecond,
		shardIDs:    make(map[string]string),
		pathIDs:     make(map[string]string),
	}
	c.chunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, c.chunkSize)
			return &b
		},
	}
	return c
}

// SetBaseURL overrides the Google API base URL (used for mock Drive API tests).
func (c *Client) SetBaseURL(u string) {
	c.apiBase = strings.TrimRight(u, "/")
}

// SetBackoffBase configures the initial exponential retry backoff (used in chaos tests).
func (c *Client) SetBackoffBase(d time.Duration) {
	if d > 0 {
		c.backoffBase = d
	}
}

func (c *Client) filesEndpoint() string  { return c.apiBase + "/drive/v3/files" }
func (c *Client) uploadEndpoint() string { return c.apiBase + "/upload/drive/v3/files" }
func (c *Client) aboutEndpoint() string  { return c.apiBase + "/drive/v3/about" }

// escapeDriveQuery escapes backslashes BEFORE single quotes per Google Drive v3 query grammar.
func escapeDriveQuery(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func (c *Client) waitLimiter(ctx context.Context) error {
	if c.limiter == nil {
		return ctx.Err()
	}
	return c.limiter.WaitAPI(ctx)
}

func (c *Client) reserveUploadQuota(n int64) error {
	if c.limiter == nil || n <= 0 {
		return nil
	}
	return c.limiter.ReserveUpload(n)
}

func (c *Client) releaseUploadQuota(n int64) {
	if c.limiter == nil || n <= 0 {
		return
	}
	c.limiter.ReleaseUpload(n)
}

// isRateLimit403 inspects a Google Drive HTTP 403 error payload and reports whether it
// represents a transient per-user/per-project API rate limit (rateLimitExceeded / userRateLimitExceeded)
// rather than a permanent permission or storageQuotaExceeded error.
func isRateLimit403(body []byte) bool {
	var apiErr struct {
		Error struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &apiErr); err == nil {
		for _, item := range apiErr.Error.Errors {
			switch item.Reason {
			case "rateLimitExceeded", "userRateLimitExceeded", "sharingRateLimitExceeded":
				return true
			case "storageQuotaExceeded", "domainPolicy", "insufficientFilePermissions":
				return false
			}
		}
	}
	s := string(body)
	return strings.Contains(s, "userRateLimitExceeded") || strings.Contains(s, "rateLimitExceeded")
}

func (c *Client) retryDelay(attempt int, resp *http.Response) time.Duration {
	if resp != nil {
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 120 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	base := c.backoffBase
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	jitterMax := max(base/2, time.Millisecond)
	return time.Duration(1<<min(attempt, 5))*base + time.Duration(rand.Int63n(int64(jitterMax)))
}

func (c *Client) sleepRetry(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) doWithRetry(ctx context.Context, buildReq func() (*http.Request, error)) (*http.Response, error) {
	var lastErr error
	refreshed401 := false

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := c.waitLimiter(ctx); err != nil {
			return nil, err
		}
		tok, err := c.tokens.AccessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		c.metrics.GDriveAPICalls.Add(1)
		resp, err := c.httpClient.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusUnauthorized && !refreshed401 {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))
				_ = resp.Body.Close()
				c.tokens.InvalidateAccessToken(tok)
				refreshed401 = true
				attempt-- // do not burn a retry budget slot on token refresh
				continue
			}

			if resp.StatusCode == http.StatusForbidden {
				peek, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
				_ = resp.Body.Close()
				if !isRateLimit403(peek) {
					resp.Body = io.NopCloser(bytes.NewReader(peek))
					return resp, nil
				}
				lastErr = fmt.Errorf("gdrive http 403 rateLimitExceeded: %s", strings.TrimSpace(string(peek)))
			} else if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return resp, nil
			} else {
				peek, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("gdrive http %d: %s", resp.StatusCode, strings.TrimSpace(string(peek)))
			}
		} else {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
		}

		if attempt == maxRetries {
			break
		}
		c.metrics.GDriveAPIRetries.Add(1)
		if err := c.sleepRetry(ctx, c.retryDelay(attempt, resp)); err != nil {
			return nil, err
		}
	}
	c.metrics.GDriveAPIErrors.Add(1)
	return nil, fmt.Errorf("gdrive: request failed after retries: %w", lastErr)
}

func (c *Client) invalidateFolderCaches() {
	c.folderMu.Lock()
	c.rootFolderID = ""
	clear(c.shardIDs)
	clear(c.pathIDs)
	c.folderMu.Unlock()
}

func (c *Client) ensureFolder(ctx context.Context, name, parentID string) (string, error) {
	escaped := escapeDriveQuery(name)
	parentClause := "'root' in parents"
	if parentID != "" {
		parentClause = fmt.Sprintf("'%s' in parents", escapeDriveQuery(parentID))
	}
	q := fmt.Sprintf("name='%s' and mimeType='%s' and %s and trashed=false", escaped, folderMIME, parentClause)
	u := c.filesEndpoint() + "?fields=files(id,name)&orderBy=createdTime&pageSize=1&q=" + url.QueryEscape(q)

	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", backend.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("gdrive: find folder %q (%d): %s", name, resp.StatusCode, string(b))
	}

	var list struct {
		Files []struct {
			ID string `json:"id"`
		} `json:"files"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", err
	}
	if len(list.Files) > 0 {
		return list.Files[0].ID, nil
	}

	meta := map[string]any{
		"name":     name,
		"mimeType": folderMIME,
	}
	if parentID != "" {
		meta["parents"] = []string{parentID}
	}
	raw, _ := json.Marshal(meta)

	createResp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.filesEndpoint()+"?fields=id", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return "", err
	}
	defer createResp.Body.Close()
	if createResp.StatusCode == http.StatusNotFound {
		return "", backend.ErrNotFound
	}
	if createResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		return "", fmt.Errorf("gdrive: create folder %q (%d): %s", name, createResp.StatusCode, string(b))
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		return "", err
	}
	return created.ID, nil
}

func (c *Client) parentForBlob(ctx context.Context, blobName string) (string, error) {
	shard := "00"
	if len(blobName) >= 2 {
		shard = blobName[:2]
	}

	for attempt := 0; attempt < 2; attempt++ {
		c.folderMu.Lock()
		if c.rootFolderID == "" {
			id, err := c.ensureFolder(ctx, c.rootName, "")
			if err != nil {
				c.folderMu.Unlock()
				return "", err
			}
			c.rootFolderID = id
		}
		if id, ok := c.shardIDs[shard]; ok {
			c.folderMu.Unlock()
			return id, nil
		}
		id, err := c.ensureFolder(ctx, shard, c.rootFolderID)
		if err == nil {
			c.shardIDs[shard] = id
			c.folderMu.Unlock()
			return id, nil
		}
		// If cached rootFolderID was deleted in Drive UI (404), clear cache and retry once
		if errors.Is(err, backend.ErrNotFound) && attempt == 0 {
			c.rootFolderID = ""
			clear(c.shardIDs)
			clear(c.pathIDs)
			c.folderMu.Unlock()
			continue
		}
		c.folderMu.Unlock()
		return "", err
	}
	return "", backend.ErrNotFound
}

// ensureFolderPath resolves and caches a nested folder path under c.rootName
// (e.g. ["media", "movies", "2026"]) for human-browsable plaintext buckets.
func (c *Client) ensureFolderPath(ctx context.Context, segments []string) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		c.folderMu.Lock()
		if c.rootFolderID == "" {
			id, err := c.ensureFolder(ctx, c.rootName, "")
			if err != nil {
				c.folderMu.Unlock()
				return "", err
			}
			c.rootFolderID = id
		}
		parentID := c.rootFolderID
		var curPath string
		var stepErr error
		for _, seg := range segments {
			if seg == "" {
				continue
			}
			if curPath == "" {
				curPath = seg
			} else {
				curPath += "/" + seg
			}
			if cached, ok := c.pathIDs[curPath]; ok {
				parentID = cached
				continue
			}
			id, err := c.ensureFolder(ctx, seg, parentID)
			if err != nil {
				stepErr = err
				break
			}
			c.pathIDs[curPath] = id
			parentID = id
		}
		if stepErr == nil {
			c.folderMu.Unlock()
			return parentID, nil
		}
		if errors.Is(stepErr, backend.ErrNotFound) && attempt == 0 {
			c.rootFolderID = ""
			clear(c.shardIDs)
			clear(c.pathIDs)
			c.folderMu.Unlock()
			continue
		}
		c.folderMu.Unlock()
		return "", stepErr
	}
	return "", backend.ErrNotFound
}

// PutBlob performs a Google Drive resumable chunked upload into a sharded subfolder.
func (c *Client) PutBlob(ctx context.Context, name string, r io.Reader, totalSize int64) (string, error) {
	if err := c.reserveUploadQuota(totalSize); err != nil {
		return "", err
	}

	var uploadURL string
	for attempt := 0; attempt < 2; attempt++ {
		parentID, err := c.parentForBlob(ctx, name)
		if err != nil {
			c.releaseUploadQuota(totalSize)
			return "", err
		}
		meta := map[string]any{
			"name":    name,
			"parents": []string{parentID},
		}
		uploadURL, err = c.initiateResumableUpload(ctx, http.MethodPost, c.uploadEndpoint()+"?uploadType=resumable&fields=id", meta, "application/octet-stream", totalSize)
		if err == nil {
			break
		}
		if errors.Is(err, backend.ErrNotFound) && attempt == 0 {
			// Cached shard folder was removed externally in Drive; invalidate cache and recreate
			c.invalidateFolderCaches()
			continue
		}
		c.releaseUploadQuota(totalSize)
		return "", err
	}

	id, err := c.streamResumableUpload(ctx, uploadURL, "application/octet-stream", r, totalSize)
	if err != nil {
		c.releaseUploadQuota(totalSize)
		return "", err
	}
	return id, nil
}

// PutNativeBlob uploads an unencrypted file into human-browsable nested Google Drive folders
// (<root_folder>/<bucket>/<dir>/<filename>) with its real MIME type. Updates existing Drive files
// in-place (PATCH) to avoid duplicate filenames.
func (c *Client) PutNativeBlob(ctx context.Context, bucket, key, contentType, existingRemoteID string, r io.Reader, totalSize int64) (string, error) {
	if err := c.reserveUploadQuota(totalSize); err != nil {
		return "", err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	cleanKey := strings.TrimPrefix(path.Clean("/"+key), "/")
	dir, filename := path.Split(cleanKey)
	if filename == "" {
		filename = "object"
	}

	var uploadURL string
	var err error
	if existingRemoteID != "" {
		meta := map[string]any{
			"name":     filename,
			"mimeType": contentType,
		}
		patchURL := fmt.Sprintf("%s/%s?uploadType=resumable&fields=id", c.uploadEndpoint(), url.PathEscape(existingRemoteID))
		uploadURL, err = c.initiateResumableUpload(ctx, http.MethodPatch, patchURL, meta, contentType, totalSize)
		if err != nil && !errors.Is(err, backend.ErrNotFound) {
			c.releaseUploadQuota(totalSize)
			return "", err
		}
	}

	if uploadURL == "" {
		segments := []string{bucket}
		for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
			if part != "" {
				segments = append(segments, part)
			}
		}
		for attempt := 0; attempt < 2; attempt++ {
			parentID, perr := c.ensureFolderPath(ctx, segments)
			if perr != nil {
				c.releaseUploadQuota(totalSize)
				return "", perr
			}

			// Deduplicate: if a non-folder file with filename already exists in parentID, PATCH it in-place
			if foundID, ferr := c.findFileInFolder(ctx, filename, parentID); ferr == nil && foundID != "" {
				patchMeta := map[string]any{
					"name":     filename,
					"mimeType": contentType,
				}
				patchURL := fmt.Sprintf("%s/%s?uploadType=resumable&fields=id", c.uploadEndpoint(), url.PathEscape(foundID))
				uploadURL, err = c.initiateResumableUpload(ctx, http.MethodPatch, patchURL, patchMeta, contentType, totalSize)
				if err == nil {
					break
				}
				if !errors.Is(err, backend.ErrNotFound) {
					c.releaseUploadQuota(totalSize)
					return "", err
				}
			}

			meta := map[string]any{
				"name":     filename,
				"parents":  []string{parentID},
				"mimeType": contentType,
			}
			uploadURL, err = c.initiateResumableUpload(ctx, http.MethodPost, c.uploadEndpoint()+"?uploadType=resumable&fields=id", meta, contentType, totalSize)
			if err == nil {
				break
			}
			if errors.Is(err, backend.ErrNotFound) && attempt == 0 {
				c.invalidateFolderCaches()
				continue
			}
			c.releaseUploadQuota(totalSize)
			return "", err
		}
	}

	id, err := c.streamResumableUpload(ctx, uploadURL, contentType, r, totalSize)
	if err != nil {
		c.releaseUploadQuota(totalSize)
		return "", err
	}
	return id, nil
}

func (c *Client) initiateResumableUpload(ctx context.Context, method, endpoint string, meta map[string]any, contentType string, totalSize int64) (string, error) {
	metaBytes, _ := json.Marshal(meta)
	initResp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(metaBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("X-Upload-Content-Type", contentType)
		if totalSize >= 0 {
			req.Header.Set("X-Upload-Content-Length", fmt.Sprintf("%d", totalSize))
		}
		return req, nil
	})
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, initResp.Body)
	_ = initResp.Body.Close()

	if initResp.StatusCode == http.StatusNotFound {
		return "", backend.ErrNotFound
	}
	if initResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gdrive: initiate resumable upload failed: status %d", initResp.StatusCode)
	}
	uploadURL := initResp.Header.Get("Location")
	if uploadURL == "" {
		return "", errors.New("gdrive: missing resumable upload Location header")
	}
	return uploadURL, nil
}

// parseCommittedBytesFrom308 parses Google Drive's "Range: bytes=0-<lastByte>" header on 308 responses,
// returning the total number of bytes committed on the server (lastByte + 1).
func parseCommittedBytesFrom308(rangeHdr string) (int64, bool) {
	rangeHdr = strings.TrimSpace(rangeHdr)
	if rangeHdr == "" {
		return 0, false
	}
	rangeHdr = strings.TrimPrefix(rangeHdr, "bytes=")
	_, endStr, ok := strings.Cut(rangeHdr, "-")
	if !ok {
		return 0, false
	}
	lastByte, err := strconv.ParseInt(strings.TrimSpace(endStr), 10, 64)
	if err != nil || lastByte < 0 {
		return 0, false
	}
	return lastByte + 1, true
}

func decodeUploadedFileID(body []byte) (string, error) {
	var result struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("gdrive: decode upload result: %w", err)
	}
	if result.ID == "" {
		return "", errors.New("gdrive: upload completed without file id")
	}
	return result.ID, nil
}

// probeResumableOffset queries Google Drive ("Content-Range: bytes */totalSize") after a mid-chunk
// network reset or 5xx error to learn either the exact committed byte offset (308) or final file ID (200/201).
func (c *Client) probeResumableOffset(ctx context.Context, uploadURL string, totalSize int64) (committedBytes int64, doneID string, err error) {
	if err := c.waitLimiter(ctx); err != nil {
		return 0, "", err
	}
	tok, err := c.tokens.AccessToken(ctx)
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
	req.ContentLength = 0

	c.metrics.GDriveAPICalls.Add(1)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		id, derr := decodeUploadedFileID(body)
		return totalSize, id, derr
	case http.StatusPermanentRedirect: // 308 Resume Incomplete
		if committed, ok := parseCommittedBytesFrom308(resp.Header.Get("Range")); ok {
			return committed, "", nil
		}
		// Per Google Drive spec, 308 with no Range header on a status probe means 0 bytes received so far
		return 0, "", nil
	case http.StatusNotFound, http.StatusGone:
		return 0, "", fmt.Errorf("%w: resumable upload session expired (%d)", backend.ErrNotFound, resp.StatusCode)
	default:
		return 0, "", fmt.Errorf("gdrive: probe upload offset HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

func (c *Client) acquireUploadBuffer(totalSize int64) ([]byte, func()) {
	if totalSize >= 0 && totalSize <= googleChunkGranularity {
		sz := int(totalSize)
		if sz <= 0 {
			sz = 1
		}
		return make([]byte, sz), func() {}
	}
	bp := c.chunkPool.Get().(*[]byte)
	return *bp, func() { c.chunkPool.Put(bp) }
}

func (c *Client) streamResumableUpload(ctx context.Context, uploadURL, contentType string, r io.Reader, totalSize int64) (string, error) {
	buf, releaseBuf := c.acquireUploadBuffer(totalSize)
	defer releaseBuf()

	var chunkBaseOffset int64
	for {
		var n int
		var readErr error
		if totalSize == 0 {
			n = 0
			readErr = io.EOF
		} else {
			n, readErr = io.ReadFull(r, buf)
			if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
				return "", readErr
			}
			if n == 0 && chunkBaseOffset >= totalSize && totalSize > 0 {
				return "", errors.New("gdrive: stream ended after expected totalSize without server completion")
			}
		}

		isFinalChunk := totalSize == 0 || errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) || (chunkBaseOffset+int64(n) >= totalSize)

		var inChunkPos int64
		refreshed401 := false
		var lastErr error

		for attempt := 0; attempt <= maxRetries; {
			if err := c.waitLimiter(ctx); err != nil {
				return "", err
			}
			tok, err := c.tokens.AccessToken(ctx)
			if err != nil {
				return "", err
			}

			slice := buf[inChunkPos:n]
			var contentRange string
			if totalSize == 0 {
				contentRange = "bytes */0"
			} else {
				startByte := chunkBaseOffset + inChunkPos
				endByte := chunkBaseOffset + int64(n) - 1
				contentRange = fmt.Sprintf("bytes %d-%d/%d", startByte, endByte, totalSize)
			}

			var bodyReader io.Reader
			if len(slice) > 0 {
				bodyReader = bytes.NewReader(slice)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bodyReader)
			if err != nil {
				return "", err
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", contentType)
			req.Header.Set("Content-Range", contentRange)
			req.ContentLength = int64(len(slice))

			c.metrics.GDriveAPICalls.Add(1)
			resp, doErr := c.httpClient.Do(req)
			var respBody []byte
			if resp != nil {
				respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 16*1024))
				_ = resp.Body.Close()
			}

			if doErr == nil {
				switch {
				case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
					id, derr := decodeUploadedFileID(respBody)
					if derr != nil {
						return "", derr
					}
					rem := int64(n) - inChunkPos
					if rem > 0 {
						c.metrics.BytesUploaded.Add(uint64(rem))
					}
					return id, nil

				case resp.StatusCode == http.StatusPermanentRedirect: // 308 Resume Incomplete
					committed := chunkBaseOffset + int64(n)
					if hdrCommitted, hasRange := parseCommittedBytesFrom308(resp.Header.Get("Range")); hasRange {
						committed = hdrCommitted
					}
					if committed < chunkBaseOffset+inChunkPos {
						committed = chunkBaseOffset + inChunkPos
					}
					if committed > chunkBaseOffset+int64(n) {
						committed = chunkBaseOffset + int64(n)
					}
					delta := committed - (chunkBaseOffset + inChunkPos)
					if delta > 0 {
						c.metrics.BytesUploaded.Add(uint64(delta))
						inChunkPos += delta
					}
					if inChunkPos >= int64(n) {
						if isFinalChunk {
							// Final chunk returned 308 even after full bytes were sent
							lastErr = errors.New("gdrive: unexpected 308 on completed final chunk")
							break
						}
						goto nextChunk
					}
					// Server committed a partial prefix of buf[:n]; send the remaining suffix immediately
					if delta > 0 {
						attempt = 0
						continue
					}
					lastErr = errors.New("gdrive: 308 response made zero byte progress")

				case resp.StatusCode == http.StatusUnauthorized && !refreshed401:
					c.tokens.InvalidateAccessToken(tok)
					refreshed401 = true
					continue

				case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
					return "", fmt.Errorf("gdrive: resumable upload session terminated (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))

				case resp.StatusCode == http.StatusForbidden && !isRateLimit403(respBody):
					return "", fmt.Errorf("gdrive: chunk upload forbidden (403): %s", strings.TrimSpace(string(respBody)))

				case resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusForbidden && resp.StatusCode < 500:
					return "", fmt.Errorf("gdrive: chunk upload failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))

				default:
					lastErr = fmt.Errorf("gdrive: chunk upload HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
				}
			} else {
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				lastErr = doErr
			}

			if attempt == maxRetries {
				break
			}
			c.metrics.GDriveAPIRetries.Add(1)
			if err := c.sleepRetry(ctx, c.retryDelay(attempt, resp)); err != nil {
				return "", err
			}
			attempt++

			// Probe session offset via "bytes */totalSize" so mid-chunk TCP drops resume from exact server offset
			if totalSize > 0 {
				committed, doneID, perr := c.probeResumableOffset(ctx, uploadURL, totalSize)
				if perr == nil {
					if doneID != "" {
						rem := int64(n) - inChunkPos
						if rem > 0 {
							c.metrics.BytesUploaded.Add(uint64(rem))
						}
						return doneID, nil
					}
					if committed > chunkBaseOffset+inChunkPos {
						if committed > chunkBaseOffset+int64(n) {
							committed = chunkBaseOffset + int64(n)
						}
						delta := committed - (chunkBaseOffset + inChunkPos)
						c.metrics.BytesUploaded.Add(uint64(delta))
						inChunkPos += delta
						if inChunkPos >= int64(n) && !isFinalChunk {
							goto nextChunk
						}
					}
				} else if errors.Is(perr, backend.ErrNotFound) {
					return "", perr
				}
			}
		}

		c.metrics.GDriveAPIErrors.Add(1)
		return "", fmt.Errorf("gdrive: chunk upload failed after retries: %w", lastErr)

	nextChunk:
		chunkBaseOffset += int64(n)
	}
}

// GetBlob streams the blob from Google Drive.
func (c *Client) GetBlob(ctx context.Context, remoteID string) (io.ReadCloser, error) {
	u := fmt.Sprintf("%s/%s?alt=media", c.filesEndpoint(), url.PathEscape(remoteID))
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, backend.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("gdrive: download %q (%d): %s", remoteID, resp.StatusCode, string(b))
	}
	return &countingReadCloser{rc: resp.Body, counter: &c.metrics.BytesDownloaded}, nil
}

// DeleteBlob permanently deletes remoteID from Google Drive.
func (c *Client) DeleteBlob(ctx context.Context, remoteID string) error {
	u := fmt.Sprintf("%s/%s", c.filesEndpoint(), url.PathEscape(remoteID))
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("gdrive: delete %q (%d): %s", remoteID, resp.StatusCode, string(b))
}

// Ping validates credentials and Drive API reachability.
func (c *Client) Ping(ctx context.Context) error {
	_, _, err := c.StorageQuota(ctx)
	return err
}

// StorageQuota queries Google Drive's /about?fields=storageQuota (cached for 5 minutes)
// so FUSE3 df -h and NBD automatically reflect any user's actual Drive tier (15 GB, 2 TB, 20 TB, etc.).
func (c *Client) StorageQuota(ctx context.Context) (uint64, uint64, error) {
	c.quotaMu.Lock()
	if !c.quotaFetched.IsZero() && time.Since(c.quotaFetched) < 5*time.Minute && c.cachedTotal > 0 {
		total, used := c.cachedTotal, c.cachedUsed
		c.quotaMu.Unlock()
		return total, used, nil
	}
	c.quotaMu.Unlock()

	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, c.aboutEndpoint()+"?fields=user,storageQuota", nil)
	})
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, 0, fmt.Errorf("gdrive: about/storageQuota failed (%d): %s", resp.StatusCode, string(b))
	}

	var about struct {
		StorageQuota struct {
			Limit string `json:"limit"`
			Usage string `json:"usage"`
		} `json:"storageQuota"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&about); err != nil {
		return 0, 0, fmt.Errorf("gdrive: decode storageQuota: %w", err)
	}
	limit, _ := strconv.ParseUint(about.StorageQuota.Limit, 10, 64)
	usage, _ := strconv.ParseUint(about.StorageQuota.Usage, 10, 64)
	if limit == 0 {
		// Unlimited/pooled Workspace accounts omit limit; fall back to 1 PiB virtual ceiling
		limit = 1 << 50
	}

	c.quotaMu.Lock()
	c.cachedTotal = limit
	c.cachedUsed = usage
	c.quotaFetched = time.Now()
	c.quotaMu.Unlock()
	return limit, usage, nil
}

type countingReadCloser struct {
	rc      io.ReadCloser
	counter interface{ Add(uint64) uint64 }
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.counter.Add(uint64(n))
	}
	return n, err
}

func (c *countingReadCloser) Close() error { return c.rc.Close() }
