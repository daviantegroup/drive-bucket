package gdrive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/daviantegroup/drive-bucket/internal/backend"
)

func (c *Client) ensureRootFolder(ctx context.Context) (string, error) {
	c.folderMu.Lock()
	defer c.folderMu.Unlock()
	if c.rootFolderID != "" {
		return c.rootFolderID, nil
	}
	id, err := c.ensureFolder(ctx, c.rootName, "")
	if err != nil {
		return "", err
	}
	c.rootFolderID = id
	return id, nil
}

func (c *Client) findFileInFolder(ctx context.Context, name, parentID string) (string, error) {
	escapedName := escapeDriveQuery(name)
	escapedParent := escapeDriveQuery(parentID)
	q := fmt.Sprintf("name='%s' and '%s' in parents and mimeType!='%s' and trashed=false", escapedName, escapedParent, folderMIME)
	u := c.filesEndpoint() + "?fields=files(id,mimeType)&orderBy=modifiedTime+desc&pageSize=5&q=" + url.QueryEscape(q)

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
		return "", fmt.Errorf("gdrive: find file %q (%d): %s", name, resp.StatusCode, string(b))
	}
	var list struct {
		Files []struct {
			ID       string `json:"id"`
			MimeType string `json:"mimeType"`
		} `json:"files"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", err
	}
	for _, f := range list.Files {
		if f.MimeType != folderMIME && f.ID != "" {
			return f.ID, nil
		}
	}
	return "", backend.ErrNotFound
}

// PutSnapshot streams an encrypted catalog snapshot into the vault root folder using resumable
// chunked upload (updating any existing snapshot file in-place via PATCH without buffering in RAM).
func (c *Client) PutSnapshot(ctx context.Context, name string, r io.Reader, totalSize int64) error {
	if err := c.reserveUploadQuota(totalSize); err != nil {
		return err
	}

	var uploadURL string
	for attempt := 0; attempt < 2; attempt++ {
		rootID, err := c.ensureRootFolder(ctx)
		if err != nil {
			c.releaseUploadQuota(totalSize)
			return err
		}

		existingID, findErr := c.findFileInFolder(ctx, name, rootID)
		if findErr != nil && !errors.Is(findErr, backend.ErrNotFound) {
			c.releaseUploadQuota(totalSize)
			return findErr
		}

		if existingID != "" {
			patchMeta := map[string]any{"name": name}
			patchURL := fmt.Sprintf("%s/%s?uploadType=resumable&fields=id", c.uploadEndpoint(), url.PathEscape(existingID))
			u, perr := c.initiateResumableUpload(ctx, http.MethodPatch, patchURL, patchMeta, "application/octet-stream", totalSize)
			if perr == nil {
				uploadURL = u
				break
			}
			if !errors.Is(perr, backend.ErrNotFound) {
				c.releaseUploadQuota(totalSize)
				return perr
			}
		}

		postMeta := map[string]any{
			"name":    name,
			"parents": []string{rootID},
		}
		u, cerr := c.initiateResumableUpload(ctx, http.MethodPost, c.uploadEndpoint()+"?uploadType=resumable&fields=id", postMeta, "application/octet-stream", totalSize)
		if cerr == nil {
			uploadURL = u
			break
		}
		if errors.Is(cerr, backend.ErrNotFound) && attempt == 0 {
			c.invalidateFolderCaches()
			continue
		}
		c.releaseUploadQuota(totalSize)
		return cerr
	}

	if _, err := c.streamResumableUpload(ctx, uploadURL, "application/octet-stream", r, totalSize); err != nil {
		c.releaseUploadQuota(totalSize)
		return err
	}
	return nil
}

// GetSnapshot downloads the named encrypted catalog snapshot from the vault root folder.
func (c *Client) GetSnapshot(ctx context.Context, name string) (io.ReadCloser, error) {
	rootID, err := c.ensureRootFolder(ctx)
	if err != nil {
		return nil, err
	}
	fileID, err := c.findFileInFolder(ctx, name, rootID)
	if err != nil {
		return nil, err
	}
	return c.GetBlob(ctx, fileID)
}
