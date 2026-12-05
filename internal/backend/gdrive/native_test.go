package gdrive

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/quota"
)

type staticTokenStore struct{ tok Token }

func (s staticTokenStore) Load(context.Context) (*Token, error) { cp := s.tok; return &cp, nil }
func (s staticTokenStore) Save(context.Context, *Token) error   { return nil }

type handlerRoundTripper struct{ h http.Handler }

func (rt handlerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestPutNativeBlobCreatesNestedFoldersAndPatchesInPlace(t *testing.T) {
	type driveItem struct {
		ID       string
		Name     string
		MIME     string
		ParentID string
		Content  []byte
	}
	var mu sync.Mutex
	items := map[string]*driveItem{}
	sessions := map[string]struct {
		targetID string
		name     string
		mime     string
		parentID string
	}{}
	seq := 0
	nextID := func(prefix string) string {
		seq++
		return fmt.Sprintf("%s-%d", prefix, seq)
	}

	const mockBase = "https://mock-drive.local"
	var patchCalls int
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		// List folders
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			q := r.URL.Query().Get("q")
			var matches []map[string]string
			for _, it := range items {
				if it.MIME != folderMIME {
					continue
				}
				if strings.Contains(q, fmt.Sprintf("name='%s'", it.Name)) {
					if it.ParentID == "" || strings.Contains(q, fmt.Sprintf("'%s' in parents", it.ParentID)) {
						matches = append(matches, map[string]string{"id": it.ID, "name": it.Name})
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"files": matches})

		// Create folder
		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files":
			var meta struct {
				Name    string   `json:"name"`
				MIME    string   `json:"mimeType"`
				Parents []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			id := nextID("fld")
			parent := ""
			if len(meta.Parents) > 0 {
				parent = meta.Parents[0]
			}
			items[id] = &driveItem{ID: id, Name: meta.Name, MIME: meta.MIME, ParentID: parent}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})

		// Initiate resumable POST (new file)
		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			var meta struct {
				Name    string   `json:"name"`
				MIME    string   `json:"mimeType"`
				Parents []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			sessID := nextID("sess")
			parent := ""
			if len(meta.Parents) > 0 {
				parent = meta.Parents[0]
			}
			sessions[sessID] = struct {
				targetID string
				name     string
				mime     string
				parentID string
			}{name: meta.Name, mime: meta.MIME, parentID: parent}
			w.Header().Set("Location", mockBase+"/upload-session/"+sessID)
			w.WriteHeader(http.StatusOK)

		// Initiate resumable PATCH (in-place overwrite)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files/"):
			patchCalls++
			id := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files/")
			if _, ok := items[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var meta struct {
				Name string `json:"name"`
				MIME string `json:"mimeType"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			sessID := nextID("sess")
			sessions[sessID] = struct {
				targetID string
				name     string
				mime     string
				parentID string
			}{targetID: id, name: meta.Name, mime: meta.MIME, parentID: items[id].ParentID}
			w.Header().Set("Location", mockBase+"/upload-session/"+sessID)
			w.WriteHeader(http.StatusOK)

		// Upload session data PUT
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/upload-session/"):
			sessID := strings.TrimPrefix(r.URL.Path, "/upload-session/")
			s, ok := sessions[sessID]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(r.Body)
			id := s.targetID
			if id == "" {
				id = nextID("file")
			}
			items[id] = &driveItem{
				ID:       id,
				Name:     s.name,
				MIME:     s.mime,
				ParentID: s.parentID,
				Content:  body,
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})

		// Download media
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			it, ok := items[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(it.Content)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	ts, err := NewTokenSourceWithStore(context.Background(), "cid", "csec", staticTokenStore{
		tok: Token{AccessToken: "test-token", Expiry: time.Now().Add(time.Hour)},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(ts, quota.New(100, 100, 1024*1024*1024), metrics.New(), "drive-bucket", 1024*1024)
	client.SetBaseURL(mockBase)
	client.httpClient = &http.Client{Transport: handlerRoundTripper{h: handler}}

	ctx := context.Background()
	v1 := []byte("plain video bytes v1")
	id1, err := client.PutNativeBlob(ctx, "media", "movies/2026/vacation.mp4", "video/mp4", "", bytes.NewReader(v1), int64(len(v1)))
	if err != nil {
		t.Fatalf("PutNativeBlob create: %v", err)
	}

	// Verify nested folder chain: drive-bucket -> media -> movies -> 2026 -> vacation.mp4
	mu.Lock()
	f1 := items[id1]
	if f1 == nil || f1.Name != "vacation.mp4" || f1.MIME != "video/mp4" || !bytes.Equal(f1.Content, v1) {
		mu.Unlock()
		t.Fatalf("unexpected created native file: %+v", f1)
	}
	var chain []string
	for cur := f1.ParentID; cur != ""; cur = items[cur].ParentID {
		chain = append([]string{items[cur].Name}, chain...)
	}
	mu.Unlock()
	if got := strings.Join(chain, "/"); got != "drive-bucket/media/movies/2026" {
		t.Fatalf("expected folder chain drive-bucket/media/movies/2026, got %q", got)
	}

	// Overwrite with existingRemoteID -> must PATCH in-place and preserve id1 (no duplicates!)
	v2 := []byte("updated video bytes v2")
	id2, err := client.PutNativeBlob(ctx, "media", "movies/2026/vacation.mp4", "video/mp4", id1, bytes.NewReader(v2), int64(len(v2)))
	if err != nil {
		t.Fatalf("PutNativeBlob overwrite: %v", err)
	}
	if id2 != id1 || patchCalls != 1 {
		t.Fatalf("expected in-place PATCH keeping id %q (patchCalls=1), got id=%q patchCalls=%d", id1, id2, patchCalls)
	}
	rc, err := client.GetBlob(ctx, id2)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, v2) {
		t.Fatalf("expected %q, got %q", v2, got)
	}

	// Simulate user deleting file directly in Drive UI -> PATCH 404 falls back to POST cleanly
	mu.Lock()
	delete(items, id2)
	mu.Unlock()
	v3 := []byte("recreated after external delete v3")
	id3, err := client.PutNativeBlob(ctx, "media", "movies/2026/vacation.mp4", "video/mp4", id2, bytes.NewReader(v3), int64(len(v3)))
	if err != nil {
		t.Fatalf("PutNativeBlob fallback after 404: %v", err)
	}
	if id3 == id2 || id3 == "" {
		t.Fatalf("expected new file id after 404 fallback, got %q", id3)
	}
}
