package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/backend/memory"
	"github.com/daviantegroup/drive-bucket/internal/cache"
	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/engine"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/metrics"
	"github.com/daviantegroup/drive-bucket/internal/nbd"
)

func TestWebUIVirtualDrivesStrictPoolCRUD(t *testing.T) {
	dir := t.TempDir()
	key, _ := crypto.GenerateMasterKey()
	c, _ := crypto.New(key)
	meta, _ := metadata.Open(filepath.Join(dir, "catalog.json"))
	t.Cleanup(func() { _ = meta.Close() })
	lru, _ := cache.NewDiskLRU(filepath.Join(dir, "cache"), 16*1024*1024)
	reg := metrics.New()
	eng := engine.New(c, meta, lru, memory.New(), reg)
	eng.SetMaxStorageBytes(100 * 1024 * 1024) // 100 MiB strict pool

	nbdSrv := nbd.NewMultiServer(eng, nil)
	fsys := fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}}
	uiSrv, err := newWithFS(eng, reg, Config{
		Username:      "admin",
		Password:      "super-secure-pass-123",
		NBDEnabled:    true,
		NBDListenAddr: "0.0.0.0:10809",
		NBDPublicHost: "172.16.0.2",
		NBDBlockSize:  1024 * 1024,
		NBDServer:     nbdSrv,
	}, fsys)
	if err != nil {
		t.Fatal(err)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"super-secure-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set(csrfHeaderName, csrfHeaderValue)
	loginRec := httptest.NewRecorder()
	uiSrv.ServeHTTP(loginRec, loginReq)
	cookie := loginRec.Result().Cookies()[0]

	apiDo := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://console.local"+path, strings.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, csrfHeaderValue)
		req.Header.Set(csrfTokenHeader, sessionCSRFToken(uiSrv, cookie))
		rec := httptest.NewRecorder()
		uiSrv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create 60 MiB drive
	r1 := apiDo(http.MethodPost, "/api/drives", `{"name":"vm1-data","size_bytes":62914560,"allowed_ips":["172.16.0.10"],"notes":"VM-1"}`)
	if r1.Code != http.StatusCreated {
		t.Fatalf("create vm1-data: %d %s", r1.Code, r1.Body.String())
	}

	// 2. Over-committing 50 MiB more (60 + 50 > 100 MiB) MUST fail with 409 Conflict
	rOver := apiDo(http.MethodPost, "/api/drives", `{"name":"vm2-over","size_bytes":52428800}`)
	if rOver.Code != http.StatusConflict {
		t.Fatalf("expected 409 on over-commit, got %d %s", rOver.Code, rOver.Body.String())
	}

	// 3. Lowering storage cap below allocated (50 MiB < 60 MiB) MUST fail with 409
	rCap := apiDo(http.MethodPost, "/api/storage/cap", `{"max_storage_bytes":52428800}`)
	if rCap.Code != http.StatusConflict {
		t.Fatalf("expected 409 lowering cap below allocated, got %d %s", rCap.Code, rCap.Body.String())
	}

	// 4. Grow vm1-data to 80 MiB (fits in 100 MiB pool) + update allowed_ips
	rGrow := apiDo(http.MethodPut, "/api/drives/vm1-data", `{"size_bytes":83886080,"has_ips":true,"allowed_ips":["172.16.0.10","172.16.0.11"]}`)
	if rGrow.Code != http.StatusOK {
		t.Fatalf("grow vm1-data: %d %s", rGrow.Code, rGrow.Body.String())
	}

	// 5. Shrinking vm1-data back to 40 MiB MUST fail with 400
	rShrink := apiDo(http.MethodPut, "/api/drives/vm1-data", `{"size_bytes":41943040}`)
	if rShrink.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on shrink, got %d", rShrink.Code)
	}

	// 6. List drives confirms pool accounting: 100 MiB total, 80 MiB allocated, 20 MiB unallocated
	rList := apiDo(http.MethodGet, "/api/drives", "")
	if rList.Code != http.StatusOK {
		t.Fatalf("list drives: %d", rList.Code)
	}
	var listResp struct {
		Pool       engine.PoolSummary `json:"pool"`
		NBDEnabled bool               `json:"nbd_enabled"`
		NBDHost    string             `json:"nbd_host"`
		NBDPort    string             `json:"nbd_port"`
		Drives     []driveResponse    `json:"drives"`
	}
	_ = json.Unmarshal(rList.Body.Bytes(), &listResp)
	if !listResp.NBDEnabled || listResp.NBDHost != "172.16.0.2" || listResp.NBDPort != "10809" {
		t.Fatalf("unexpected NBD metadata: %+v", listResp)
	}
	if listResp.Pool.AllocatedBytes != 83886080 || listResp.Pool.UnallocatedBytes != 100*1024*1024-83886080 {
		t.Fatalf("unexpected pool accounting: %+v", listResp.Pool)
	}
	if len(listResp.Drives) != 1 || len(listResp.Drives[0].AllowedIPs) != 2 {
		t.Fatalf("unexpected drives list: %+v", listResp.Drives)
	}

	// 7. Delete drive returns 202 Accepted immediately, frees allocated pool quota, and purges in background
	rDel := apiDo(http.MethodDelete, "/api/drives/vm1-data", "")
	if rDel.Code != http.StatusAccepted {
		t.Fatalf("delete drive: expected 202 Accepted, got %d %s", rDel.Code, rDel.Body.String())
	}
	if eng.TotalAllocatedDriveBytes() != 0 {
		t.Fatalf("expected 0 allocated bytes immediately after async delete, got %d", eng.TotalAllocatedDriveBytes())
	}
	// Wait for background purge to finish removing the drive record
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := eng.GetVirtualDrive("vm1-data"); err == metadata.ErrDriveNotFound {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := eng.GetVirtualDrive("vm1-data"); err != metadata.ErrDriveNotFound {
		t.Fatalf("expected vm1-data to be purged in background, err=%v", err)
	}
	eng.Close()
}
