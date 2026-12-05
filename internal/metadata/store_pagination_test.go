package metadata

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSQLiteConnectionPoolPragmasPermissionsAndClosedStoreSafety(t *testing.T) {
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "catalog.db")
	s, err := Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dbFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 on catalog.db, got %04o", perm)
		}
	}

	// Verify all 8 concurrent reader pool connections carry foreign_keys=1, busy_timeout=5000, query_only=1
	var wg sync.WaitGroup
	errCh := make(chan error, readPoolMaxConns)
	barrier := make(chan struct{})
	ready := make(chan struct{}, readPoolMaxConns)

	for i := 0; i < readPoolMaxConns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := s.rdb.Conn(t.Context())
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			ready <- struct{}{}
			<-barrier

			var fk, bt, qo int
			if err := conn.QueryRowContext(t.Context(), `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
				errCh <- fmt.Errorf("reader foreign_keys=%d err=%v", fk, err)
				return
			}
			if err := conn.QueryRowContext(t.Context(), `PRAGMA busy_timeout`).Scan(&bt); err != nil || bt != 5000 {
				errCh <- fmt.Errorf("reader busy_timeout=%d err=%v", bt, err)
				return
			}
			if err := conn.QueryRowContext(t.Context(), `PRAGMA query_only`).Scan(&qo); err != nil || qo != 1 {
				errCh <- fmt.Errorf("reader query_only=%d err=%v", qo, err)
				return
			}
		}()
	}
	for i := 0; i < readPoolMaxConns; i++ {
		<-ready
	}
	close(barrier)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify ExportSnapshotToFile produces a 0600 file on POSIX
	snapPath := filepath.Join(dir, "export.snap.db")
	if err := s.ExportSnapshotToFile(snapPath); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(snapPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on exported snapshot, got %v (err=%v)", fi.Mode().Perm(), err)
		}
	}

	// Verify Close() makes all operations fail cleanly with ErrStoreClosed instead of panicking
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBucket("after-close"); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed after Close, got %v", err)
	}
	if _, err := s.GetObject("b", "k"); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed from GetObject after Close, got %v", err)
	}
	if _, err := s.ListObjectsPage("b", "", "", "", 10); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed from ListObjectsPage after Close, got %v", err)
	}
	if s.TotalUsedBytes() != 0 || s.NonDriveUsedBytes() != 0 || len(s.ListBuckets()) != 0 {
		t.Fatal("expected zero/empty values from read helpers after Close")
	}
}

func TestBucketStatsTriggersExactAcrossMutationsAndLegacyRebuild(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "catalog.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.CreateBucket("photos"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBucket("nbd-vm1"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDrive(VirtualDrive{
		Name:      "vm1",
		Bucket:    "nbd-vm1",
		SizeBytes: 64 * 1024 * 1024,
		BlockSize: 4 * 1024 * 1024,
	}); err != nil {
		t.Fatal(err)
	}

	// Insert regular objects, directory markers (.keep, sub/.dbkt-dir), and uppercase .KEEP (not a marker!)
	mustPut := func(b, k string, sz int64) {
		t.Helper()
		if err := s.PutObject(ObjectMeta{Bucket: b, Key: k, Size: sz, CipherSize: sz, Synced: true}); err != nil {
			t.Fatal(err)
		}
	}
	mustPut("photos", "a.jpg", 1000)
	mustPut("photos", "b.jpg", 2500)
	mustPut("photos", ".keep", 0)
	mustPut("photos", "album/.keep", 4)     // marker: counts in TotalUsedBytes, excluded from AllBucketSummaries
	mustPut("photos", "album/.dbkt-dir", 0) // marker
	mustPut("photos", "album/.KEEP", 500)   // NOT a marker (case-sensitive!)
	mustPut("nbd-vm1", "block/00000001", 4096)

	if got := s.BucketUsedBytes("photos"); got != 4004 {
		t.Fatalf("BucketUsedBytes(photos) = %d, want 4004", got)
	}
	if got := s.TotalUsedBytes(); got != 4004+4096 {
		t.Fatalf("TotalUsedBytes = %d, want %d", got, 4004+4096)
	}
	if got := s.NonDriveUsedBytes(); got != 4004 {
		t.Fatalf("NonDriveUsedBytes = %d, want 4004", got)
	}
	sum := s.AllBucketSummaries()["photos"]
	if sum.ObjectCount != 3 || sum.TotalBytes != 4000 {
		t.Fatalf("AllBucketSummaries[photos] = %+v, want {ObjectCount:3 TotalBytes:4000}", sum)
	}

	// Overwrite b.jpg (2500 -> 600) and delete a.jpg (1000)
	mustPut("photos", "b.jpg", 600)
	if _, err := s.DeleteObject("photos", "a.jpg"); err != nil {
		t.Fatal(err)
	}
	if got := s.BucketUsedBytes("photos"); got != 1104 {
		t.Fatalf("post-update/delete BucketUsedBytes(photos) = %d, want 1104", got)
	}
	sum = s.AllBucketSummaries()["photos"]
	if sum.ObjectCount != 2 || sum.TotalBytes != 1100 {
		t.Fatalf("post-update/delete AllBucketSummaries[photos] = %+v, want {ObjectCount:2 TotalBytes:1100}", sum)
	}

	// Simulate an older v0.2.0 DB whose bucket_stats flag is cleared and bucket_stats wiped
	_, _ = s.wdb.Exec(`DELETE FROM bucket_stats; DELETE FROM kv_config WHERE k = ?`, bucketStatsSchemaFlag)
	_ = s.Close()

	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got := s2.BucketUsedBytes("photos"); got != 1104 {
		t.Fatalf("rebuilt BucketUsedBytes(photos) = %d, want 1104", got)
	}
	sum2 := s2.AllBucketSummaries()["photos"]
	if sum2.ObjectCount != 2 || sum2.TotalBytes != 1100 {
		t.Fatalf("rebuilt AllBucketSummaries[photos] = %+v, want {ObjectCount:2 TotalBytes:1100}", sum2)
	}
}

// oracleListPage computes the exact S3 UTF-8 byte-ordered pagination result in pure Go as ground truth.
func oracleListPage(allKeys []string, prefix, delimiter, startAfter string, maxKeys int) ([]string, []string, bool, string) {
	if maxKeys <= 0 {
		return nil, nil, false, ""
	}
	type item struct {
		key  string
		isCP bool
	}
	seenCP := make(map[string]bool)
	var items []item
	for _, k := range allKeys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if delimiter != "" {
			rest := k[len(prefix):]
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := prefix + rest[:idx+len(delimiter)]
				if startAfter != "" && cp <= startAfter {
					continue
				}
				if !seenCP[cp] {
					seenCP[cp] = true
					items = append(items, item{key: cp, isCP: true})
				}
				continue
			}
		}
		if startAfter != "" && k <= startAfter {
			continue
		}
		items = append(items, item{key: k, isCP: false})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].key < items[j].key })

	truncated := len(items) > maxKeys
	if truncated {
		items = items[:maxKeys]
	}
	var objs, cps []string
	var nextToken string
	for _, it := range items {
		if it.isCP {
			cps = append(cps, it.key)
		} else {
			objs = append(objs, it.key)
		}
		nextToken = it.key
	}
	if !truncated {
		nextToken = ""
	}
	return objs, cps, truncated, nextToken
}

func TestListObjectsUTF8And0xFFBoundariesAndIndexPlan(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateBucket("utf8-bkt"); err != nil {
		t.Fatal(err)
	}

	// Verify SQLite query planner uses PRIMARY KEY B-tree search (never full table SCAN)
	var id, parent, notused int
	var detail string
	if err := s.rdb.QueryRow(`
		EXPLAIN QUERY PLAN
		SELECT bucket, obj_key FROM objects
		WHERE bucket = 'utf8-bkt' AND obj_key >= 'a' AND obj_key < 'b'
		ORDER BY obj_key ASC LIMIT 10`).Scan(&id, &parent, &notused, &detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToUpper(detail), "SEARCH") {
		t.Fatalf("expected PRIMARY KEY B-tree SEARCH plan, got: %s", detail)
	}

	keys := []string{
		"a",
		"a/1",
		"a/2",
		"a0",
		"café/1",
		"café/2",
		"cafê/1",
		"test_\u00bf",       // c2 bf (trailing 0xbf continuation byte!)
		"test_\u00bf/alpha", // c2 bf 2f ...
		"test_\u00bf/beta",
		"test_\u00c0",       // c3 80 (next Unicode code point)
		"u2_\u07ff/x",       // df bf
		"u2_\u0800/x",       // e0 a0 80
		"u3_\ufffd/x",       // ef bf bd
		"u3_\uffff/x",       // ef bf bf
		"🔥/a",               // f0 9f 94 a5
		"🔥/b",
		"😀/a",
		"日本語/ログ/1.txt",
		"日本語/ログ/2.txt",
		"a\xff",
		"a\xff/sub1",
		"a\xff/sub2",
		"a\xff\xff",
		"b\x80",
		"\xff",
		"\xff/child",
		"\xff\xff",
		"\xff\xff/deep",
		"\xff\xff\xff",
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := s.PutObject(ObjectMeta{Bucket: "utf8-bkt", Key: k, Size: 1, CipherSize: 1, Synced: true}); err != nil {
			t.Fatalf("PutObject(%x): %v", k, err)
		}
	}

	prefixes := []string{
		"", "a", "a/", "café", "test_\u00bf", "test_\u00bf/", "u2_\u07ff", "u3_\uffff",
		"🔥", "🔥/", "日本語/", "a\xff", "a\xff/", "\xff", "\xff\xff", "\xff\xff\xff",
	}
	delimiters := []string{"", "/", "\xff"}
	pageSizes := []int{1, 2, 3, 5, 50}

	for _, pfx := range prefixes {
		// 1. Verify full ListObjects matches exact strings.HasPrefix
		gotList, err := s.ListObjects("utf8-bkt", pfx)
		if err != nil {
			t.Fatalf("ListObjects(prefix=%x): %v", pfx, err)
		}
		var gotKeys []string
		for _, o := range gotList {
			gotKeys = append(gotKeys, o.Key)
		}
		wantKeys, _, _, _ := oracleListPage(keys, pfx, "", "", len(keys)+10)
		if !reflect.DeepEqual(gotKeys, wantKeys) {
			t.Fatalf("ListObjects(prefix=%x) mismatch:\ngot:  %x\nwant: %x", pfx, gotKeys, wantKeys)
		}

		// 2. Verify multi-page ListObjectsPage matches oracle across every delimiter and page size
		for _, delim := range delimiters {
			for _, maxK := range pageSizes {
				var allGotObjs, allGotCPs []string
				token := ""
				pages := 0
				for {
					pages++
					if pages > len(keys)+5 {
						t.Fatalf("infinite pagination loop on prefix=%x delim=%x maxK=%d", pfx, delim, maxK)
					}
					p, err := s.ListObjectsPage("utf8-bkt", pfx, delim, token, maxK)
					if err != nil {
						t.Fatalf("ListObjectsPage(pfx=%x delim=%x tok=%x maxK=%d): %v", pfx, delim, token, maxK, err)
					}
					wObjs, wCPs, wTrunc, wTok := oracleListPage(keys, pfx, delim, token, maxK)
					var pageObjs []string
					for _, o := range p.Objects {
						pageObjs = append(pageObjs, o.Key)
					}
					if !reflect.DeepEqual(pageObjs, wObjs) || !reflect.DeepEqual(p.CommonPrefixes, wCPs) ||
						p.IsTruncated != wTrunc || p.NextContinuationToken != wTok {
						t.Fatalf("page mismatch (pfx=%x delim=%x tok=%x maxK=%d):\ngot:  objs=%x cps=%x trunc=%v next=%x\nwant: objs=%x cps=%x trunc=%v next=%x",
							pfx, delim, token, maxK, pageObjs, p.CommonPrefixes, p.IsTruncated, p.NextContinuationToken,
							wObjs, wCPs, wTrunc, wTok)
					}
					allGotObjs = append(allGotObjs, pageObjs...)
					allGotCPs = append(allGotCPs, p.CommonPrefixes...)
					if !p.IsTruncated {
						break
					}
					token = p.NextContinuationToken
				}
				fullWantObjs, fullWantCPs, _, _ := oracleListPage(keys, pfx, delim, "", len(keys)+10)
				if !reflect.DeepEqual(allGotObjs, fullWantObjs) || !reflect.DeepEqual(allGotCPs, fullWantCPs) {
					t.Fatalf("accumulated pages mismatch (pfx=%x delim=%x maxK=%d)", pfx, delim, maxK)
				}
			}
		}
	}
}

func FuzzPrefixAndDelimiterPagination(f *testing.F) {
	f.Add("dir/", "/", 2)
	f.Add("test_\u00bf", "/", 3)
	f.Add("\xff", "/", 1)
	f.Add("a\xff", "\xff", 2)

	s, err := Open(filepath.Join(f.TempDir(), "fuzz.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = s.Close() })
	_ = s.CreateBucket("fuzz")

	corpusKeys := []string{
		"a", "a/b", "a/b/c", "a0", "dir/1", "dir/2", "dir0/1",
		"test_\u00bf", "test_\u00bf/1", "test_\u00c0",
		"a\xff", "a\xff\xff", "\xff", "\xff/1", "\xff\xff",
	}
	sort.Strings(corpusKeys)
	for _, k := range corpusKeys {
		_ = s.PutObject(ObjectMeta{Bucket: "fuzz", Key: k, Size: 1, CipherSize: 1, Synced: true})
	}

	f.Fuzz(func(t *testing.T, prefix, delim string, maxKeys int) {
		if maxKeys < 1 || maxKeys > 20 {
			maxKeys = 3
		}
		// Keep valid non-NUL strings for SQLite binding parity
		if bytes.IndexByte([]byte(prefix), 0) >= 0 || bytes.IndexByte([]byte(delim), 0) >= 0 {
			return
		}
		p, err := s.ListObjectsPage("fuzz", prefix, delim, "", maxKeys)
		if err != nil {
			t.Fatalf("ListObjectsPage error: %v", err)
		}
		wObjs, wCPs, wTrunc, wTok := oracleListPage(corpusKeys, prefix, delim, "", maxKeys)
		var gotObjs []string
		for _, o := range p.Objects {
			gotObjs = append(gotObjs, o.Key)
		}
		if !reflect.DeepEqual(gotObjs, wObjs) || !reflect.DeepEqual(p.CommonPrefixes, wCPs) ||
			p.IsTruncated != wTrunc || p.NextContinuationToken != wTok {
			t.Fatalf("fuzz mismatch pfx=%x delim=%x maxK=%d:\ngot:  %x / %x / %v / %x\nwant: %x / %x / %v / %x",
				prefix, delim, maxKeys, gotObjs, p.CommonPrefixes, p.IsTruncated, p.NextContinuationToken,
				wObjs, wCPs, wTrunc, wTok)
		}
	})
}

func Test100kObjectsO1PaginationSkipScanAndStats(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "scale100k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateBucket("lake"); err != nil {
		t.Fatal(err)
	}

	// Bulk-insert 100,000 objects in one transaction across 2 subdirectories (50,000 each) + 5 root objects
	const perFolder = 50_000
	tx, err := s.wdb.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`
		INSERT INTO objects (bucket, obj_key, size, cipher_size, etag, content_type, remote_id, last_modified, synced, encrypted)
		VALUES ('lake', ?, 1024, 1056, '0123456789abcdef0123456789abcdef', 'application/octet-stream', 'rid', '2026-01-01T00:00:00Z', 1, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < perFolder; i++ {
		if _, err := stmt.Exec(fmt.Sprintf("logs/2026-01-01/part-%05d.parquet", i)); err != nil {
			t.Fatal(err)
		}
		if _, err := stmt.Exec(fmt.Sprintf("logs/2026-01-02/part-%05d.parquet", i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if _, err := stmt.Exec(fmt.Sprintf("logs/manifest-%d.json", i)); err != nil {
			t.Fatal(err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	const totalCount = perFolder*2 + 5

	// 1. O(1) trigger-maintained byte & count aggregates on 100,005 objects
	t0 := time.Now()
	used := s.TotalUsedBytes()
	nonDrive := s.NonDriveUsedBytes()
	sum := s.AllBucketSummaries()["lake"]
	aggDur := time.Since(t0)
	if used != int64(totalCount)*1024 || nonDrive != used || sum.ObjectCount != totalCount {
		t.Fatalf("100k stats mismatch: used=%d nonDrive=%d sum=%+v", used, nonDrive, sum)
	}
	if aggDur > 50*time.Millisecond {
		t.Fatalf("expected O(1) aggregate lookup (<50ms), took %s", aggDur)
	}

	// 2. O(PageSize) deep page query at offset 99,900 out of 100,005
	t1 := time.Now()
	deepPage, err := s.ListObjectsPage("lake", "logs/", "", "logs/2026-01-02/part-49899.parquet", 50)
	deepDur := time.Since(t1)
	if err != nil || len(deepPage.Objects) != 50 || !deepPage.IsTruncated {
		t.Fatalf("deep page failed: len=%d trunc=%v err=%v", len(deepPage.Objects), deepPage.IsTruncated, err)
	}
	if deepPage.Objects[0].Key != "logs/2026-01-02/part-49900.parquet" {
		t.Fatalf("unexpected first deep key: %s", deepPage.Objects[0].Key)
	}
	if deepDur > 50*time.Millisecond {
		t.Fatalf("expected O(PageSize) deep page (<50ms), took %s", deepDur)
	}

	// 3. O(log N) CommonPrefix B-tree skip-scan jumping over BOTH 50,000-object folders!
	t2 := time.Now()
	dirPage, err := s.ListObjectsPage("lake", "logs/", "/", "", 20)
	skipDur := time.Since(t2)
	if err != nil {
		t.Fatal(err)
	}
	wantCPs := []string{"logs/2026-01-01/", "logs/2026-01-02/"}
	if !reflect.DeepEqual(dirPage.CommonPrefixes, wantCPs) || len(dirPage.Objects) != 5 || dirPage.IsTruncated {
		t.Fatalf("skip-scan mismatch: cps=%v objs=%d trunc=%v", dirPage.CommonPrefixes, len(dirPage.Objects), dirPage.IsTruncated)
	}
	if skipDur > 50*time.Millisecond {
		t.Fatalf("expected O(log N) B-tree skip-scan over 100k objects (<50ms), took %s", skipDur)
	}
	t.Logf("100,005-object timings: aggregates=%s deepPage=%s delimiterSkipScan=%s", aggDur, deepDur, skipDur)
}

func TestConcurrentWALReadersAndWritersNoBusyErrors(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "wal-concurrent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateBucket("hot"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 24)

	// 4 concurrent writers
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				k := fmt.Sprintf("w%d/item-%03d.bin", id, i%20)
				if err := s.PutObject(ObjectMeta{Bucket: "hot", Key: k, Size: int64(100 + i), CipherSize: int64(128 + i), Synced: true}); err != nil {
					errCh <- fmt.Errorf("PutObject: %w", err)
					return
				}
			}
		}(w)
	}

	// 16 concurrent WAL readers
	for r := 0; r < 16; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 80; i++ {
				if _, err := s.ListObjectsPage("hot", "", "/", "", 10); err != nil {
					errCh <- fmt.Errorf("ListObjectsPage: %w", err)
					return
				}
				_ = s.AllBucketSummaries()
				_ = s.TotalUsedBytes()
				_, _ = s.GetObject("hot", fmt.Sprintf("w%d/item-%03d.bin", id%4, i%20))
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
