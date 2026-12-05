package metadata

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	sqliteHeaderMagic     = "SQLite format 3\x00"
	bucketStatsSchemaFlag = "_schema_bucket_stats_v1"
	readPoolMaxConns      = 8
)

var (
	ErrStoreClosed       = errors.New("metadata: catalog store is closed")
	ErrBucketExists      = errors.New("metadata: bucket already exists")
	ErrBucketNotFound    = errors.New("metadata: bucket not found")
	ErrBucketNotEmpty    = errors.New("metadata: bucket not empty")
	ErrInvalidBucketName = errors.New("metadata: invalid bucket name")
	ErrInvalidObjectKey  = errors.New("metadata: invalid object key")
	ErrObjectNotFound    = errors.New("metadata: object not found")
	ErrUploadNotFound    = errors.New("metadata: multipart upload not found")
	ErrDriveExists       = errors.New("metadata: virtual drive already exists")
	ErrDriveNotFound     = errors.New("metadata: virtual drive not found")
	ErrInvalidDriveName  = errors.New("metadata: invalid virtual drive name (3-48 lowercase letters, digits, hyphens)")
	ErrInvalidDriveIP    = errors.New("metadata: invalid IP address or CIDR in allowed_ips")

	bucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	driveNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$`)
)

// Bucket represents an S3 bucket in the local SQLite catalog.
type Bucket struct {
	Name             string    `json:"name"`
	CreatedAt        time.Time `json:"created_at"`
	RetentionSeconds int64     `json:"retention_seconds,omitempty"` // 0 = never expire
	Encrypted        bool      `json:"encrypted"`                   // true = AES-256-GCM (default); false = plaintext native Drive folders
	SystemInternal   bool      `json:"system_internal,omitempty"`   // true for internal NBD virtual drive backing buckets
}

// ObjectMeta stores indexed metadata for an object (encrypted or plaintext native Drive).
type ObjectMeta struct {
	Bucket       string            `json:"bucket"`
	Key          string            `json:"key"`
	Size         int64             `json:"size"`        // plaintext size
	CipherSize   int64             `json:"cipher_size"` // stored size on remote (equals Size when Encrypted==false)
	ETag         string            `json:"etag"`        // hex MD5 (or multipart ETag)
	ContentType  string            `json:"content_type"`
	UserMeta     map[string]string `json:"user_meta,omitempty"` // lowercased x-amz-meta-* key/value pairs
	RemoteID     string            `json:"remote_id"`           // Google Drive file ID
	LastModified time.Time         `json:"last_modified"`
	Synced       bool              `json:"synced"`              // true once flushed to Google Drive
	Encrypted    bool              `json:"encrypted"`           // true = AES-256-GCM; false = plaintext native Drive file
	KeyID        string            `json:"key_id,omitempty"`    // key-lineage tag for resumable key rotation
}

// ListPage represents a single O(PageSize) S3-compatible paginated slice of objects and common prefixes.
type ListPage struct {
	Objects               []ObjectMeta
	CommonPrefixes        []string
	IsTruncated           bool
	NextContinuationToken string
}

// MultipartPart tracks one uploaded part of a multipart upload.
type MultipartPart struct {
	PartNumber int    `json:"part_number"`
	ETag       string `json:"etag"`
	Size       int64  `json:"size"`
	CacheKey   string `json:"cache_key"`
}

// MultipartUpload tracks an in-flight S3 multipart upload.
type MultipartUpload struct {
	UploadID    string                `json:"upload_id"`
	Bucket      string                `json:"bucket"`
	Key         string                `json:"key"`
	ContentType string                `json:"content_type"`
	UserMeta    map[string]string     `json:"user_meta,omitempty"`
	CreatedAt   time.Time             `json:"created_at"`
	Parts       map[int]MultipartPart `json:"parts"`
}

const (
	DriveStateActive   = "active"
	DriveStateDeleting = "deleting"
)

// VirtualDrive represents a centrally managed, hard-allocated virtual block device
// carved out of the storage pool and exported to remote VMs over NBD.
type VirtualDrive struct {
	Name       string    `json:"name"`
	Bucket     string    `json:"bucket"`
	SizeBytes  int64     `json:"size_bytes"`
	BlockSize  int64     `json:"block_size"`
	AllowedIPs []string  `json:"allowed_ips,omitempty"`
	ReadOnly   bool      `json:"readonly,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	State      string    `json:"state,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// MetricsPoint represents one throughput history sample stored in SQLite.
type MetricsPoint struct {
	Timestamp   int64   `json:"ts"`
	DownloadBps float64 `json:"down_bps"`
	UploadBps   float64 `json:"up_bps"`
}

type legacySnapshot struct {
	Buckets map[string]Bucket                `json:"buckets"`
	Objects map[string]map[string]ObjectMeta `json:"objects"`
	Uploads map[string]*MultipartUpload      `json:"uploads"`
	Drives  map[string]VirtualDrive          `json:"drives,omitempty"`
}

// Store is an ACID, WAL-mode pure-Go SQLite catalog with a dedicated single-writer
// handle and a concurrent MVCC read-only pool so listings never block point reads/writes.
type Store struct {
	// mu guards wdb/rdb handle lifecycle (RLock for all normal reads/writes, Lock only for Close/ImportSnapshot).
	mu sync.RWMutex
	// writeMu serializes write transactions on wdb without blocking concurrent WAL readers on rdb.
	writeMu sync.Mutex
	dbPath  string
	wdb     *sql.DB
	rdb     *sql.DB
}

const isMarkerNewSQL = `(NEW.obj_key = '.keep' OR NEW.obj_key = '.dbkt-dir' OR NEW.obj_key GLOB '*/.keep' OR NEW.obj_key GLOB '*/.dbkt-dir')`
const isMarkerOldSQL = `(OLD.obj_key = '.keep' OR OLD.obj_key = '.dbkt-dir' OR OLD.obj_key GLOB '*/.keep' OR OLD.obj_key GLOB '*/.dbkt-dir')`

const schemaSQL = `
CREATE TABLE IF NOT EXISTS buckets (
	name TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	retention_seconds INTEGER NOT NULL DEFAULT 0,
	encrypted INTEGER NOT NULL DEFAULT 1,
	system_internal INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS objects (
	bucket TEXT NOT NULL,
	obj_key TEXT NOT NULL,
	size INTEGER NOT NULL,
	cipher_size INTEGER NOT NULL,
	etag TEXT NOT NULL,
	content_type TEXT NOT NULL,
	remote_id TEXT NOT NULL,
	last_modified TEXT NOT NULL,
	synced INTEGER NOT NULL DEFAULT 0,
	encrypted INTEGER NOT NULL DEFAULT 1,
	user_meta_json TEXT NOT NULL DEFAULT '{}',
	key_id TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (bucket, obj_key),
	FOREIGN KEY (bucket) REFERENCES buckets(name) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_objects_synced ON objects(synced);
CREATE TABLE IF NOT EXISTS bucket_stats (
	bucket TEXT PRIMARY KEY,
	total_bytes INTEGER NOT NULL DEFAULT 0,
	user_obj_count INTEGER NOT NULL DEFAULT 0,
	user_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER IF NOT EXISTS trg_objects_ai AFTER INSERT ON objects BEGIN
	INSERT INTO bucket_stats (bucket, total_bytes, user_obj_count, user_bytes)
	VALUES (
		NEW.bucket,
		NEW.size,
		CASE WHEN ` + isMarkerNewSQL + ` THEN 0 ELSE 1 END,
		CASE WHEN ` + isMarkerNewSQL + ` THEN 0 ELSE NEW.size END
	)
	ON CONFLICT(bucket) DO UPDATE SET
		total_bytes = total_bytes + excluded.total_bytes,
		user_obj_count = user_obj_count + excluded.user_obj_count,
		user_bytes = user_bytes + excluded.user_bytes;
END;
CREATE TRIGGER IF NOT EXISTS trg_objects_au AFTER UPDATE ON objects BEGIN
	UPDATE bucket_stats SET
		total_bytes = total_bytes - OLD.size,
		user_obj_count = user_obj_count - (CASE WHEN ` + isMarkerOldSQL + ` THEN 0 ELSE 1 END),
		user_bytes = user_bytes - (CASE WHEN ` + isMarkerOldSQL + ` THEN 0 ELSE OLD.size END)
	WHERE bucket = OLD.bucket;
	INSERT INTO bucket_stats (bucket, total_bytes, user_obj_count, user_bytes)
	VALUES (
		NEW.bucket,
		NEW.size,
		CASE WHEN ` + isMarkerNewSQL + ` THEN 0 ELSE 1 END,
		CASE WHEN ` + isMarkerNewSQL + ` THEN 0 ELSE NEW.size END
	)
	ON CONFLICT(bucket) DO UPDATE SET
		total_bytes = total_bytes + excluded.total_bytes,
		user_obj_count = user_obj_count + excluded.user_obj_count,
		user_bytes = user_bytes + excluded.user_bytes;
END;
CREATE TRIGGER IF NOT EXISTS trg_objects_ad AFTER DELETE ON objects BEGIN
	UPDATE bucket_stats SET
		total_bytes = total_bytes - OLD.size,
		user_obj_count = user_obj_count - (CASE WHEN ` + isMarkerOldSQL + ` THEN 0 ELSE 1 END),
		user_bytes = user_bytes - (CASE WHEN ` + isMarkerOldSQL + ` THEN 0 ELSE OLD.size END)
	WHERE bucket = OLD.bucket;
END;
CREATE TRIGGER IF NOT EXISTS trg_buckets_ad AFTER DELETE ON buckets BEGIN
	DELETE FROM bucket_stats WHERE bucket = OLD.name;
END;
CREATE TABLE IF NOT EXISTS multipart_uploads (
	upload_id TEXT PRIMARY KEY,
	bucket TEXT NOT NULL,
	obj_key TEXT NOT NULL,
	content_type TEXT NOT NULL,
	user_meta_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS multipart_parts (
	upload_id TEXT NOT NULL,
	part_number INTEGER NOT NULL,
	etag TEXT NOT NULL,
	size INTEGER NOT NULL,
	cache_key TEXT NOT NULL,
	PRIMARY KEY (upload_id, part_number),
	FOREIGN KEY (upload_id) REFERENCES multipart_uploads(upload_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS virtual_drives (
	name TEXT PRIMARY KEY,
	bucket TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	block_size INTEGER NOT NULL,
	allowed_ips_json TEXT NOT NULL,
	readonly INTEGER NOT NULL DEFAULT 0,
	notes TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS metrics_history (
	resolution TEXT NOT NULL,
	ts INTEGER NOT NULL,
	down_bps REAL NOT NULL,
	up_bps REAL NOT NULL,
	PRIMARY KEY (resolution, ts)
);
CREATE TABLE IF NOT EXISTS kv_config (
	k TEXT PRIMARY KEY,
	v BLOB NOT NULL,
	updated_at TEXT NOT NULL
);
`

func writerDSN(dbPath string) string {
	return dbPath + "?_busy_timeout=5000&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_pragma=journal_mode(WAL)&_defensive=1"
}

func readerDSN(dbPath string) string {
	return dbPath + "?_busy_timeout=5000&_pragma=foreign_keys(1)&_query_only=1&_defensive=1"
}

func enforceDBPermissions(dbPath string) {
	_ = os.Chmod(dbPath, 0o600)
	if _, err := os.Stat(dbPath + "-wal"); err == nil {
		_ = os.Chmod(dbPath+"-wal", 0o600)
	}
	if _, err := os.Stat(dbPath + "-shm"); err == nil {
		_ = os.Chmod(dbPath+"-shm", 0o600)
	}
}

func openSQLitePools(dbPath string, forceRebuildStats bool) (wdb *sql.DB, rdb *sql.DB, err error) {
	f, ferr := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if ferr != nil {
		return nil, nil, fmt.Errorf("metadata: create sqlite file %q: %w", dbPath, ferr)
	}
	_ = f.Close()
	_ = os.Chmod(dbPath, 0o600)

	wdb, err = sql.Open("sqlite", writerDSN(dbPath))
	if err != nil {
		return nil, nil, fmt.Errorf("metadata: open writer sqlite %q: %w", dbPath, err)
	}
	wdb.SetMaxOpenConns(1)
	wdb.SetMaxIdleConns(1)

	var quickCheck string
	if err := wdb.QueryRow(`PRAGMA quick_check(1);`).Scan(&quickCheck); err != nil || quickCheck != "ok" {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: sqlite integrity check failed: %v (%s)", err, quickCheck)
	}
	if _, err := wdb.Exec(schemaSQL); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: init schema: %w", err)
	}
	if err := ensureColumn(wdb, "virtual_drives", "state", `ALTER TABLE virtual_drives ADD COLUMN state TEXT NOT NULL DEFAULT 'active'`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate virtual_drives.state: %w", err)
	}
	if err := ensureColumn(wdb, "buckets", "encrypted", `ALTER TABLE buckets ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 1`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate buckets.encrypted: %w", err)
	}
	if err := ensureColumn(wdb, "buckets", "system_internal", `ALTER TABLE buckets ADD COLUMN system_internal INTEGER NOT NULL DEFAULT 0`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate buckets.system_internal: %w", err)
	}
	_, _ = wdb.Exec(`UPDATE buckets SET system_internal = 1, retention_seconds = 0 WHERE name IN (SELECT bucket FROM virtual_drives)`)
	if err := ensureColumn(wdb, "objects", "encrypted", `ALTER TABLE objects ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 1`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate objects.encrypted: %w", err)
	}
	if err := ensureColumn(wdb, "objects", "user_meta_json", `ALTER TABLE objects ADD COLUMN user_meta_json TEXT NOT NULL DEFAULT '{}'`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate objects.user_meta_json: %w", err)
	}
	if err := ensureColumn(wdb, "objects", "key_id", `ALTER TABLE objects ADD COLUMN key_id TEXT NOT NULL DEFAULT ''`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate objects.key_id: %w", err)
	}
	if err := ensureColumn(wdb, "multipart_uploads", "user_meta_json", `ALTER TABLE multipart_uploads ADD COLUMN user_meta_json TEXT NOT NULL DEFAULT '{}'`); err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: migrate multipart_uploads.user_meta_json: %w", err)
	}

	var statsReady int
	if !forceRebuildStats {
		_ = wdb.QueryRow(`SELECT COUNT(1) FROM kv_config WHERE k = ?`, bucketStatsSchemaFlag).Scan(&statsReady)
	}
	if forceRebuildStats || statsReady == 0 {
		if err := rebuildBucketStats(wdb); err != nil {
			_ = wdb.Close()
			return nil, nil, fmt.Errorf("metadata: build bucket_stats: %w", err)
		}
	}

	rdb, err = sql.Open("sqlite", readerDSN(dbPath))
	if err != nil {
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: open reader sqlite %q: %w", dbPath, err)
	}
	rdb.SetMaxOpenConns(readPoolMaxConns)
	rdb.SetMaxIdleConns(readPoolMaxConns)
	if err := rdb.Ping(); err != nil {
		_ = rdb.Close()
		_ = wdb.Close()
		return nil, nil, fmt.Errorf("metadata: ping reader sqlite %q: %w", dbPath, err)
	}

	enforceDBPermissions(dbPath)
	return wdb, rdb, nil
}

func rebuildBucketStats(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM bucket_stats`); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO bucket_stats (bucket, total_bytes, user_obj_count, user_bytes)
		SELECT
			bucket,
			COALESCE(SUM(size), 0),
			COALESCE(SUM(CASE WHEN (obj_key = '.keep' OR obj_key = '.dbkt-dir' OR obj_key GLOB '*/.keep' OR obj_key GLOB '*/.dbkt-dir') THEN 0 ELSE 1 END), 0),
			COALESCE(SUM(CASE WHEN (obj_key = '.keep' OR obj_key = '.dbkt-dir' OR obj_key GLOB '*/.keep' OR obj_key GLOB '*/.dbkt-dir') THEN 0 ELSE size END), 0)
		FROM objects
		GROUP BY bucket`); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO kv_config (k, v, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=excluded.updated_at`,
		bucketStatsSchemaFlag, []byte("1"), time.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func ensureColumn(db *sql.DB, table, column, alterSQL string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = db.Exec(alterSQL)
	return err
}

// Open opens or creates the SQLite metadata catalog at path.
// For seamless v0.1.0 upgrades, if path ends in ".json", Open uses the sibling ".db" file
// and automatically migrates any existing legacy JSON catalog on first boot.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("metadata: mkdir: %w", err)
	}

	var legacyJSONPath string
	dbPath := path
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		legacyJSONPath = path
		dbPath = path[:len(path)-len(".json")] + ".db"
	}

	_, dbExistsErr := os.Stat(dbPath)
	dbExisted := dbExistsErr == nil

	wdb, rdb, err := openSQLitePools(dbPath, false)
	if err != nil {
		return nil, err
	}
	s := &Store{dbPath: dbPath, wdb: wdb, rdb: rdb}

	// One-time transparent migration from legacy catalog.json -> catalog.db
	if !dbExisted && legacyJSONPath != "" {
		if raw, err := os.ReadFile(legacyJSONPath); err == nil && len(raw) > 0 {
			if err := s.importLegacyJSON(raw); err != nil {
				_ = s.Close()
				return nil, fmt.Errorf("metadata: migrate legacy %q: %w", legacyJSONPath, err)
			}
			_ = os.Rename(legacyJSONPath, legacyJSONPath+".migrated")
		}
	}

	return s, nil
}

// DBPath returns the filesystem path of the SQLite database file.
func (s *Store) DBPath() string {
	if s == nil {
		return ""
	}
	return s.dbPath
}

func (s *Store) readDB() (*sql.DB, error) {
	if s == nil || s.rdb == nil {
		return nil, ErrStoreClosed
	}
	return s.rdb, nil
}

func (s *Store) writeDB() (*sql.DB, error) {
	if s == nil || s.wdb == nil {
		return nil, ErrStoreClosed
	}
	return s.wdb, nil
}

// Close cleanly closes both reader and writer SQLite database pools.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closePoolsLocked()
}

func (s *Store) closePoolsLocked() error {
	var firstErr error
	if s.rdb != nil {
		if err := s.rdb.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.rdb = nil
	}
	if s.wdb != nil {
		_, _ = s.wdb.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
		if err := s.wdb.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.wdb = nil
	}
	return firstErr
}

// ValidateBucketName enforces S3 bucket naming rules and blocks traversal.
func ValidateBucketName(name string) error {
	if !bucketNameRe.MatchString(name) || strings.Contains(name, "..") {
		return ErrInvalidBucketName
	}
	return nil
}

// ValidateObjectKey ensures keys are non-empty, free of control bytes, and do not contain traversal segments.
func ValidateObjectKey(key string) error {
	if key == "" || len(key) > 1024 || strings.HasPrefix(key, "/") {
		return ErrInvalidObjectKey
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x20 || c == 0x7f {
			return ErrInvalidObjectKey
		}
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "." || seg == ".." {
			return ErrInvalidObjectKey
		}
	}
	return nil
}

// ValidateDriveName checks that a virtual drive name is safe for NBD exports and bucket naming.
func ValidateDriveName(name string) error {
	if !driveNameRe.MatchString(name) {
		return ErrInvalidDriveName
	}
	return nil
}

// ValidateAllowedIPs validates and normalizes a list of IPv4/IPv6 addresses or CIDR prefixes,
// stripping IPv6 interface zones (e.g. %eth0) so rules match consistently across sockets.
func ValidateAllowedIPs(ips []string) ([]string, error) {
	var clean []string
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		var canonical string
		if addrPart, bitsPart, isCIDR := strings.Cut(entry, "/"); isCIDR {
			if idx := strings.IndexByte(addrPart, '%'); idx >= 0 {
				addrPart = addrPart[:idx]
			}
			pfx, err := netip.ParsePrefix(addrPart + "/" + bitsPart)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", ErrInvalidDriveIP, entry)
			}
			canonical = pfx.Masked().String()
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", ErrInvalidDriveIP, entry)
			}
			canonical = addr.Unmap().WithZone("").String()
		}
		if _, dup := seen[canonical]; !dup {
			seen[canonical] = struct{}{}
			clean = append(clean, canonical)
		}
	}
	return clean, nil
}

// --- Buckets ---

func (s *Store) CreateBucket(name string) error {
	return s.CreateBucketWithOptions(name, true)
}

// CreateSystemBucket creates (or confirms) an encrypted system-internal backing bucket (e.g. for NBD drives).
// If a non-system user bucket with the same name already exists, ErrBucketExists is returned instead of adopting it.
func (s *Store) CreateSystemBucket(name string) error {
	if err := ValidateBucketName(name); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	var sys int
	err = db.QueryRow(`SELECT system_internal FROM buckets WHERE name = ?`, name).Scan(&sys)
	if err == nil {
		if sys == 0 {
			return ErrBucketExists
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := db.Exec(
		`INSERT INTO buckets (name, created_at, retention_seconds, encrypted, system_internal) VALUES (?, ?, 0, 1, 1)`,
		name, time.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	enforceDBPermissions(s.dbPath)
	return nil
}

func (s *Store) CreateBucketWithOptions(name string, encrypted bool) error {
	if err := ValidateBucketName(name); err != nil {
		return err
	}
	encInt := 0
	if encrypted {
		encInt = 1
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(
		`INSERT OR IGNORE INTO buckets (name, created_at, retention_seconds, encrypted, system_internal) VALUES (?, ?, 0, ?, 0)`,
		name, time.Now().UTC().Format(time.RFC3339Nano), encInt,
	)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrBucketExists
	}
	enforceDBPermissions(s.dbPath)
	return nil
}

func (s *Store) GetBucket(name string) (Bucket, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return Bucket{}, err
	}
	var b Bucket
	var ts string
	var enc, sys int
	err = db.QueryRow(`SELECT name, created_at, retention_seconds, encrypted, system_internal FROM buckets WHERE name = ?`, name).
		Scan(&b.Name, &ts, &b.RetentionSeconds, &enc, &sys)
	if errors.Is(err, sql.ErrNoRows) {
		return Bucket{}, ErrBucketNotFound
	}
	if err != nil {
		return Bucket{}, err
	}
	b.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	b.Encrypted = enc != 0
	b.SystemInternal = sys != 0
	return b, nil
}

func (s *Store) DeleteBucket(name string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	var exists int
	if err := db.QueryRow(`SELECT COUNT(1) FROM buckets WHERE name = ?`, name).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrBucketNotFound
	}
	var objCount int
	if err := db.QueryRow(`SELECT COUNT(1) FROM objects WHERE bucket = ? LIMIT 1`, name).Scan(&objCount); err != nil {
		return err
	}
	if objCount > 0 {
		return ErrBucketNotEmpty
	}
	_, err = db.Exec(`DELETE FROM buckets WHERE name = ?`, name)
	return err
}

func (s *Store) BucketExists(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return false
	}
	var one int
	if err := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, name).Scan(&one); err != nil {
		return false
	}
	return one == 1
}

func (s *Store) SetBucketRetention(name string, retentionSeconds int64) error {
	if retentionSeconds < 0 {
		retentionSeconds = 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE buckets SET retention_seconds = ? WHERE name = ?`, retentionSeconds, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrBucketNotFound
	}
	return nil
}

func (s *Store) ListBuckets() []Bucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil
	}
	rows, err := db.Query(`SELECT name, created_at, retention_seconds, encrypted, system_internal FROM buckets ORDER BY name ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Bucket
	for rows.Next() {
		var b Bucket
		var ts string
		var enc, sys int
		if err := rows.Scan(&b.Name, &ts, &b.RetentionSeconds, &enc, &sys); err != nil {
			continue
		}
		b.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		b.Encrypted = enc != 0
		b.SystemInternal = sys != 0
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return out
	}
	return out
}

// --- Objects ---

const objectSelectCols = `bucket, obj_key, size, cipher_size, etag, content_type, remote_id, last_modified, synced, encrypted, user_meta_json, key_id`

func encodeUserMeta(m map[string]string) string {
	if len(m) == 0 {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func decodeUserMeta(raw string) map[string]string {
	if raw == "" || raw == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

func (s *Store) PutObject(meta ObjectMeta) error {
	if err := ValidateObjectKey(meta.Key); err != nil {
		return err
	}
	if meta.LastModified.IsZero() {
		meta.LastModified = time.Now().UTC()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, meta.Bucket).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrBucketNotFound
	} else if err != nil {
		return err
	}

	synced := 0
	if meta.Synced {
		synced = 1
	}
	encrypted := 0
	if meta.Encrypted {
		encrypted = 1
	}
	userMetaJSON := encodeUserMeta(meta.UserMeta)
	_, err = db.Exec(`
		INSERT INTO objects (bucket, obj_key, size, cipher_size, etag, content_type, remote_id, last_modified, synced, encrypted, user_meta_json, key_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bucket, obj_key) DO UPDATE SET
			size=excluded.size,
			cipher_size=excluded.cipher_size,
			etag=excluded.etag,
			content_type=excluded.content_type,
			remote_id=excluded.remote_id,
			last_modified=excluded.last_modified,
			synced=excluded.synced,
			encrypted=excluded.encrypted,
			user_meta_json=excluded.user_meta_json,
			key_id=excluded.key_id`,
		meta.Bucket, meta.Key, meta.Size, meta.CipherSize, meta.ETag,
		meta.ContentType, meta.RemoteID, meta.LastModified.UTC().Format(time.RFC3339Nano), synced, encrypted, userMetaJSON, meta.KeyID,
	)
	return err
}

// UpdateObjectAttrs merges patch into (bucket, key)'s persisted UserMeta (preserving existing S3 x-amz-meta-* keys)
// and optionally updates LastModified in O(1) without rewriting object payload bytes.
func (s *Store) UpdateObjectAttrs(bucket, key string, patch map[string]string, mtime *time.Time) (ObjectMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return ObjectMeta{}, err
	}
	var rawMeta, curTS string
	err = db.QueryRow(`SELECT user_meta_json, last_modified FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key).
		Scan(&rawMeta, &curTS)
	if errors.Is(err, sql.ErrNoRows) {
		return ObjectMeta{}, ErrObjectNotFound
	}
	if err != nil {
		return ObjectMeta{}, err
	}
	merged := decodeUserMeta(rawMeta)
	if merged == nil && len(patch) > 0 {
		merged = make(map[string]string, len(patch))
	}
	for k, v := range patch {
		if v == "" {
			delete(merged, k)
		} else {
			merged[k] = v
		}
	}
	nextTS := curTS
	if mtime != nil && !mtime.IsZero() {
		nextTS = mtime.UTC().Format(time.RFC3339Nano)
	}
	if _, err := db.Exec(
		`UPDATE objects SET user_meta_json = ?, last_modified = ? WHERE bucket = ? AND obj_key = ?`,
		encodeUserMeta(merged), nextTS, bucket, key,
	); err != nil {
		return ObjectMeta{}, err
	}
	row := db.QueryRow(`SELECT `+objectSelectCols+` FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key)
	return scanObjectRow(row)
}

func scanObjectRow(scanner interface{ Scan(...any) error }) (ObjectMeta, error) {
	var o ObjectMeta
	var ts, userMetaJSON string
	var synced, encrypted int
	if err := scanner.Scan(&o.Bucket, &o.Key, &o.Size, &o.CipherSize, &o.ETag, &o.ContentType, &o.RemoteID, &ts, &synced, &encrypted, &userMetaJSON, &o.KeyID); err != nil {
		return ObjectMeta{}, err
	}
	o.LastModified, _ = time.Parse(time.RFC3339Nano, ts)
	o.Synced = synced != 0
	o.Encrypted = encrypted != 0
	o.UserMeta = decodeUserMeta(userMetaJSON)
	return o, nil
}

func (s *Store) GetObject(bucket, key string) (ObjectMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return ObjectMeta{}, err
	}

	o, err := scanObjectRow(db.QueryRow(`
		SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key))
	if err == nil {
		return o, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ObjectMeta{}, err
	}
	var bExists int
	if berr := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, bucket).Scan(&bExists); errors.Is(berr, sql.ErrNoRows) {
		return ObjectMeta{}, ErrBucketNotFound
	} else if berr != nil {
		return ObjectMeta{}, berr
	}
	return ObjectMeta{}, ErrObjectNotFound
}

func (s *Store) DeleteObject(bucket, key string) (ObjectMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return ObjectMeta{}, err
	}

	o, err := scanObjectRow(db.QueryRow(`
		SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key))
	if errors.Is(err, sql.ErrNoRows) {
		var bExists int
		if berr := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, bucket).Scan(&bExists); errors.Is(berr, sql.ErrNoRows) {
			return ObjectMeta{}, ErrBucketNotFound
		} else if berr != nil {
			return ObjectMeta{}, berr
		}
		return ObjectMeta{}, ErrObjectNotFound
	}
	if err != nil {
		return ObjectMeta{}, err
	}
	if _, err := db.Exec(`DELETE FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key); err != nil {
		return ObjectMeta{}, err
	}
	return o, nil
}

// DeleteObjectIfUnmodified deletes (bucket, key) only if its LastModified matches expectedModTime,
// preventing background TTL sweeps from deleting an object that was concurrently overwritten.
func (s *Store) DeleteObjectIfUnmodified(bucket, key string, expectedModTime time.Time) (ObjectMeta, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return ObjectMeta{}, false, err
	}
	o, err := scanObjectRow(db.QueryRow(`
		SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key))
	if errors.Is(err, sql.ErrNoRows) {
		return ObjectMeta{}, false, ErrObjectNotFound
	}
	if err != nil {
		return ObjectMeta{}, false, err
	}
	if !o.LastModified.Equal(expectedModTime) {
		return o, false, nil
	}
	if _, err := db.Exec(`DELETE FROM objects WHERE bucket = ? AND obj_key = ?`, bucket, key); err != nil {
		return ObjectMeta{}, false, err
	}
	return o, true, nil
}

// prefixUpperBound computes the smallest byte-sequence strictly greater than all strings
// starting with prefix. If prefix is empty or consists solely of 0xFF bytes, no upper bound
// exists and hasUpper=false is returned.
func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xFF {
			out := make([]byte, i+1)
			copy(out, b[:i+1])
			out[i]++
			return string(out), true
		}
	}
	return "", false
}

func (s *Store) ensureBucketExistsRead(db *sql.DB, bucket string) error {
	var one int
	err := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, bucket).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrBucketNotFound
	}
	return err
}

func (s *Store) ListObjects(bucket, prefix string) ([]ObjectMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil, err
	}
	if err := s.ensureBucketExistsRead(db, bucket); err != nil {
		return nil, err
	}

	var rows *sql.Rows
	if prefix == "" {
		rows, err = db.Query(`
			SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? ORDER BY obj_key ASC`, bucket)
	} else if upper, hasUpper := prefixUpperBound(prefix); hasUpper {
		rows, err = db.Query(`
			SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key >= ? AND obj_key < ? ORDER BY obj_key ASC`,
			bucket, prefix, upper)
	} else {
		rows, err = db.Query(`
			SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key >= ? ORDER BY obj_key ASC`,
			bucket, prefix)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ObjectMeta
	for rows.Next() {
		o, err := scanObjectRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListObjectsPage executes B-tree index-only pagination with O(log N) CommonPrefix skip-scans
// so paginating 100k+ object buckets runs in O(PageSize) time and constant memory.
func (s *Store) ListObjectsPage(bucket, prefix, delimiter, startAfter string, maxKeys int) (ListPage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return ListPage{}, err
	}
	if err := s.ensureBucketExistsRead(db, bucket); err != nil {
		return ListPage{}, err
	}
	if maxKeys <= 0 {
		return ListPage{}, nil
	}

	upperBound, hasUpper := prefixUpperBound(prefix)
	cursorKey := prefix
	inclusive := true

	if startAfter != "" {
		if hasUpper && startAfter >= upperBound {
			return ListPage{}, nil
		}
		if startAfter >= prefix {
			// If startAfter itself falls inside a CommonPrefix (e.g. ContinuationToken == "dir/"),
			// immediately jump the B-tree cursor past the entire CommonPrefix subtree.
			if delimiter != "" {
				restSA := startAfter[len(prefix):]
				if idx := strings.Index(restSA, delimiter); idx >= 0 {
					cpSA := prefix + restSA[:idx+len(delimiter)]
					if cpSA <= startAfter {
						nextKey, ok := prefixUpperBound(cpSA)
						if !ok || (hasUpper && nextKey >= upperBound) {
							return ListPage{}, nil
						}
						cursorKey = nextKey
						inclusive = true
					} else {
						cursorKey = startAfter
						inclusive = false
					}
				} else {
					cursorKey = startAfter
					inclusive = false
				}
			} else {
				cursorKey = startAfter
				inclusive = false
			}
		}
	}

	batchLimit := maxKeys + 1
	if delimiter != "" {
		if batchLimit < 64 {
			batchLimit = 64
		}
		if batchLimit > 1024 {
			batchLimit = 1024
		}
	}

	var page ListPage
	emitted := 0
	var lastKey string

	for {
		if hasUpper && (cursorKey > upperBound || (!inclusive && cursorKey == upperBound) || (inclusive && cursorKey == upperBound)) {
			break
		}
		batch, err := queryObjectBatch(db, bucket, cursorKey, inclusive, upperBound, hasUpper, batchLimit)
		if err != nil {
			return ListPage{}, err
		}
		if len(batch) == 0 {
			break
		}

		jumpedOutOfBatch := false
		for i := 0; i < len(batch); {
			o := batch[i]
			if delimiter != "" {
				rest := o.Key[len(prefix):]
				if idx := strings.Index(rest, delimiter); idx >= 0 {
					cp := prefix + rest[:idx+len(delimiter)]
					if startAfter != "" && cp <= startAfter {
						nextKey, ok := prefixUpperBound(cp)
						if !ok || (hasUpper && nextKey >= upperBound) {
							return page, nil
						}
						// Advance inside current batch if possible before issuing a new SQL seek
						for i < len(batch) && batch[i].Key < nextKey {
							i++
						}
						if i < len(batch) {
							continue
						}
						cursorKey = nextKey
						inclusive = true
						jumpedOutOfBatch = true
						break
					}

					if emitted == maxKeys {
						page.IsTruncated = true
						page.NextContinuationToken = lastKey
						return page, nil
					}
					page.CommonPrefixes = append(page.CommonPrefixes, cp)
					emitted++
					lastKey = cp

					nextKey, ok := prefixUpperBound(cp)
					if !ok || (hasUpper && nextKey >= upperBound) {
						return page, nil
					}
					for i < len(batch) && batch[i].Key < nextKey {
						i++
					}
					if i < len(batch) {
						continue
					}
					cursorKey = nextKey
					inclusive = true
					jumpedOutOfBatch = true
					break
				}
			}

			if startAfter != "" && o.Key <= startAfter {
				i++
				continue
			}
			if emitted == maxKeys {
				page.IsTruncated = true
				page.NextContinuationToken = lastKey
				return page, nil
			}
			page.Objects = append(page.Objects, o)
			emitted++
			lastKey = o.Key
			cursorKey = o.Key
			inclusive = false
			i++
		}

		if !jumpedOutOfBatch && len(batch) < batchLimit {
			break
		}
	}

	return page, nil
}

func queryObjectBatch(db *sql.DB, bucket, cursorKey string, inclusive bool, upperBound string, hasUpper bool, limit int) ([]ObjectMeta, error) {
	op := ">"
	if inclusive {
		op = ">="
	}
	var rows *sql.Rows
	var err error
	if hasUpper {
		if cursorKey == "" && inclusive {
			rows, err = db.Query(`
				SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key < ? ORDER BY obj_key ASC LIMIT ?`,
				bucket, upperBound, limit)
		} else {
			rows, err = db.Query(`
				SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key `+op+` ? AND obj_key < ? ORDER BY obj_key ASC LIMIT ?`,
				bucket, cursorKey, upperBound, limit)
		}
	} else {
		if cursorKey == "" && inclusive {
			rows, err = db.Query(`
				SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? ORDER BY obj_key ASC LIMIT ?`,
				bucket, limit)
		} else {
			rows, err = db.Query(`
				SELECT ` + objectSelectCols + ` FROM objects WHERE bucket = ? AND obj_key `+op+` ? ORDER BY obj_key ASC LIMIT ?`,
				bucket, cursorKey, limit)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ObjectMeta, 0, min(limit, 128))
	for rows.Next() {
		o, err := scanObjectRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// --- Multipart Uploads ---

func (s *Store) CreateMultipart(u *MultipartUpload) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM buckets WHERE name = ?`, u.Bucket).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrBucketNotFound
	} else if err != nil {
		return err
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	_, err = db.Exec(
		`INSERT OR REPLACE INTO multipart_uploads (upload_id, bucket, obj_key, content_type, user_meta_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		u.UploadID, u.Bucket, u.Key, u.ContentType, encodeUserMeta(u.UserMeta), u.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) PutMultipartPart(uploadID string, part MultipartPart) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM multipart_uploads WHERE upload_id = ?`, uploadID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrUploadNotFound
	} else if err != nil {
		return err
	}
	_, err = db.Exec(`
		INSERT INTO multipart_parts (upload_id, part_number, etag, size, cache_key)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(upload_id, part_number) DO UPDATE SET
			etag=excluded.etag, size=excluded.size, cache_key=excluded.cache_key`,
		uploadID, part.PartNumber, part.ETag, part.Size, part.CacheKey,
	)
	return err
}

func (s *Store) GetMultipart(uploadID string) (*MultipartUpload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil, err
	}
	return getMultipartFromDB(db, uploadID)
}

func getMultipartFromDB(db *sql.DB, uploadID string) (*MultipartUpload, error) {
	var u MultipartUpload
	var ts, userMetaJSON string
	err := db.QueryRow(
		`SELECT upload_id, bucket, obj_key, content_type, user_meta_json, created_at FROM multipart_uploads WHERE upload_id = ?`,
		uploadID,
	).Scan(&u.UploadID, &u.Bucket, &u.Key, &u.ContentType, &userMetaJSON, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUploadNotFound
	}
	if err != nil {
		return nil, err
	}
	u.UserMeta = decodeUserMeta(userMetaJSON)
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	u.Parts = make(map[int]MultipartPart)

	rows, err := db.Query(`SELECT part_number, etag, size, cache_key FROM multipart_parts WHERE upload_id = ?`, uploadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p MultipartPart
		if err := rows.Scan(&p.PartNumber, &p.ETag, &p.Size, &p.CacheKey); err != nil {
			return nil, err
		}
		u.Parts[p.PartNumber] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) DeleteMultipart(uploadID string) (*MultipartUpload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return nil, err
	}
	u, err := getMultipartFromDB(db, uploadID)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`DELETE FROM multipart_uploads WHERE upload_id = ?`, uploadID); err != nil {
		return nil, err
	}
	return u, nil
}

// ListMultipartUploads returns all in-progress multipart uploads along with their staged parts.
func (s *Store) ListMultipartUploads() ([]MultipartUpload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil, err
	}

	rows, err := db.Query(`SELECT upload_id, bucket, obj_key, content_type, user_meta_json, created_at FROM multipart_uploads ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var uploads []MultipartUpload
	byID := make(map[string]int)
	for rows.Next() {
		var u MultipartUpload
		var ts, userMetaJSON string
		if err := rows.Scan(&u.UploadID, &u.Bucket, &u.Key, &u.ContentType, &userMetaJSON, &ts); err != nil {
			return nil, err
		}
		u.UserMeta = decodeUserMeta(userMetaJSON)
		u.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		u.Parts = make(map[int]MultipartPart)
		byID[u.UploadID] = len(uploads)
		uploads = append(uploads, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(uploads) == 0 {
		return nil, nil
	}

	pRows, err := db.Query(`SELECT upload_id, part_number, etag, size, cache_key FROM multipart_parts`)
	if err != nil {
		return nil, err
	}
	defer pRows.Close()
	for pRows.Next() {
		var uid string
		var p MultipartPart
		if err := pRows.Scan(&uid, &p.PartNumber, &p.ETag, &p.Size, &p.CacheKey); err != nil {
			return nil, err
		}
		if idx, ok := byID[uid]; ok {
			uploads[idx].Parts[p.PartNumber] = p
		}
	}
	if err := pRows.Err(); err != nil {
		return nil, err
	}
	return uploads, nil
}

// --- O(1) Trigger-Maintained Aggregates & Sync Queue ---

// BucketSummary holds pre-aggregated object count and byte usage for a bucket.
type BucketSummary struct {
	ObjectCount int
	TotalBytes  int64
}

// AllBucketSummaries reads pre-aggregated object counts and byte totals from bucket_stats in O(#buckets),
// excluding directory placeholder markers (.keep and .dbkt-dir).
func (s *Store) AllBucketSummaries() map[string]BucketSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]BucketSummary)
	db, err := s.readDB()
	if err != nil {
		return out
	}
	rows, err := db.Query(`SELECT bucket, user_obj_count, user_bytes FROM bucket_stats WHERE user_obj_count > 0 OR user_bytes > 0`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var b string
		var cnt int
		var sz int64
		if err := rows.Scan(&b, &cnt, &sz); err != nil {
			continue
		}
		out[b] = BucketSummary{ObjectCount: cnt, TotalBytes: sz}
	}
	return out
}

func (s *Store) TotalUsedBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return 0
	}
	var total sql.NullInt64
	_ = db.QueryRow(`SELECT COALESCE(SUM(total_bytes), 0) FROM bucket_stats`).Scan(&total)
	return total.Int64
}

// NonDriveUsedBytes returns total plaintext bytes across all user buckets in O(#buckets),
// excluding system virtual drive block buckets (whose capacity is hard-allocated in virtual_drives).
func (s *Store) NonDriveUsedBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return 0
	}
	var total sql.NullInt64
	_ = db.QueryRow(`
		SELECT COALESCE(SUM(bs.total_bytes), 0)
		FROM bucket_stats bs
		WHERE NOT EXISTS (SELECT 1 FROM virtual_drives d WHERE d.bucket = bs.bucket)`).Scan(&total)
	return total.Int64
}

func (s *Store) BucketUsedBytes(bucket string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return 0
	}
	var total sql.NullInt64
	_ = db.QueryRow(`SELECT COALESCE(total_bytes, 0) FROM bucket_stats WHERE bucket = ?`, bucket).Scan(&total)
	return total.Int64
}

func (s *Store) ListUnsynced() []ObjectMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil
	}
	rows, err := db.Query(`
		SELECT ` + objectSelectCols + ` FROM objects WHERE synced = 0 ORDER BY bucket ASC, obj_key ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ObjectMeta
	for rows.Next() {
		o, err := scanObjectRow(rows)
		if err != nil {
			continue
		}
		out = append(out, o)
	}
	return out
}

// --- Virtual Drives ---

func (s *Store) CreateDrive(d VirtualDrive) error {
	if err := ValidateDriveName(d.Name); err != nil {
		return err
	}
	ips, err := ValidateAllowedIPs(d.AllowedIPs)
	if err != nil {
		return err
	}
	if ips == nil {
		ips = []string{}
	}
	ipsJSON, _ := json.Marshal(ips)
	if d.Bucket == "" {
		d.Bucket = "nbd-" + d.Name
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if d.State == "" {
		d.State = DriveStateActive
	}
	ro := 0
	if d.ReadOnly {
		ro = 1
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(`
		INSERT OR IGNORE INTO virtual_drives (name, bucket, size_bytes, block_size, allowed_ips_json, readonly, notes, state, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.Name, d.Bucket, d.SizeBytes, d.BlockSize, string(ipsJSON), ro, d.Notes, d.State, d.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDriveExists
	}
	return nil
}

func (s *Store) GetDrive(name string) (VirtualDrive, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return VirtualDrive{}, err
	}
	var d VirtualDrive
	var ipsJSON, ts string
	var ro int
	err = db.QueryRow(`
		SELECT name, bucket, size_bytes, block_size, allowed_ips_json, readonly, notes, state, created_at
		FROM virtual_drives WHERE name = ?`, name).
		Scan(&d.Name, &d.Bucket, &d.SizeBytes, &d.BlockSize, &ipsJSON, &ro, &d.Notes, &d.State, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return VirtualDrive{}, ErrDriveNotFound
	}
	if err != nil {
		return VirtualDrive{}, err
	}
	_ = json.Unmarshal([]byte(ipsJSON), &d.AllowedIPs)
	d.ReadOnly = ro != 0
	if d.State == "" {
		d.State = DriveStateActive
	}
	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
	return d, nil
}

func (s *Store) ListDrives() []VirtualDrive {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil
	}
	rows, err := db.Query(`
		SELECT name, bucket, size_bytes, block_size, allowed_ips_json, readonly, notes, state, created_at
		FROM virtual_drives ORDER BY name ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []VirtualDrive
	for rows.Next() {
		var d VirtualDrive
		var ipsJSON, ts string
		var ro int
		if err := rows.Scan(&d.Name, &d.Bucket, &d.SizeBytes, &d.BlockSize, &ipsJSON, &ro, &d.Notes, &d.State, &ts); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(ipsJSON), &d.AllowedIPs)
		d.ReadOnly = ro != 0
		if d.State == "" {
			d.State = DriveStateActive
		}
		d.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, d)
	}
	return out
}

func (s *Store) SetDriveState(name, state string) error {
	if state == "" {
		state = DriveStateActive
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(`UPDATE virtual_drives SET state = ? WHERE name = ?`, state, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDriveNotFound
	}
	return nil
}

func (s *Store) UpdateDrive(d VirtualDrive) error {
	ips, err := ValidateAllowedIPs(d.AllowedIPs)
	if err != nil {
		return err
	}
	if ips == nil {
		ips = []string{}
	}
	ipsJSON, _ := json.Marshal(ips)
	ro := 0
	if d.ReadOnly {
		ro = 1
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(`
		UPDATE virtual_drives
		SET size_bytes = ?, block_size = ?, allowed_ips_json = ?, readonly = ?, notes = ?
		WHERE name = ?`,
		d.SizeBytes, d.BlockSize, string(ipsJSON), ro, d.Notes, d.Name,
	)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDriveNotFound
	}
	return nil
}

func (s *Store) DeleteDrive(name string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	res, err := db.Exec(`DELETE FROM virtual_drives WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDriveNotFound
	}
	return nil
}

func (s *Store) TotalAllocatedDriveBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return 0
	}
	var total sql.NullInt64
	_ = db.QueryRow(`SELECT COALESCE(SUM(size_bytes), 0) FROM virtual_drives WHERE state != 'deleting'`).Scan(&total)
	return total.Int64
}

// --- Metrics History & Runtime Config (KV) ---

// SaveMetricsPoints persists rolling throughput samples for resolution ("10s" or "1m")
// and trims old samples beyond maxKeep.
func (s *Store) SaveMetricsPoints(resolution string, pts []MetricsPoint, maxKeep int) error {
	if len(pts) == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO metrics_history (resolution, ts, down_bps, up_bps) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, pt := range pts {
		if _, err := stmt.Exec(resolution, pt.Timestamp, pt.DownloadBps, pt.UploadBps); err != nil {
			return err
		}
	}
	if maxKeep > 0 {
		_, err = tx.Exec(`
			DELETE FROM metrics_history
			WHERE resolution = ? AND ts NOT IN (
				SELECT ts FROM metrics_history WHERE resolution = ? ORDER BY ts DESC LIMIT ?
			)`, resolution, resolution, maxKeep)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadMetricsPoints returns up to limit recent throughput points in ascending timestamp order.
func (s *Store) LoadMetricsPoints(resolution string, limit int) ([]MetricsPoint, error) {
	if limit <= 0 {
		limit = 360
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`
		SELECT ts, down_bps, up_bps FROM (
			SELECT ts, down_bps, up_bps FROM metrics_history
			WHERE resolution = ? ORDER BY ts DESC LIMIT ?
		) ORDER BY ts ASC`, resolution, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricsPoint
	for rows.Next() {
		var pt MetricsPoint
		if err := rows.Scan(&pt.Timestamp, &pt.DownloadBps, &pt.UploadBps); err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SetConfigValue stores an arbitrary config or encrypted secret blob in SQLite kv_config.
func (s *Store) SetConfigValue(key string, val []byte) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`
		INSERT INTO kv_config (k, v, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=excluded.updated_at`,
		key, val, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

// GetConfigValue retrieves a stored config or encrypted secret blob from SQLite kv_config.
func (s *Store) GetConfigValue(key string) ([]byte, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	db, err := s.readDB()
	if err != nil {
		return nil, false, err
	}
	var val []byte
	err = db.QueryRow(`SELECT v FROM kv_config WHERE k = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return val, true, nil
}

// DeleteConfigValue removes a key from SQLite kv_config.
func (s *Store) DeleteConfigValue(key string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	_, err = db.Exec(`DELETE FROM kv_config WHERE k = ?`, key)
	return err
}

// --- Clean Online Backup & Restore (Disk-Streamed VACUUM INTO + Legacy JSON Compat) ---

// ExportSnapshotToFile writes a clean, compacted, crash-consistent 0600 SQLite database file
// directly to dstPath via SQLite's native VACUUM INTO without buffering the catalog in RAM.
func (s *Store) ExportSnapshotToFile(dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return fmt.Errorf("metadata: mkdir snapshot dir: %w", err)
	}
	_ = os.Remove(dstPath) // VACUUM INTO requires the destination file not to exist yet

	s.mu.RLock()
	defer s.mu.RUnlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	if _, err := db.Exec(`VACUUM INTO ?`, dstPath); err != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("metadata: vacuum snapshot: %w", err)
	}
	if err := os.Chmod(dstPath, 0o600); err != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("metadata: chmod snapshot: %w", err)
	}
	return nil
}

// ExportSnapshot produces a clean, compacted SQLite snapshot in memory (convenience wrapper around ExportSnapshotToFile).
func (s *Store) ExportSnapshot() ([]byte, error) {
	if s == nil {
		return nil, ErrStoreClosed
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(s.dbPath), ".catalog-snap-*.db")
	if err != nil {
		return nil, fmt.Errorf("metadata: create snapshot temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)

	if err := s.ExportSnapshotToFile(tmpPath); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("metadata: read snapshot: %w", err)
	}
	return raw, nil
}

// ImportSnapshotFromFile atomically validates and replaces the local SQLite catalog from a decrypted
// snapshot file on disk in constant RAM. Supports both SQLite (.db) and legacy v0.1.0 JSON snapshots.
func (s *Store) ImportSnapshotFromFile(srcPath string) error {
	if s == nil {
		return ErrStoreClosed
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("metadata: open snapshot %q: %w", srcPath, err)
	}
	var hdr [16]byte
	n, _ := io.ReadFull(f, hdr[:])
	_ = f.Close()

	if n == len(sqliteHeaderMagic) && string(hdr[:]) == sqliteHeaderMagic {
		return s.importSQLiteSnapshotFile(srcPath)
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("metadata: read legacy json snapshot: %w", err)
	}
	return s.importLegacyJSON(raw)
}

// ImportSnapshot replaces the local SQLite catalog from an in-memory decrypted backup snapshot.
func (s *Store) ImportSnapshot(raw []byte) error {
	if s == nil {
		return ErrStoreClosed
	}
	if len(raw) >= len(sqliteHeaderMagic) && string(raw[:len(sqliteHeaderMagic)]) == sqliteHeaderMagic {
		tmpFile, err := os.CreateTemp(filepath.Dir(s.dbPath), ".catalog-restore-*.db")
		if err != nil {
			return fmt.Errorf("metadata: stage restore db: %w", err)
		}
		tmpPath := tmpFile.Name()
		defer os.Remove(tmpPath)
		if err := tmpFile.Chmod(0o600); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if _, err := tmpFile.Write(raw); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			return err
		}
		if err := tmpFile.Close(); err != nil {
			return err
		}
		return s.importSQLiteSnapshotFile(tmpPath)
	}
	return s.importLegacyJSON(raw)
}

func copyFile0600(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Chmod(dst, 0o600)
}

func (s *Store) importSQLiteSnapshotFile(srcPath string) error {
	// Stage on the exact same directory as s.dbPath so the final swap is an atomic local rename
	stagedFile, err := os.CreateTemp(filepath.Dir(s.dbPath), ".catalog-swap-*.db")
	if err != nil {
		return fmt.Errorf("metadata: create swap db: %w", err)
	}
	stagedPath := stagedFile.Name()
	_ = stagedFile.Close()
	defer func() {
		_ = os.Remove(stagedPath)
		_ = os.Remove(stagedPath + "-wal")
		_ = os.Remove(stagedPath + "-shm")
	}()

	if err := copyFile0600(srcPath, stagedPath); err != nil {
		return fmt.Errorf("metadata: stage restore db: %w", err)
	}

	// Validate integrity, apply any schema migrations, and rebuild bucket_stats BEFORE taking the exclusive swap lock
	testW, testR, err := openSQLitePools(stagedPath, true)
	if err != nil {
		return fmt.Errorf("metadata: invalid sqlite snapshot: %w", err)
	}
	var integrity string
	checkErr := testW.QueryRow(`PRAGMA integrity_check(1);`).Scan(&integrity)
	_ = testR.Close()
	_, _ = testW.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	_ = testW.Close()
	_ = os.Remove(stagedPath + "-wal")
	_ = os.Remove(stagedPath + "-shm")
	if checkErr != nil || integrity != "ok" {
		return fmt.Errorf("metadata: sqlite snapshot integrity check failed: %v (%s)", checkErr, integrity)
	}

	// Exclusive lock drains all active readers and writers before swapping handles
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_ = s.closePoolsLocked()
	_ = os.Remove(s.dbPath + "-wal")
	_ = os.Remove(s.dbPath + "-shm")

	bakPath := s.dbPath + ".pre-restore.bak"
	_ = os.Remove(bakPath)
	hadOriginal := false
	if _, statErr := os.Stat(s.dbPath); statErr == nil {
		if err := os.Rename(s.dbPath, bakPath); err != nil {
			s.wdb, s.rdb, _ = openSQLitePools(s.dbPath, false)
			return fmt.Errorf("metadata: backup existing catalog db: %w", err)
		}
		hadOriginal = true
	}

	if err := os.Rename(stagedPath, s.dbPath); err != nil {
		if hadOriginal {
			_ = os.Rename(bakPath, s.dbPath)
		}
		s.wdb, s.rdb, _ = openSQLitePools(s.dbPath, false)
		return fmt.Errorf("metadata: replace catalog db: %w", err)
	}

	newW, newR, err := openSQLitePools(s.dbPath, false)
	if err != nil {
		_ = os.Remove(s.dbPath)
		if hadOriginal {
			_ = os.Rename(bakPath, s.dbPath)
			s.wdb, s.rdb, _ = openSQLitePools(s.dbPath, false)
		}
		return fmt.Errorf("metadata: reopen restored db: %w", err)
	}
	_ = os.Remove(bakPath)
	s.wdb = newW
	s.rdb = newR
	return nil
}

func (s *Store) importLegacyJSON(raw []byte) error {
	var snap legacySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("metadata: decode legacy json snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	db, err := s.writeDB()
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, tbl := range []string{"multipart_parts", "multipart_uploads", "objects", "virtual_drives", "bucket_stats", "buckets"} {
		if _, err := tx.Exec("DELETE FROM " + tbl); err != nil {
			return err
		}
	}

	for _, b := range snap.Buckets {
		if b.CreatedAt.IsZero() {
			b.CreatedAt = time.Now().UTC()
		}
		enc := 1
		if _, err := tx.Exec(
			`INSERT INTO buckets (name, created_at, retention_seconds, encrypted) VALUES (?, ?, ?, ?)`,
			b.Name, b.CreatedAt.UTC().Format(time.RFC3339Nano), b.RetentionSeconds, enc,
		); err != nil {
			return err
		}
	}
	for _, objs := range snap.Objects {
		for _, o := range objs {
			synced := 0
			if o.Synced {
				synced = 1
			}
			if _, err := tx.Exec(`
				INSERT INTO objects (bucket, obj_key, size, cipher_size, etag, content_type, remote_id, last_modified, synced, encrypted)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
				o.Bucket, o.Key, o.Size, o.CipherSize, o.ETag, o.ContentType, o.RemoteID,
				o.LastModified.UTC().Format(time.RFC3339Nano), synced,
			); err != nil {
				return err
			}
		}
	}
	for _, u := range snap.Uploads {
		if _, err := tx.Exec(
			`INSERT INTO multipart_uploads (upload_id, bucket, obj_key, content_type, created_at) VALUES (?, ?, ?, ?, ?)`,
			u.UploadID, u.Bucket, u.Key, u.ContentType, u.CreatedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
		for _, p := range u.Parts {
			if _, err := tx.Exec(
				`INSERT INTO multipart_parts (upload_id, part_number, etag, size, cache_key) VALUES (?, ?, ?, ?, ?)`,
				u.UploadID, p.PartNumber, p.ETag, p.Size, p.CacheKey,
			); err != nil {
				return err
			}
		}
	}
	for _, d := range snap.Drives {
		ipsJSON, _ := json.Marshal(d.AllowedIPs)
		ro := 0
		if d.ReadOnly {
			ro = 1
		}
		state := d.State
		if state == "" {
			state = DriveStateActive
		}
		if _, err := tx.Exec(`
			INSERT INTO virtual_drives (name, bucket, size_bytes, block_size, allowed_ips_json, readonly, notes, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.Name, d.Bucket, d.SizeBytes, d.BlockSize, string(ipsJSON), ro, d.Notes, state, d.CreatedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO kv_config (k, v, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=excluded.updated_at`,
		bucketStatsSchemaFlag, []byte("1"), time.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	enforceDBPermissions(s.dbPath)
	return nil
}
