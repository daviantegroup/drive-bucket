package config

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/kms"
	"github.com/daviantegroup/drive-bucket/internal/vault"
)

// Config holds the complete runtime configuration for drive-bucket.
type Config struct {
	Server       ServerConfig       `json:"server"`
	Metrics      MetricsConfig      `json:"metrics"`
	UI           UIConfig           `json:"ui"`
	NBD          NBDConfig          `json:"nbd"`
	VolumePlugin VolumePluginConfig `json:"volume_plugin"`
	Vault        VaultConfig        `json:"vault"`
	KMS          KMSConfig          `json:"kms"`
	Security     SecurityConfig     `json:"security"`
	Storage      StorageConfig      `json:"storage"`
	GDrive       GDriveConfig       `json:"gdrive"`
	Quota        QuotaConfig        `json:"quota"`
	LogLevel     string             `json:"log_level"`
}

// TLSConfig configures optional native TLS 1.2/1.3 termination on an HTTP listener.
type TLSConfig struct {
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
}

// Enabled reports whether both a certificate and key path are configured.
func (t TLSConfig) Enabled() bool {
	return strings.TrimSpace(t.CertPath) != "" && strings.TrimSpace(t.KeyPath) != ""
}

// KMSConfig configures direct KMS / HSM envelope encryption (DBK2) and zero-downtime key rotation.
// Supported providers: "" or "local" (default), "vault-transit", and "oci-kms".
type KMSConfig struct {
	Provider           string            `json:"provider,omitempty"`
	ActiveKeyID        string            `json:"active_key_id,omitempty"`
	PreviousMasterKeys map[string]string `json:"previous_master_keys,omitempty"`

	// HashiCorp Vault Transit Engine
	VaultTransitMount string `json:"vault_transit_mount,omitempty"`
	VaultTransitKey   string `json:"vault_transit_key,omitempty"`

	// Oracle Cloud Infrastructure (OCI) Vault KMS / HSM
	OCICryptoEndpoint string `json:"oci_crypto_endpoint,omitempty"`
	OCIKeyOCID        string `json:"oci_key_ocid,omitempty"`
	OCITenancyOCID    string `json:"oci_tenancy_ocid,omitempty"`
	OCIUserOCID       string `json:"oci_user_ocid,omitempty"`
	OCIFingerprint    string `json:"oci_fingerprint,omitempty"`
	OCIPrivateKeyPath string `json:"oci_private_key_path,omitempty"`
	OCIPrivateKeyPEM  string `json:"oci_private_key_pem,omitempty"`
	OCICACertPath     string `json:"oci_ca_cert_path,omitempty"`
}

// S3Credential defines an additional scoped S3 access key pair (per-bucket / read-only / read-write / admin).
type S3Credential struct {
	Name      string   `json:"name"`
	AccessKey string   `json:"access_key"`
	SecretKey string   `json:"secret_key"`
	Role      string   `json:"role"`              // "readonly", "readwrite", "admin"
	Buckets   []string `json:"buckets,omitempty"` // empty or ["*"] = all buckets
}

// NBDConfig configures the centralized multi-export NBD Virtual Drive server
// built into `drive-bucket serve` for attaching virtual disks to remote VMs.
type NBDConfig struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listen_addr"`
	BlockSize  int64  `json:"block_size_bytes"`
	PublicHost string `json:"public_host,omitempty"`
}

// UIConfig configures the embedded PatternFly v6 Admin Web Console.
// Authentication uses separate admin credentials (fail-closed) rather than S3 keys.
type UIConfig struct {
	Enabled     bool      `json:"enabled"`
	ListenAddr  string    `json:"listen_addr"`
	Username    string    `json:"username"`
	Password    string    `json:"password"`
	PublicS3URL string    `json:"public_s3_url,omitempty"`
	TrustProxy  bool      `json:"trust_proxy,omitempty"`
	TLS         TLSConfig `json:"tls,omitempty"`
}

// VaultConfig configures optional HashiCorp Vault KV v2 storage for all sensitive
// secrets (master encryption key, S3 credentials, OAuth client, and Google Drive OAuth token).
type VaultConfig struct {
	Enabled    bool   `json:"enabled"`
	Address    string `json:"address"`
	Namespace  string `json:"namespace,omitempty"`
	Mount      string `json:"mount"`       // KV v2 mount (default: "secret")
	SecretPath string `json:"secret_path"` // Path for master key, S3 keys, OAuth client
	TokenPath  string `json:"token_path"`  // Path for auto-refreshing Google Drive OAuth token
	Token      string `json:"token,omitempty"`
	RoleID     string `json:"role_id,omitempty"`
	SecretID   string `json:"secret_id,omitempty"`
	CACertPath string `json:"ca_cert_path,omitempty"`
}

// VolumePluginConfig configures the native Podman VolumeDriver Unix socket plugin and FUSE3 mounts.
type VolumePluginConfig struct {
	Enabled       bool   `json:"enabled"`
	SocketPath    string `json:"socket_path"`
	MountRoot     string `json:"mount_root"`
	CapacityBytes uint64 `json:"capacity_bytes"`
	AllowOther    bool   `json:"allow_other"`
}

// ServerConfig configures the native S3-compatible HTTP gateway.
type ServerConfig struct {
	ListenAddr        string    `json:"listen_addr"`
	Region            string    `json:"region"`
	ReadHeaderTimeout Duration  `json:"read_header_timeout"`
	IdleTimeout       Duration  `json:"idle_timeout"`
	MaxObjectSize     int64     `json:"max_object_size_bytes"`
	TLS               TLSConfig `json:"tls,omitempty"`
}

// MetricsConfig configures the Prometheus metrics and health HTTP server.
type MetricsConfig struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listen_addr"`
	AuthToken  string `json:"auth_token,omitempty"`
}

// SecurityConfig holds authentication and client-side encryption settings.
type SecurityConfig struct {
	S3AccessKey   string         `json:"s3_access_key"`
	S3SecretKey   string         `json:"s3_secret_key"`
	S3Credentials []S3Credential `json:"s3_credentials,omitempty"`
	MasterKeyHex  string         `json:"master_key_hex"` // 64 hex chars = 32-byte AES-256 master key
}

// StorageConfig configures local metadata, SSD cache, quota cap, and write-back behavior.
type StorageConfig struct {
	Backend               string   `json:"backend"` // "gdrive" or "memory"
	DataDir               string   `json:"data_dir"`
	CacheDir              string   `json:"cache_dir"`
	CacheMaxBytes         int64    `json:"cache_max_bytes"`
	MaxStorageBytes       int64    `json:"max_storage_bytes"` // 0 = unlimited / auto-detect Drive quota
	WriteBack             bool     `json:"write_back"`
	WriteWorkers          int      `json:"write_workers"`
	SyncTimeout           Duration `json:"sync_timeout"`
	CatalogBackupInterval Duration `json:"catalog_backup_interval"`
}

// GDriveConfig configures the native Google Drive REST API v3 backend.
type GDriveConfig struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	TokenPath    string `json:"token_path"`
	RootFolder   string `json:"root_folder"`
	ChunkSize    int64  `json:"chunk_size_bytes"`
}

// QuotaConfig enforces Google Drive API rate limits and daily upload caps.
type QuotaConfig struct {
	MaxTPS           float64 `json:"max_tps"`
	BurstTPS         int     `json:"burst_tps"`
	DailyUploadBytes int64   `json:"daily_upload_bytes"`
}

// Duration wraps time.Duration for human-readable JSON marshaling (e.g. "30s").
type Duration time.Duration

func (d Duration) Duration() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err != nil {
		return fmt.Errorf("invalid duration: %w", err)
	}
	*d = Duration(ns)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Default returns a secure, homelab-ready baseline configuration.
func Default() Config {
	return Config{
		Server: ServerConfig{
			ListenAddr:        "0.0.0.0:9000",
			Region:            "us-east-1",
			ReadHeaderTimeout: Duration(15 * time.Second),
			IdleTimeout:       Duration(120 * time.Second),
			MaxObjectSize:     5 * 1024 * 1024 * 1024, // 5 GiB single PUT limit
		},
		Metrics: MetricsConfig{
			Enabled:    true,
			ListenAddr: "0.0.0.0:5572",
		},
		UI: UIConfig{
			Enabled:    false,
			ListenAddr: "127.0.0.1:8080",
		},
		NBD: NBDConfig{
			Enabled:    false,
			ListenAddr: "0.0.0.0:10809",
			BlockSize:  4 * 1024 * 1024, // 4 MiB encrypted cloud block size
		},
		VolumePlugin: VolumePluginConfig{
			Enabled:       false,
			SocketPath:    "/run/drive-bucket/plugin.sock",
			MountRoot:     "/var/lib/drive-bucket/mounts",
			CapacityBytes: 0, // 0 = auto-detect from Google Drive storageQuota
			AllowOther:    true,
		},
		Vault: VaultConfig{
			Enabled:    false,
			Mount:      "secret",
			SecretPath: "drive-bucket/config",
			TokenPath:  "drive-bucket/oauth",
		},
		Storage: StorageConfig{
			Backend:               "gdrive",
			DataDir:               "/var/lib/drive-bucket/data",
			CacheDir:              "/var/lib/drive-bucket/cache",
			CacheMaxBytes:         50 * 1024 * 1024 * 1024, // 50 GiB local SSD cache
			WriteBack:             true,
			WriteWorkers:          4,
			SyncTimeout:           Duration(10 * time.Minute),
			CatalogBackupInterval: Duration(15 * time.Minute),
		},
		GDrive: GDriveConfig{
			TokenPath:  "/var/lib/drive-bucket/data/gdrive-token.json",
			RootFolder: "drive-bucket-vault",
			ChunkSize:  16 * 1024 * 1024, // 16 MiB (must be multiple of 256 KiB)
		},
		Quota: QuotaConfig{
			MaxTPS:           10,
			BurstTPS:         15,
			DailyUploadBytes: 700 * 1024 * 1024 * 1024, // 700 GiB safety margin under 750 GB cap
		},
		LogLevel: "info",
	}
}

// Load reads an optional JSON config file and overlays DBKT_* environment variables.
func Load(path string) (Config, error) {
	cfg, _, err := LoadWithVault(context.Background(), path)
	return cfg, err
}

// LoadWithVault reads config + env, and if Vault is enabled, hydrates all sensitive
// secrets (master key, S3 credentials, Google OAuth client) directly from HashiCorp Vault KV v2.
func LoadWithVault(ctx context.Context, path string) (Config, *vault.Client, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return Config{}, nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	applyEnv(&cfg)

	var vc *vault.Client
	if cfg.Vault.Enabled {
		var err error
		vc, err = vault.New(vault.Config{
			Address:    cfg.Vault.Address,
			Namespace:  cfg.Vault.Namespace,
			Mount:      cfg.Vault.Mount,
			Token:      cfg.Vault.Token,
			RoleID:     cfg.Vault.RoleID,
			SecretID:   cfg.Vault.SecretID,
			CACertPath: cfg.Vault.CACertPath,
		})
		if err != nil {
			return Config{}, nil, fmt.Errorf("init vault client: %w", err)
		}
		secrets, err := vc.ReadKV(ctx, cfg.Vault.SecretPath)
		if err != nil {
			return Config{}, nil, fmt.Errorf("load secrets from vault %q: %w", cfg.Vault.SecretPath, err)
		}
		if v := secrets["master_key_hex"]; v != "" && cfg.Security.MasterKeyHex == "" {
			cfg.Security.MasterKeyHex = v
		}
		if v := secrets["s3_access_key"]; v != "" && cfg.Security.S3AccessKey == "" {
			cfg.Security.S3AccessKey = v
		}
		if v := secrets["s3_secret_key"]; v != "" && cfg.Security.S3SecretKey == "" {
			cfg.Security.S3SecretKey = v
		}
		if v := secrets["gdrive_client_id"]; v != "" && cfg.GDrive.ClientID == "" {
			cfg.GDrive.ClientID = v
		}
		if v := secrets["gdrive_client_secret"]; v != "" && cfg.GDrive.ClientSecret == "" {
			cfg.GDrive.ClientSecret = v
		}
		if v := secrets["ui_user"]; v != "" && cfg.UI.Username == "" {
			cfg.UI.Username = v
		}
		if v := secrets["ui_pass"]; v != "" && cfg.UI.Password == "" {
			cfg.UI.Password = v
		}
		if v := secrets["oci_private_key_pem"]; v != "" && cfg.KMS.OCIPrivateKeyPEM == "" {
			cfg.KMS.OCIPrivateKeyPEM = v
		}
	}

	if cfg.GDrive.ClientID == "" || cfg.GDrive.ClientSecret == "" {
		if rawCreds, err := os.ReadFile(filepath.Join(cfg.Storage.DataDir, "oauth-client.json")); err == nil {
			var saved map[string]string
			if json.Unmarshal(rawCreds, &saved) == nil {
				if cid := strings.TrimSpace(saved["client_id"]); cid != "" && cfg.GDrive.ClientID == "" {
					cfg.GDrive.ClientID = cid
				}
				if csec := strings.TrimSpace(saved["client_secret"]); csec != "" && cfg.GDrive.ClientSecret == "" {
					cfg.GDrive.ClientSecret = csec
				}
			}
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, nil, err
	}
	return cfg, vc, nil
}

func applyEnv(cfg *Config) {
	setStr := func(env string, dst *string) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			*dst = v
		}
	}
	setInt64 := func(env string, dst *int64) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				*dst = n
			}
		}
	}
	setFloat := func(env string, dst *float64) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				*dst = f
			}
		}
	}
	setInt := func(env string, dst *int) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			}
		}
	}

	setStr("DBKT_LISTEN_ADDR", &cfg.Server.ListenAddr)
	setStr("DBKT_REGION", &cfg.Server.Region)
	setStr("DBKT_METRICS_ADDR", &cfg.Metrics.ListenAddr)
	setStr("DBKT_METRICS_TOKEN", &cfg.Metrics.AuthToken)
	setStr("DBKT_UI_ADDR", &cfg.UI.ListenAddr)
	setStr("DBKT_UI_USER", &cfg.UI.Username)
	setStr("DBKT_UI_PASS", &cfg.UI.Password)
	setStr("DBKT_UI_PUBLIC_S3_URL", &cfg.UI.PublicS3URL)
	if v := strings.TrimSpace(os.Getenv("DBKT_UI_ENABLED")); v != "" {
		cfg.UI.Enabled = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("DBKT_UI_TRUST_PROXY")); v != "" {
		cfg.UI.TrustProxy = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("DBKT_NBD_ENABLED")); v != "" {
		cfg.NBD.Enabled = strings.EqualFold(v, "true") || v == "1"
	}
	setStr("DBKT_NBD_ADDR", &cfg.NBD.ListenAddr)
	setInt64("DBKT_NBD_BLOCK_SIZE", &cfg.NBD.BlockSize)
	setStr("DBKT_NBD_PUBLIC_HOST", &cfg.NBD.PublicHost)
	setStr("DBKT_S3_ACCESS_KEY", &cfg.Security.S3AccessKey)
	setStr("DBKT_S3_SECRET_KEY", &cfg.Security.S3SecretKey)
	setStr("DBKT_MASTER_KEY_HEX", &cfg.Security.MasterKeyHex)
	setStr("DBKT_BACKEND", &cfg.Storage.Backend)
	setStr("DBKT_DATA_DIR", &cfg.Storage.DataDir)
	setStr("DBKT_CACHE_DIR", &cfg.Storage.CacheDir)
	setInt64("DBKT_CACHE_MAX_BYTES", &cfg.Storage.CacheMaxBytes)
	setInt64("DBKT_MAX_STORAGE_BYTES", &cfg.Storage.MaxStorageBytes)
	setInt("DBKT_WRITE_WORKERS", &cfg.Storage.WriteWorkers)
	setStr("DBKT_GDRIVE_CLIENT_ID", &cfg.GDrive.ClientID)
	setStr("DBKT_GDRIVE_CLIENT_SECRET", &cfg.GDrive.ClientSecret)
	setStr("DBKT_GDRIVE_TOKEN_PATH", &cfg.GDrive.TokenPath)
	setStr("DBKT_GDRIVE_ROOT_FOLDER", &cfg.GDrive.RootFolder)
	setInt64("DBKT_GDRIVE_CHUNK_SIZE", &cfg.GDrive.ChunkSize)
	setFloat("DBKT_QUOTA_MAX_TPS", &cfg.Quota.MaxTPS)
	setInt("DBKT_QUOTA_BURST_TPS", &cfg.Quota.BurstTPS)
	setInt64("DBKT_QUOTA_DAILY_UPLOAD_BYTES", &cfg.Quota.DailyUploadBytes)
	setStr("DBKT_LOG_LEVEL", &cfg.LogLevel)
	setStr("DBKT_VOLUME_PLUGIN_SOCKET", &cfg.VolumePlugin.SocketPath)
	setStr("DBKT_VOLUME_PLUGIN_MOUNT_ROOT", &cfg.VolumePlugin.MountRoot)
	if v := strings.TrimSpace(os.Getenv("DBKT_VOLUME_PLUGIN_ENABLED")); v != "" {
		cfg.VolumePlugin.Enabled = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("DBKT_WRITE_BACK")); v != "" {
		cfg.Storage.WriteBack = strings.EqualFold(v, "true") || v == "1"
	}

	// HashiCorp Vault overrides (supports both standard VAULT_* and DBKT_VAULT_* env vars)
	setStr("VAULT_ADDR", &cfg.Vault.Address)
	setStr("DBKT_VAULT_ADDR", &cfg.Vault.Address)
	setStr("VAULT_NAMESPACE", &cfg.Vault.Namespace)
	setStr("DBKT_VAULT_NAMESPACE", &cfg.Vault.Namespace)
	setStr("VAULT_TOKEN", &cfg.Vault.Token)
	setStr("DBKT_VAULT_TOKEN", &cfg.Vault.Token)
	setStr("VAULT_CACERT", &cfg.Vault.CACertPath)
	setStr("DBKT_VAULT_CACERT", &cfg.Vault.CACertPath)
	setStr("DBKT_VAULT_MOUNT", &cfg.Vault.Mount)
	setStr("DBKT_VAULT_SECRET_PATH", &cfg.Vault.SecretPath)
	setStr("DBKT_VAULT_TOKEN_PATH", &cfg.Vault.TokenPath)
	setStr("DBKT_VAULT_ROLE_ID", &cfg.Vault.RoleID)
	setStr("DBKT_VAULT_SECRET_ID", &cfg.Vault.SecretID)
	if v := strings.TrimSpace(os.Getenv("DBKT_VAULT_ENABLED")); v != "" {
		cfg.Vault.Enabled = strings.EqualFold(v, "true") || v == "1"
	}

	// KMS / HSM envelope encryption overrides
	setStr("DBKT_KMS_PROVIDER", &cfg.KMS.Provider)
	setStr("DBKT_KMS_ACTIVE_KEY_ID", &cfg.KMS.ActiveKeyID)
	setStr("DBKT_VAULT_TRANSIT_MOUNT", &cfg.KMS.VaultTransitMount)
	setStr("DBKT_VAULT_TRANSIT_KEY", &cfg.KMS.VaultTransitKey)
	setStr("DBKT_OCI_CRYPTO_ENDPOINT", &cfg.KMS.OCICryptoEndpoint)
	setStr("DBKT_OCI_KEY_OCID", &cfg.KMS.OCIKeyOCID)
	setStr("DBKT_OCI_TENANCY_OCID", &cfg.KMS.OCITenancyOCID)
	setStr("DBKT_OCI_USER_OCID", &cfg.KMS.OCIUserOCID)
	setStr("DBKT_OCI_FINGERPRINT", &cfg.KMS.OCIFingerprint)
	setStr("DBKT_OCI_PRIVATE_KEY_PATH", &cfg.KMS.OCIPrivateKeyPath)
	setStr("DBKT_OCI_PRIVATE_KEY_PEM", &cfg.KMS.OCIPrivateKeyPEM)
	setStr("DBKT_OCI_CA_CERT_PATH", &cfg.KMS.OCICACertPath)
	if v := strings.TrimSpace(os.Getenv("DBKT_PREVIOUS_MASTER_KEYS")); v != "" {
		if cfg.KMS.PreviousMasterKeys == nil {
			cfg.KMS.PreviousMasterKeys = make(map[string]string)
		}
		for _, entry := range strings.Split(v, ",") {
			if id, hexKey, ok := strings.Cut(strings.TrimSpace(entry), ":"); ok {
				id, hexKey = strings.TrimSpace(id), strings.TrimSpace(hexKey)
				if id != "" && hexKey != "" {
					cfg.KMS.PreviousMasterKeys[id] = hexKey
				}
			}
		}
	}

	// Native TLS overrides (shared fallback + per-listener overrides)
	if v := strings.TrimSpace(os.Getenv("DBKT_TLS_CERT")); v != "" {
		if cfg.Server.TLS.CertPath == "" {
			cfg.Server.TLS.CertPath = v
		}
		if cfg.UI.TLS.CertPath == "" {
			cfg.UI.TLS.CertPath = v
		}
	}
	if v := strings.TrimSpace(os.Getenv("DBKT_TLS_KEY")); v != "" {
		if cfg.Server.TLS.KeyPath == "" {
			cfg.Server.TLS.KeyPath = v
		}
		if cfg.UI.TLS.KeyPath == "" {
			cfg.UI.TLS.KeyPath = v
		}
	}
	setStr("DBKT_S3_TLS_CERT", &cfg.Server.TLS.CertPath)
	setStr("DBKT_S3_TLS_KEY", &cfg.Server.TLS.KeyPath)
	setStr("DBKT_UI_TLS_CERT", &cfg.UI.TLS.CertPath)
	setStr("DBKT_UI_TLS_KEY", &cfg.UI.TLS.KeyPath)
}

// Validate enforces security invariants before the daemon starts.
func (c Config) Validate() error {
	if c.Server.ListenAddr == "" {
		return errors.New("server.listen_addr is required")
	}
	if (c.Server.TLS.CertPath == "") != (c.Server.TLS.KeyPath == "") {
		return errors.New("server.tls.cert_path and server.tls.key_path must both be set")
	}
	if (c.UI.TLS.CertPath == "") != (c.UI.TLS.KeyPath == "") {
		return errors.New("ui.tls.cert_path and ui.tls.key_path must both be set")
	}
	if len(c.Security.S3AccessKey) < 8 {
		return errors.New("security.s3_access_key must be at least 8 characters")
	}
	if len(c.Security.S3SecretKey) < 16 {
		return errors.New("security.s3_secret_key must be at least 16 characters")
	}
	seenKeys := map[string]struct{}{c.Security.S3AccessKey: {}}
	for i, cred := range c.Security.S3Credentials {
		if len(cred.AccessKey) < 8 {
			return fmt.Errorf("security.s3_credentials[%d].access_key must be at least 8 characters", i)
		}
		if len(cred.SecretKey) < 16 {
			return fmt.Errorf("security.s3_credentials[%d].secret_key must be at least 16 characters", i)
		}
		if _, dup := seenKeys[cred.AccessKey]; dup {
			return fmt.Errorf("security.s3_credentials[%d]: duplicate access_key %q", i, cred.AccessKey)
		}
		seenKeys[cred.AccessKey] = struct{}{}
		switch strings.ToLower(strings.TrimSpace(cred.Role)) {
		case "readonly", "readwrite", "admin":
		default:
			return fmt.Errorf("security.s3_credentials[%d].role %q must be readonly, readwrite, or admin", i, cred.Role)
		}
	}

	if c.Vault.Enabled {
		if _, err := vault.ValidateEndpointURL(c.Vault.Address); err != nil {
			return err
		}
	}

	kmsProv := strings.ToLower(strings.TrimSpace(c.KMS.Provider))
	switch kmsProv {
	case "", "local":
		key, err := c.MasterKey()
		if err != nil {
			return fmt.Errorf("security.master_key_hex: %w", err)
		}
		if len(key) != 32 {
			return errors.New("security.master_key_hex must decode to exactly 32 bytes (64 hex chars)")
		}
	case "vault-transit":
		if !c.Vault.Enabled && strings.TrimSpace(c.Vault.Address) == "" {
			return errors.New("kms.provider=vault-transit requires vault.address and vault auth (token or approle)")
		}
		if _, err := vault.ValidateEndpointURL(c.Vault.Address); err != nil {
			return err
		}
		if strings.TrimSpace(c.KMS.VaultTransitKey) == "" {
			return errors.New("kms.vault_transit_key is required when kms.provider=vault-transit")
		}
		if _, err := vault.ValidateSingleSegment(c.KMS.VaultTransitKey); err != nil {
			return fmt.Errorf("kms.vault_transit_key: %w", err)
		}
		if m := strings.TrimSpace(c.KMS.VaultTransitMount); m != "" {
			if _, err := vault.ValidateRelativePath(m); err != nil {
				return fmt.Errorf("kms.vault_transit_mount: %w", err)
			}
		}
	case "oci-kms":
		if strings.TrimSpace(c.KMS.OCICryptoEndpoint) == "" ||
			strings.TrimSpace(c.KMS.OCIKeyOCID) == "" ||
			strings.TrimSpace(c.KMS.OCITenancyOCID) == "" ||
			strings.TrimSpace(c.KMS.OCIUserOCID) == "" ||
			strings.TrimSpace(c.KMS.OCIFingerprint) == "" ||
			(strings.TrimSpace(c.KMS.OCIPrivateKeyPath) == "" && strings.TrimSpace(c.KMS.OCIPrivateKeyPEM) == "") {
			return errors.New("kms.provider=oci-kms requires oci_crypto_endpoint, oci_key_ocid, oci_tenancy_ocid, oci_user_ocid, oci_fingerprint, and oci_private_key_path (or oci_private_key_pem)")
		}
		if _, err := vault.ValidateEndpointURL(c.KMS.OCICryptoEndpoint); err != nil {
			return fmt.Errorf("kms.oci_crypto_endpoint: %w", err)
		}
	default:
		return fmt.Errorf("unsupported kms.provider %q (want local, vault-transit, or oci-kms)", c.KMS.Provider)
	}
	for id, h := range c.KMS.PreviousMasterKeys {
		raw, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("kms.previous_master_keys[%q] must decode to 32 bytes (64 hex chars)", id)
		}
	}
	if kmsProv == "vault-transit" || kmsProv == "oci-kms" {
		if strings.TrimSpace(c.Security.MasterKeyHex) != "" {
			if _, err := c.MasterKey(); err != nil {
				return fmt.Errorf("security.master_key_hex: %w", err)
			}
		}
	}
	switch c.Storage.Backend {
	case "gdrive", "memory":
	default:
		return fmt.Errorf("unsupported storage.backend %q (want gdrive or memory)", c.Storage.Backend)
	}
	if c.Storage.Backend == "gdrive" {
		if !c.UI.Enabled && (c.GDrive.ClientID == "" || c.GDrive.ClientSecret == "") {
			return errors.New("gdrive.client_id and gdrive.client_secret are required for gdrive backend (or enable UI setup)")
		}
		if c.GDrive.ChunkSize < 256*1024 || c.GDrive.ChunkSize%(256*1024) != 0 {
			return errors.New("gdrive.chunk_size_bytes must be a positive multiple of 256 KiB")
		}
	}
	if c.Storage.CacheMaxBytes <= 0 {
		return errors.New("storage.cache_max_bytes must be positive")
	}
	if c.Storage.WriteWorkers <= 0 {
		return errors.New("storage.write_workers must be positive")
	}
	if c.Quota.MaxTPS <= 0 || c.Quota.BurstTPS <= 0 {
		return errors.New("quota.max_tps and quota.burst_tps must be positive")
	}
	if c.Quota.DailyUploadBytes <= 0 {
		return errors.New("quota.daily_upload_bytes must be positive")
	}
	if c.NBD.Enabled {
		if c.NBD.ListenAddr == "" {
			return errors.New("nbd.listen_addr is required when nbd.enabled is true")
		}
		if c.NBD.BlockSize < 64*1024 || c.NBD.BlockSize%4096 != 0 {
			return errors.New("nbd.block_size_bytes must be at least 64 KiB and a multiple of 4096")
		}
	}
	if c.UI.Enabled {
		if c.UI.ListenAddr == "" {
			return errors.New("ui.listen_addr is required when ui.enabled is true")
		}
		if len(c.UI.Username) < 3 {
			return errors.New("ui.username must be at least 3 characters when ui.enabled is true")
		}
		if len(c.UI.Password) < 12 {
			return errors.New("ui.password must be at least 12 characters when ui.enabled is true")
		}
	}
	return nil
}

// MasterKey decodes the 32-byte AES-256 master key from hex.
func (c Config) MasterKey() ([]byte, error) {
	if c.Security.MasterKeyHex == "" {
		return nil, errors.New("master key is empty")
	}
	key, err := hex.DecodeString(strings.TrimSpace(c.Security.MasterKeyHex))
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("got %d bytes, want 32", len(key))
	}
	return key, nil
}

// BuildCipher constructs the configured streaming AES-256-GCM Cipher:
// - local single key -> DBK1 (or DBK2 LocalKeyring if active_key_id or previous_master_keys are set)
// - vault-transit -> DBK2 envelope encryption backed by HashiCorp Vault Transit Engine
// - oci-kms -> DBK2 envelope encryption backed by OCI Vault KMS / HSM
// Any configured MasterKeyHex or PreviousMasterKeys are attached as legacy DBK1 decryption keys
// so existing objects remain readable with zero downtime.
func (c Config) BuildCipher(vc *vault.Client) (*crypto.Cipher, error) {
	var legacyKeys [][]byte
	prevMap := make(map[string][]byte, len(c.KMS.PreviousMasterKeys))
	for id, hexStr := range c.KMS.PreviousMasterKeys {
		raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("kms.previous_master_keys[%q]: invalid 32-byte hex key", id)
		}
		prevMap[id] = raw
		legacyKeys = append(legacyKeys, raw)
	}
	if strings.TrimSpace(c.Security.MasterKeyHex) != "" {
		mk, err := c.MasterKey()
		if err != nil {
			return nil, err
		}
		legacyKeys = append([][]byte{mk}, legacyKeys...)
	}

	switch strings.ToLower(strings.TrimSpace(c.KMS.Provider)) {
	case "", "local":
		mk, err := c.MasterKey()
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(mk)
		if len(prevMap) > 0 || strings.TrimSpace(c.KMS.ActiveKeyID) != "" {
			kr, err := kms.NewLocalKeyring(c.KMS.ActiveKeyID, mk, prevMap)
			if err != nil {
				return nil, err
			}
			return crypto.NewWithKMS(kr, legacyKeys...)
		}
		return crypto.New(mk)

	case "vault-transit":
		client := vc
		if client == nil {
			var err error
			client, err = vault.New(vault.Config{
				Address:    c.Vault.Address,
				Namespace:  c.Vault.Namespace,
				Mount:      c.Vault.Mount,
				Token:      c.Vault.Token,
				RoleID:     c.Vault.RoleID,
				SecretID:   c.Vault.SecretID,
				CACertPath: c.Vault.CACertPath,
			})
			if err != nil {
				return nil, fmt.Errorf("kms vault-transit init: %w", err)
			}
			client.StartAutoRenew(context.Background())
		}
		w, err := kms.NewVaultTransitWrapper(client, c.KMS.VaultTransitMount, c.KMS.VaultTransitKey)
		if err != nil {
			return nil, err
		}
		return crypto.NewWithKMS(w, legacyKeys...)

	case "oci-kms":
		w, err := kms.NewOCIKMSWrapper(kms.OCIConfig{
			CryptoEndpoint: c.KMS.OCICryptoEndpoint,
			KeyOCID:        c.KMS.OCIKeyOCID,
			TenancyOCID:    c.KMS.OCITenancyOCID,
			UserOCID:       c.KMS.OCIUserOCID,
			Fingerprint:    c.KMS.OCIFingerprint,
			PrivateKeyPath: c.KMS.OCIPrivateKeyPath,
			PrivateKeyPEM:  c.KMS.OCIPrivateKeyPEM,
			CACertPath:     c.KMS.OCICACertPath,
		})
		if err != nil {
			return nil, err
		}
		return crypto.NewWithKMS(w, legacyKeys...)

	default:
		return nil, fmt.Errorf("unsupported kms.provider %q", c.KMS.Provider)
	}
}
