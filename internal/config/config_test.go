package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidateAndEnvOverrides(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	jsonCfg := `{
		"server": {"listen_addr": "127.0.0.1:9100"},
		"storage": {"backend": "memory", "cache_max_bytes": 1048576, "write_workers": 2},
		"security": {
			"s3_access_key": "dbkt_access_1234",
			"s3_secret_key": "super_secret_key_1234567890",
			"master_key_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(jsonCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DBKT_MAX_STORAGE_BYTES", "107374182400")
	t.Setenv("DBKT_WRITE_BACK", "false")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load valid config failed: %v", err)
	}
	if cfg.Server.ListenAddr != "127.0.0.1:9100" {
		t.Fatalf("unexpected listen_addr: %q", cfg.Server.ListenAddr)
	}
	if cfg.Storage.MaxStorageBytes != 107374182400 {
		t.Fatalf("env override DBKT_MAX_STORAGE_BYTES not applied: got %d", cfg.Storage.MaxStorageBytes)
	}
	if cfg.Storage.WriteBack {
		t.Fatalf("env override DBKT_WRITE_BACK=false not applied")
	}

	// Reject short S3 secret key
	bad := cfg
	bad.Security.S3SecretKey = "short"
	if err := bad.Validate(); err == nil {
		t.Fatalf("expected validation error for short s3_secret_key")
	}

	// Reject invalid master key hex length
	bad2 := cfg
	bad2.Security.MasterKeyHex = "deadbeef"
	if err := bad2.Validate(); err == nil {
		t.Fatalf("expected validation error for short master_key_hex")
	}

	// Reject gdrive chunk size not multiple of 256 KiB
	bad3 := cfg
	bad3.Storage.Backend = "gdrive"
	bad3.GDrive.ClientID = "cid"
	bad3.GDrive.ClientSecret = "csec"
	bad3.GDrive.ChunkSize = 300000
	if err := bad3.Validate(); err == nil {
		t.Fatalf("expected validation error for misaligned gdrive chunk size")
	}

	// Reject UI enabled without strong password (fail-closed)
	badUI := cfg
	badUI.UI.Enabled = true
	badUI.UI.Username = "admin"
	badUI.UI.Password = "short"
	if err := badUI.Validate(); err == nil {
		t.Fatalf("expected validation error for short ui.password when ui.enabled=true")
	}
	badUI.UI.Password = "strongpassword123"
	if err := badUI.Validate(); err != nil {
		t.Fatalf("expected valid UI config, got %v", err)
	}
}

func TestEnterpriseConfigKMSRotationTLSAndScopedS3(t *testing.T) {
	base := Default()
	base.Storage.Backend = "memory"
	base.Security.S3AccessKey = "root_access_key"
	base.Security.S3SecretKey = "root_secret_key_12345678"
	base.Security.MasterKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// 1. Local multi-key keyring builds DBK2 envelope cipher
	rot := base
	rot.KMS.ActiveKeyID = "local-2026-02"
	rot.KMS.PreviousMasterKeys = map[string]string{
		"local-2026-01": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
	}
	if err := rot.Validate(); err != nil {
		t.Fatalf("valid local multi-key config failed: %v", err)
	}
	c, err := rot.BuildCipher(nil)
	if err != nil || !c.IsEnvelopeMode() || c.ActiveKeyID() != "local-2026-02" {
		t.Fatalf("BuildCipher local keyring failed: err=%v env=%v kid=%q", err, c != nil && c.IsEnvelopeMode(), c.ActiveKeyID())
	}

	// 2. Vault Transit mode does NOT require MasterKeyHex
	vt := base
	vt.Security.MasterKeyHex = ""
	vt.Vault.Address = "https://vault.example.com"
	vt.Vault.Token = "s.test"
	vt.KMS.Provider = "vault-transit"
	vt.KMS.VaultTransitKey = "drive-bucket"
	if err := vt.Validate(); err != nil {
		t.Fatalf("valid vault-transit config failed: %v", err)
	}
	vtBad := vt
	vtBad.KMS.VaultTransitKey = ""
	if err := vtBad.Validate(); err == nil {
		t.Fatal("expected error when vault_transit_key is empty")
	}

	// 3. OCI KMS mode does NOT require MasterKeyHex and validates required fields
	oci := base
	oci.Security.MasterKeyHex = ""
	oci.KMS.Provider = "oci-kms"
	oci.KMS.OCICryptoEndpoint = "https://v-crypto.kms.ap-mumbai-1.oraclecloud.com"
	oci.KMS.OCIKeyOCID = "ocid1.key.oc1..test"
	oci.KMS.OCITenancyOCID = "ocid1.tenancy.oc1..test"
	oci.KMS.OCIUserOCID = "ocid1.user.oc1..test"
	oci.KMS.OCIFingerprint = "aa:bb:cc"
	oci.KMS.OCIPrivateKeyPath = "/etc/oci/key.pem"
	if err := oci.Validate(); err != nil {
		t.Fatalf("valid oci-kms config failed: %v", err)
	}
	ociBad := oci
	ociBad.KMS.OCIPrivateKeyPath = ""
	if err := ociBad.Validate(); err == nil {
		t.Fatal("expected error when oci private key is missing")
	}

	// 4. Native TLS requires both cert and key
	tlsBad := base
	tlsBad.Server.TLS.CertPath = "/etc/tls/cert.pem"
	if err := tlsBad.Validate(); err == nil {
		t.Fatal("expected error when server.tls.key_path is missing")
	}
	tlsBad.Server.TLS.KeyPath = "/etc/tls/key.pem"
	if err := tlsBad.Validate(); err != nil {
		t.Fatalf("expected valid TLS config, got %v", err)
	}

	// 5. Scoped S3 credentials validation (duplicate key & invalid role)
	s3Dup := base
	s3Dup.Security.S3Credentials = []S3Credential{
		{Name: "dup", AccessKey: base.Security.S3AccessKey, SecretKey: "another_secret_123456", Role: "readonly"},
	}
	if err := s3Dup.Validate(); err == nil {
		t.Fatal("expected error on duplicate S3 access_key")
	}
	s3Role := base
	s3Role.Security.S3Credentials = []S3Credential{
		{Name: "badrole", AccessKey: "scoped_key_1", SecretKey: "another_secret_123456", Role: "superuser"},
	}
	if err := s3Role.Validate(); err == nil {
		t.Fatal("expected error on invalid S3 role")
	}
	s3Good := base
	s3Good.Security.S3Credentials = []S3Credential{
		{Name: "ci", AccessKey: "scoped_key_1", SecretKey: "another_secret_123456", Role: "readonly", Buckets: []string{"backups"}},
	}
	if err := s3Good.Validate(); err != nil {
		t.Fatalf("expected valid scoped S3 credential, got %v", err)
	}
}
