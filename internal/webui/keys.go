package webui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/daviantegroup/drive-bucket/internal/crypto"
	"github.com/daviantegroup/drive-bucket/internal/metadata"
	"github.com/daviantegroup/drive-bucket/internal/s3"
)

const kvS3KeysEnc = "s3_keys_enc"

// LoadManagedS3KeysFromStore decrypts managed S3 keys from SQLite kv_config (falling back to legacy file).
func LoadManagedS3KeysFromStore(meta *metadata.Store, legacyPath string, c *crypto.Cipher) ([]s3.Credential, error) {
	if c == nil {
		return nil, nil
	}
	if meta != nil {
		if raw, ok, err := meta.GetConfigValue(kvS3KeysEnc); err == nil && ok && len(raw) > 0 {
			return decodeWrappedS3Keys(raw, c)
		}
	}
	return LoadManagedS3Keys(legacyPath, c)
}

// SaveManagedS3KeysToStore encrypts and persists managed S3 keys into SQLite kv_config
// (and optionally mirrors to legacyPath if configured).
func SaveManagedS3KeysToStore(meta *metadata.Store, legacyPath string, c *crypto.Cipher, creds []s3.Credential) error {
	if c == nil {
		return nil
	}
	plain, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(plain)

	wrapped, err := c.WrapKey(plain)
	if err != nil {
		return fmt.Errorf("encrypt s3-keys store: %w", err)
	}
	if meta != nil {
		if err := meta.SetConfigValue(kvS3KeysEnc, wrapped); err != nil {
			return fmt.Errorf("save s3-keys to sqlite: %w", err)
		}
	}
	if legacyPath != "" {
		if err := writeAtomic0600(legacyPath, wrapped); err != nil {
			return err
		}
	}
	return nil
}

func decodeWrappedS3Keys(raw []byte, c *crypto.Cipher) ([]s3.Credential, error) {
	plain, err := c.UnwrapKey(raw)
	if err != nil {
		return nil, fmt.Errorf("decrypt s3-keys store: %w", err)
	}
	defer crypto.ZeroBytes(plain)

	var creds []s3.Credential
	if err := json.Unmarshal(plain, &creds); err != nil {
		return nil, fmt.Errorf("decode s3-keys store: %w", err)
	}
	for i := range creds {
		creds[i].Managed = true
	}
	return creds, nil
}

// LoadManagedS3Keys decrypts and loads dynamically created scoped S3 credentials from path.
func LoadManagedS3Keys(path string, c *crypto.Cipher) ([]s3.Credential, error) {
	if path == "" || c == nil {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return decodeWrappedS3Keys(raw, c)
}

// SaveManagedS3Keys encrypts and atomically persists managed S3 credentials to path.
func SaveManagedS3Keys(path string, c *crypto.Cipher, creds []s3.Credential) error {
	if path == "" || c == nil {
		return nil
	}
	plain, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(plain)

	wrapped, err := c.WrapKey(plain)
	if err != nil {
		return fmt.Errorf("encrypt s3-keys store: %w", err)
	}
	return writeAtomic0600(path, wrapped)
}

func writeAtomic0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".s3-keys-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func randomHexToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) handleListS3Keys(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.S3Auth == nil {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []s3.Credential{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": s.cfg.S3Auth.ListCredentials()})
}

func (s *Server) handleCreateS3Key(w http.ResponseWriter, r *http.Request) {
	if s.cfg.S3Auth == nil {
		writeErr(w, http.StatusServiceUnavailable, "S3 authenticator not attached")
		return
	}
	var req struct {
		Name    string   `json:"name"`
		Role    string   `json:"role"`
		Buckets []string `json:"buckets"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > maxNameLen {
		writeErr(w, http.StatusBadRequest, "name is required (max 255 characters)")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != s3.RoleReadOnly && role != s3.RoleReadWrite && role != s3.RoleAdmin {
		writeErr(w, http.StatusBadRequest, "role must be readonly, readwrite, or admin")
		return
	}
	var cleanBuckets []string
	for _, b := range req.Buckets {
		b = strings.TrimSpace(b)
		if b != "" {
			cleanBuckets = append(cleanBuckets, b)
		}
	}
	if len(cleanBuckets) == 0 {
		cleanBuckets = []string{"*"}
	}

	akRand, err := randomHexToken(10)
	if err != nil {
		s.internalErr(w, r, "failed to generate access key", err)
		return
	}
	skRand, err := randomHexToken(20)
	if err != nil {
		s.internalErr(w, r, "failed to generate secret key", err)
		return
	}

	cred := s3.Credential{
		Name:      name,
		AccessKey: "dbkt_" + akRand,
		SecretKey: skRand,
		Role:      role,
		Buckets:   cleanBuckets,
		Managed:   true,
	}
	if err := s.cfg.S3Auth.AddCredential(cred); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.eng.Cipher() != nil {
		if err := SaveManagedS3KeysToStore(s.eng.Meta(), s.cfg.S3KeysPath, s.eng.Cipher(), s.cfg.S3Auth.ManagedCredentials()); err != nil {
			_ = s.cfg.S3Auth.RemoveCredential(cred.AccessKey)
			s.internalErr(w, r, "failed to persist S3 key", err)
			return
		}
	}
	s.audit(r, "s3key.create", "name", name, "access_key", cred.AccessKey, "role", role, "buckets", strings.Join(cleanBuckets, ","))
	writeJSON(w, http.StatusCreated, cred)
}

func (s *Server) handleDeleteS3Key(w http.ResponseWriter, r *http.Request) {
	if s.cfg.S3Auth == nil {
		writeErr(w, http.StatusServiceUnavailable, "S3 authenticator not attached")
		return
	}
	accessKey := strings.TrimSpace(r.PathValue("accessKey"))
	if accessKey == "" {
		writeErr(w, http.StatusBadRequest, "access key is required")
		return
	}
	if err := s.cfg.S3Auth.RemoveCredential(accessKey); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.eng.Cipher() != nil {
		if err := SaveManagedS3KeysToStore(s.eng.Meta(), s.cfg.S3KeysPath, s.eng.Cipher(), s.cfg.S3Auth.ManagedCredentials()); err != nil {
			s.internalErr(w, r, "key revoked in memory but failed to update encrypted store", err)
			return
		}
	}
	s.audit(r, "s3key.delete", "access_key", accessKey)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}
