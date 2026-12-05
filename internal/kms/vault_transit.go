package kms

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/daviantegroup/drive-bucket/internal/vault"
)

// VaultTransitWrapper wraps and unwraps DEKs using the HashiCorp Vault Transit secrets engine.
// The root KEK never leaves Vault (or its backing HSM when Vault Auto-Unseal/HSM is enabled).
type VaultTransitWrapper struct {
	client  *vault.Client
	mount   string
	keyName string
}

// NewVaultTransitWrapper creates a KMS KeyWrapper backed by HashiCorp Vault Transit.
func NewVaultTransitWrapper(client *vault.Client, mount, keyName string) (*VaultTransitWrapper, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: vault client is required", ErrInvalidConfig)
	}
	cleanKey, err := vault.ValidateSingleSegment(keyName)
	if err != nil {
		return nil, fmt.Errorf("%w: vault transit key_name: %v", ErrInvalidConfig, err)
	}
	rawMount := strings.Trim(strings.TrimSpace(mount), "/")
	if rawMount == "" {
		rawMount = "transit"
	}
	cleanMount, err := vault.ValidateRelativePath(rawMount)
	if err != nil {
		return nil, fmt.Errorf("%w: vault transit mount: %v", ErrInvalidConfig, err)
	}
	return &VaultTransitWrapper{
		client:  client,
		mount:   cleanMount,
		keyName: cleanKey,
	}, nil
}

func (v *VaultTransitWrapper) Provider() string { return "vault-transit" }

func (v *VaultTransitWrapper) ActiveKeyID() string {
	return "vault:" + v.mount + "/" + v.keyName
}

func parseVaultTransitKeyID(keyID string) (mount, keyName string, err error) {
	if !strings.HasPrefix(keyID, "vault:") {
		return "", "", fmt.Errorf("%w: %q", ErrUnknownKeyID, keyID)
	}
	rest := strings.TrimPrefix(keyID, "vault:")
	// Split on the LAST '/' so multi-segment Transit mounts (e.g. "corp/prod/transit/dbkt-key")
	// resolve mount="corp/prod/transit" and keyName="dbkt-key".
	slash := strings.LastIndexByte(rest, '/')
	if slash <= 0 || slash >= len(rest)-1 {
		return "", "", fmt.Errorf("%w: malformed vault transit key id %q", ErrUnwrapFailed, keyID)
	}
	cleanMount, merr := vault.ValidateRelativePath(rest[:slash])
	cleanKey, kerr := vault.ValidateSingleSegment(rest[slash+1:])
	if merr != nil || kerr != nil || cleanMount != rest[:slash] || cleanKey != rest[slash+1:] {
		return "", "", fmt.Errorf("%w: untrusted vault transit key id %q", ErrUnwrapFailed, keyID)
	}
	return cleanMount, cleanKey, nil
}

func (v *VaultTransitWrapper) WrapDEK(ctx context.Context, plaintextDEK []byte) (string, []byte, error) {
	b64 := base64.StdEncoding.EncodeToString(plaintextDEK)
	ct, err := v.client.TransitEncrypt(ctx, v.mount, v.keyName, b64)
	if err != nil {
		return "", nil, err
	}
	return v.ActiveKeyID(), []byte(ct), nil
}

func (v *VaultTransitWrapper) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	mount, keyName, err := parseVaultTransitKeyID(keyID)
	if err != nil {
		return nil, err
	}
	b64, err := v.client.TransitDecrypt(ctx, mount, keyName, string(wrappedDEK))
	if err != nil {
		if isTransientRemoteErr(ctx, err) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnwrapFailed, err)
	}
	plain, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 from vault transit", ErrUnwrapFailed)
	}
	return plain, nil
}

// RewrapDEK asks Vault Transit to re-wrap the DEK ciphertext under the latest key version
// without ever exposing the plaintext DEK.
func (v *VaultTransitWrapper) RewrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) (string, []byte, error) {
	mount, keyName, err := parseVaultTransitKeyID(keyID)
	if err != nil {
		return "", nil, err
	}
	ct, err := v.client.TransitRewrap(ctx, mount, keyName, string(wrappedDEK))
	if err != nil {
		return "", nil, err
	}
	return "vault:" + mount + "/" + keyName, []byte(ct), nil
}

func isTransientRemoteErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := err.Error()
	for _, code := range []string{"(429)", "(500)", "(502)", "(503)", "(504)", "HTTP 429:", "HTTP 500:", "HTTP 502:", "HTTP 503:", "HTTP 504:"} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}
