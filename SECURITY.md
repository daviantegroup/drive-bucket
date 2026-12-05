# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/daviantegroup/drive-bucket/security/advisories/new

Include reproduction steps, affected version/commit, and impact assessment. We aim to acknowledge reports within 48 hours.

## Cryptographic & Security Design

- **Zero external dependencies:** Built exclusively with the Go standard library (`go.mod` has 0 third-party dependencies).
- **Client-side encryption:** Framed AES-256-GCM (`DBK1`) with per-object HMAC-SHA256 derived keys and per-chunk AAD binding `(magic, version, salt, chunkIndex, isFinal)`.
- **Least-privilege OAuth:** Uses `https://www.googleapis.com/auth/drive.file` with RFC 7636 PKCE (`S256`)—`drive-bucket` cannot read or modify unrelated Drive files.
- **S3 authentication:** Constant-time AWS SigV4 verification with a ±15 minute replay window.
- **Secrets management:** Supports zero-secrets-on-disk operation via HashiCorp Vault KV v2 (AppRole / Token auth) or `0600` local files.
- **Container posture:** Distroless non-root runtime (`UID 65532`), `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`.

> **Important:** Back up your `DBKT_MASTER_KEY_HEX` in a secure password manager or HashiCorp Vault. Losing the master key makes encrypted Drive data permanently unrecoverable.
