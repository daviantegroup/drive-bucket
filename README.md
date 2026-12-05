<p align="center">
  <img src="docs/assets/logo.svg" alt="drive-bucket logo" width="84" height="84" />
</p>

<h1 align="center">drive-bucket</h1>

<p align="center">
  <a href="https://github.com/daviantegroup/drive-bucket/actions/workflows/ci.yml"><img src="https://github.com/daviantegroup/drive-bucket/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/daviantegroup/drive-bucket/actions/workflows/release.yml"><img src="https://github.com/daviantegroup/drive-bucket/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License" /></a>
</p>

`drive-bucket` is a single-binary storage gateway written in Go (`CGO_ENABLED=0`) that layers client-side `AES-256-GCM` envelope encryption and a local SSD write-back/LRU cache over Google Drive REST API v3. It exposes storage concurrently through an **S3-compatible HTTP API**, **Linux NBD block devices**, and a **Linux FUSE3 / Podman `VolumeDriver`**, managed via CLI or an optional embedded **PatternFly v6 Web Console**.

---

## Capabilities

### Encryption & Key Management
- **Authenticated Streaming Encryption (`DBK2`):** Encrypts objects in `64 KiB` `AES-256-GCM` frames with per-chunk nonces, AAD position binding, explicit final-frame truncation markers, and `O(1)` seekable `DecryptRange` for byte-range reads.
- **Enterprise KMS & Key Rotation:** Wraps per-object `256-bit` DEKs using a local multi-key keyring, **HashiCorp Vault Transit**, or **Oracle Cloud Infrastructure (OCI) Vault KMS**, backed by a bounded zero-on-evict DEK cache. Supports resumable key rotation (`drive-bucket rotate-key`) while preserving object timestamps and composite multipart `ETag`s.
- **Per-Bucket Storage Policy:** Supports encrypted buckets by default (sharded storage) alongside an opt-in **Plaintext (Native Drive)** mode that preserves standard directory hierarchies and MIME types in Google Drive with in-place resumable updates.

### Storage Interfaces
- **S3-Compatible Gateway (`:9000`):** AWS SigV4 authentication (headers, presigned URLs, and `aws-chunked` streaming checksums), multipart uploads (`CreateMultipartUpload`, `UploadPart`, byte-range `UploadPartCopy`, `CompleteMultipartUpload`), `CopyObject`, `DeleteObjects`, conditional requests (`If-Match`, `If-None-Match`, `If-Range`), `x-amz-meta-*` user metadata, lifecycle retention rules, and KMS-wrapped scoped IAM keys (`admin`, `readwrite`, `readonly`).
- **Linux NBD Virtual Drive Pool (`:10809`):** Fixed-Newstyle NBD server (`NBD_OPT_GO` / `NBD_OPT_LIST`) exporting thin-provisioned `4 MiB` encrypted block volumes (`/dev/nbdX` for `XFS` or `ext4`), with per-volume IPv4/IPv6 CIDR allowlists, exclusive single-writer leases, `FLUSH` and `TRIM` (`fstrim`) support, and online capacity expansion (`xfs_growfs` / `resize2fs`).
- **Linux FUSE3 & Podman `VolumeDriver`:** Native Linux FUSE3 kernel v7.31 protocol implementation and POSIX VFS with ref-counted per-inode shared `O_RDWR` disk staging, fast `O_TRUNC`, atomic subtree `rename`, persisted POSIX permissions/timestamps, and automatic startup remount recovery for active container volumes.

### Operations, Security & Observability
- **HashiCorp Vault KV v2 Integration:** Hydrates S3/UI credentials and auto-refreshing Google OAuth2 tokens directly into memory over TLS 1.2+ (supporting custom CAs, namespaces, AppRole login cooldowns, and proactive background token lease renewal) without writing plaintext secrets to disk.
- **Catalog & Disaster Recovery:** Pure-Go SQLite WAL metadata catalog (`modernc.org/sqlite`) with `O(log N)` paginated listing, Drive Changes API delta polling, encrypted remote snapshots (`catalog.dbkt.snap`), and `drive-bucket restore-catalog`.
- **Telemetry & Packaging:** Native TLS 1.2/1.3 termination, Prometheus `/metrics`, `/healthz`, `/readyz`, importable [Grafana dashboard](deploy/grafana/drive-bucket-dashboard.json) and [Prometheus alert rules](deploy/grafana/prometheus-alerts.yaml), and multi-architecture (`linux/amd64`, `linux/arm64`) rootless `FROM scratch` container images with Podman Quadlet and `systemd` units.

---

## Architecture

```text
[ Restic / Rclone / S3 Apps ] ──(S3 SigV4 :9000)──┐
[ Linux Hosts /dev/nbdX     ] ──(NBD Pool :10809)─┼──► drive-bucket
[ Podman Containers / FUSE3 ] ──(VolumeDriver)────┘     ├── Envelope Crypto (DBK2 AES-256-GCM + Vault / OCI KMS)
                                                        ├── Local SSD LRU Cache + Async Write-Back Queue
                                                        ├── SQLite WAL Metadata Catalog + Encrypted DR Snapshots
                                                        ├── API Pacing & Daily Upload Quota Circuit Breaker
                                                        ├── Optional PatternFly v6 Admin Console (:8080)
                                                        └── Google Drive REST v3 Client (OAuth2 PKCE)
```

### Operational Considerations
- **Tiered Throughput Profile:** Cached reads and write-back ingests run at local SSD and CPU `AES-256-GCM` speed; uncached cold reads and sustained write-back drain rates are governed by Google Drive v3 API latency and per-request rate limits. When the local cache reaches `cache_max_bytes` with pinned dirty data, writers block cleanly via backpressure until background uploads free capacity.
- **Write-Back Durability Window:** When `write_back` is enabled, client writes return after committing to the local SSD cache and SQLite WAL catalog. Queued uploads automatically resume after process restarts, but permanent loss of the local cache disk before `drive_bucket_pending_uploads` reaches `0` will lose unuploaded writes.
- **Workload Selection:** Object backups (`restic`, `rclone`) and sequential media/archive workloads fit S3 and FUSE mounts well. Workloads that generate high small-file metadata churn (such as relational databases or build trees) should use an `XFS` or `ext4` filesystem formatted over an **NBD Virtual Drive** (`4 MiB` blocks) to avoid per-file cloud API amplification.
- **API Governance:** `drive-bucket` uses user-supplied OAuth2 credentials (`drive.file` scope) and enforces configurable TPS rate limiting alongside a default `700 GiB/day` upload circuit breaker to operate within standard Google Drive account quotas.

---

## Web Console

The optional embedded **PatternFly v6** Web Console (`:8080`, `DBKT_UI_ENABLED=true`) provides storage and cache telemetry, virtual NBD drive management, a bucket/object browser with ephemeral read-only SigV4 presigned URLs, scoped S3 credential administration, PKCE Google Drive OAuth configuration, and catalog backup/restore controls. Authentication uses Argon2id password hashes with `Origin`, `X-Requested-With`, and CSRF token enforcement.

### Overview & Telemetry
![drive-bucket Web Console — Overview](docs/assets/console-overview.png)

### Virtual Drive Pool (NBD)
![drive-bucket Web Console — Virtual Drives](docs/assets/console-drives.png)

### Bucket Browser & Object Inspector
![drive-bucket Web Console — Files](docs/assets/console-files.png)

---

## Quick Start

```bash
# 1. Extract release binary (or pull ghcr.io/daviantegroup/drive-bucket:0.1.0)
tar -xzf drive-bucket_0.1.0_linux_amd64.tar.gz
install -Dm755 drive-bucket-linux-amd64 ~/.local/bin/drive-bucket

# 2. Initialize configuration, keys, and PKCE OAuth2 authorization
drive-bucket init -credentials ~/Downloads/client_secret.json

# 3. Enable and start the user systemd service
install -Dm644 deploy/systemd/drive-bucket-daemon.service ~/.config/systemd/user/drive-bucket-daemon.service
systemctl --user enable --now drive-bucket-daemon.service
```

---

## Documentation

| Guide | Scope |
| :--- | :--- |
| [**1. Google Cloud OAuth Setup**](docs/01-google-oauth-setup.md) | Configuring OAuth2 credentials with least-privilege `drive.file` access. |
| [**2. Linux, Podman & Systemd Deployment**](docs/02-deployment-ubuntu-podman.md) | Host daemon, rootless Podman Quadlets, `VolumeDriver` registration, and configuration reference. |
| [**3. Application Integrations**](docs/03-app-integrations.md) | Configuration examples for Restic, Grafana Loki, Nextcloud, Jellyfin/Plex, Immich, and Prometheus/Grafana. |
| [**4. Vault, Key Rotation & Disaster Recovery**](docs/04-vault-security-and-dr.md) | HashiCorp Vault KV v2 & Transit setup, `rotate-key`, `restore-catalog`, and operational recovery procedures. |

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `drive-bucket init` | Interactive configuration wizard (`-credentials client_secret.json`, `-vault`) |
| `drive-bucket serve` | Start the S3 gateway, NBD pool, Podman `VolumeDriver`, write-back workers, Web Console, and `/metrics` |
| `drive-bucket mount` | Mount a bucket directly at a local path via Linux FUSE3 |
| `drive-bucket nbd` | Export a standalone encrypted NBD block device (`/dev/nbdX`) |
| `drive-bucket restore-catalog` | Restore the local SQLite catalog from an encrypted remote `catalog.dbkt.snap` snapshot |
| `drive-bucket rotate-key` | Re-encrypt objects and managed S3 credentials under an updated KMS or master key |
| `drive-bucket auth` | Execute standalone OAuth2 PKCE (`S256`) authorization |
| `drive-bucket keygen` | Generate a `256-bit` master key and S3 credentials (`0600` permissions; requires `-force` to overwrite) |
| `drive-bucket hash-password` | Generate an Argon2id password hash from stdin for `DBKT_UI_PASS` |
| `drive-bucket healthcheck` | Probe the `/healthz` readiness endpoint |

---

## License & Security

Licensed under the [Apache License 2.0](LICENSE). Refer to [SECURITY.md](SECURITY.md) for cryptographic specifications and vulnerability disclosure procedures, and [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.

*`drive-bucket` is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Google LLC. Google Drive is a trademark of Google LLC.*
