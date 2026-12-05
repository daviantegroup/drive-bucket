<p align="center">
  <img src="docs/assets/logo.svg" alt="drive-bucket logo" width="84" height="84" />
</p>

<h1 align="center">drive-bucket</h1>

<p align="center">
  <a href="https://github.com/daviantegroup/drive-bucket/actions/workflows/ci.yml"><img src="https://github.com/daviantegroup/drive-bucket/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/daviantegroup/drive-bucket/actions/workflows/release.yml"><img src="https://github.com/daviantegroup/drive-bucket/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License" /></a>
</p>

**Zero-dependency, native Go** encrypted cloud storage engine, S3-compatible gateway, and native **Podman `VolumeDriver` + Linux FUSE3** daemon backed by Google Drive.

Turn any unused **Google Drive storage** (15 GB, 2 TB, 5 TB, 20 TB, or Workspace pooled tiers—**auto-detected automatically**) into encrypted S3 buckets, native Podman volumes, or centralized multi-VM physical `ext4`/`XFS` block devices—even on a **50 GB VM**. Zero `rclone`, zero MinIO, `CGO_ENABLED=0` pure-Go SQLite WAL catalog, and a **`FROM scratch` container image with 0 Trivy CVEs**.

---

## Key Capabilities

- **Client-Side AES-256-GCM Encryption (`DBK1` & `DBK2` Envelope KMS) + Per-Bucket Plaintext (Native Drive) Mode:** Per-object 256-bit DEKs, per-chunk AAD tamper protection, **zero-downtime key rotation** (`DBKT_KMS_ACTIVE_KEY_ID` + `DBKT_PREVIOUS_MASTER_KEYS`), direct HSM envelope encryption via **Oracle Cloud Infrastructure (OCI) Vault KMS** (`DBKT_KMS_PROVIDER=oci-kms`) or **HashiCorp Vault Transit** (`DBKT_KMS_PROVIDER=vault-transit`), plus an opt-in **per-bucket Plaintext (Native Drive)** mode that stores files in real nested Google Drive folders (`<root>/<bucket>/<path>`) with real MIME types and in-place overwrites so files stay directly accessible in Google Drive even if the server is offline.
- **O(64 KiB) Seekable Streaming:** Both S3 `Range` requests and read-only FUSE3 mounts decrypt only the exact requested 64 KiB chunks—stream 4K movies on low-RAM / 50 GB VMs.
- **Native S3-Compatible Gateway (`:9000`):** Constant-time AWS SigV4 header & query-string **Presigned URLs**, **Scoped S3 Access Keys** (per-bucket `readonly` / `readwrite` / `admin` RBAC, manageable via config or Web Console), `ListObjectsV2`, `Range` streaming, **Bucket Lifecycle TTL expiration**, and full **Multipart Uploads** (Loki, Nextcloud, Restic, Kopia).
- **Native TLS (`DBKT_TLS_CERT` / `DBKT_TLS_KEY`):** Optional native TLS 1.2/1.3 termination on both the S3 gateway (`:9000`) and Web Console (`:8080`) with hardened cipher suites, `Secure` session cookies, and `HSTS`.
- **Native Podman `VolumeDriver` + Linux FUSE3:** Zero-dependency Linux FUSE3 kernel driver + ref-counted Unix socket Podman plugin (`Driver=drive-bucket`) for Jellyfin/Plex and Immich External Libraries.
- **Centralized Multi-VM Virtual Drive Pool (`DBKT_NBD_ENABLED=true`, `:10809`):** Deploy a **single `drive-bucket` container** on 1 VM and carve strict hard-allocated virtual physical drives (e.g. `40 GiB` + `30 GiB` + `20 GiB` out of a `100 GiB` pool) to attach to any number of other Linux VMs as real `/dev/nbd0` (`ext4`/`XFS`) disks — complete with per-drive VM IP/CIDR allowlists, exclusive RW locking, live attachment tracking, grow-only resizing, and 1-click Attach + `systemd` auto-mount (`nbd-client -persist`) snippets in the Web Console.
- **Physical Block Device Mode (`drive-bucket nbd` → `/dev/nbd0`):** Standalone thin-provisioned 4 MiB encrypted block device over Linux NBD with dirty-block coalescing and `TRIM` space reclamation.
- **Crash-Safe Async Write-Back & Disaster Recovery:** Local SSD LRU cache absorbs bursts at NVMe speed, enforces Google's 750 GB/day upload cap safely, recovers dirty writes after crashes, and supports one-command CLI (`drive-bucket restore`) and in-UI encrypted catalog recovery.
- **HashiCorp Vault KV v2 Native Client:** Store all encryption keys, S3 keys, and auto-refreshing Google OAuth tokens directly in Vault (AppRole / Token auth) with **zero secrets on disk**.
- **Built-In Observability (`:5572`):** Prometheus `/metrics`, `/healthz`, `/readyz`, plus ready-to-import [Grafana dashboard](deploy/grafana/drive-bucket-dashboard.json) & [Prometheus alert rules](deploy/grafana/prometheus-alerts.yaml).
- **Embedded PatternFly v6 Admin Console (`:8080`, opt-in):** Real-time Donut Utilization & Throughput charts, Encrypted Drive File Explorer (upload with progress, O(64 KiB) decrypted preview, rename, bulk delete, AWS SigV4 presigned links, bucket TTLs), in-UI Google Drive OAuth setup, Scoped S3 Access Key management, one-click Disaster Recovery catalog restore, Volumes view, and Quick Connect snippets. Secured with separate fail-closed admin credentials (`DBKT_UI_ENABLED=true`, `DBKT_UI_USER`, `DBKT_UI_PASS`, Vault KV v2 compatible).

---

## Web Console

The opt-in embedded **PatternFly v6** Web Console (`:8080`, `DBKT_UI_ENABLED=true`) provides real-time storage & throughput telemetry, multi-VM virtual drive pool management, an encrypted file browser with O(64 KiB) preview & SigV4 presigned links, scoped S3 access keys, in-UI Google Drive OAuth, and one-click encrypted catalog DR restore.

### Overview & Live Throughput
![drive-bucket Web Console — Overview](docs/assets/console-overview.png)

### Centralized Multi-VM Virtual Drive Pool (NBD)
![drive-bucket Web Console — Virtual Drives](docs/assets/console-drives.png)

### Encrypted File Explorer & Object Inspector
![drive-bucket Web Console — Files](docs/assets/console-files.png)

---

## Architecture

```text
[ Loki / Nextcloud / Restic ] ──(S3 SigV4 :9000)──┐
[ Remote Linux VMs /dev/nbd0 ] ─(NBD Pool :10809)─┼──► drive-bucket Engine
[ Jellyfin / Immich / Podman ] ─(VolumeDriver /  ─┘     ├── AES-256-GCM (DBK1/DBK2) + OCI KMS / Vault Transit
                                 Linux FUSE3)           ├── Local SSD LRU Cache + Async Write-Back Queue
                                                        ├── Pure-Go SQLite WAL Catalog (VACUUM INTO DR Snapshots)
                                                        ├── Quota Guard (TPS + 700 GiB/day cap)
                                                        ├── Embedded PatternFly v6 Web Console (:8080)
                                                        └── Native Drive REST v3 Client (OAuth2 PKCE)
```

---

## Documentation Guides

| Guide | What You'll Learn |
| :--- | :--- |
| [**1. Google Cloud OAuth Setup**](docs/01-google-oauth-setup.md) | Creating your free BYO Desktop App credentials with least-privilege `drive.file` scope (2 min). |
| [**2. Ubuntu 26+ & Podman Deployment**](docs/02-deployment-ubuntu-podman.md) | Running 20TB on a 50 GB VM, systemd user daemon, Podman `VolumeDriver` setup, Quadlets, and env var reference. |
| [**3. Homelab App Integrations**](docs/03-app-integrations.md) | Copy-paste configs for **Grafana Loki**, **Nextcloud**, **Jellyfin/Plex**, **Immich**, **Restic**, and **Prometheus/Grafana**. |
| [**4. Vault, Key Rotation, Recovery & Uninstall**](docs/04-vault-security-and-dr.md) | Zero-secrets-on-disk HashiCorp Vault AppRole setup, `rotate-key`, `restore-catalog`, reclaiming Google Drive space if you lose your key, and troubleshooting. |

---

## 60-Second Quick Start

```bash
# 1. Install binary from GitHub Releases (or pull ghcr.io/daviantegroup/drive-bucket:latest)
tar -xzf drive-bucket_0.1.0_linux_amd64.tar.gz
install -Dm755 drive-bucket-linux-amd64 ~/.local/bin/drive-bucket

# 2. One-command setup wizard (generates keys, config.json, and runs PKCE OAuth login)
drive-bucket init -credentials ~/Downloads/client_secret.json

# 3. Start the S3 + Podman VolumeDriver daemon
install -Dm644 deploy/systemd/drive-bucket-daemon.service ~/.config/systemd/user/drive-bucket-daemon.service
systemctl --user enable --now drive-bucket-daemon.service
```

---

## CLI Commands

| Command | Description |
| :--- | :--- |
| `drive-bucket init` | One-command BYO setup wizard (supports `-credentials client_secret.json` and `-vault`) |
| `drive-bucket serve` | Run the S3 gateway, Podman `VolumeDriver` plugin, async write-back workers, and `/metrics` |
| `drive-bucket mount` | Mount a single encrypted bucket directly via native Linux FUSE3 |
| `drive-bucket nbd` | Expose a thin-provisioned encrypted block device (`/dev/nbd0` via `nbd-client`; auto-detects Drive quota or set `-size-gb`; `-readonly` for read-only exports) |
| `drive-bucket restore-catalog` | Disaster recovery: restore encrypted `catalog.dbkt.snap` from Google Drive |
| `drive-bucket rotate-key` | Re-encrypt all objects under a new key (prints the config plan first, resumable, re-wraps managed S3 keys; `-new-key-id` for `DBK2`) |
| `drive-bucket auth` | Run standalone PKCE (`S256`) Google Drive OAuth2 authorization |
| `drive-bucket keygen` | Generate a fresh 256-bit AES master key and S3 credentials (`-out` writes a new `0600` file and never overwrites without `-force`) |
| `drive-bucket hash-password` | Generate a PBKDF2-SHA256 hash for `DBKT_UI_PASS` (reads the password from stdin) |
| `drive-bucket healthcheck` | Probe local `/healthz` endpoint (used by container `HEALTHCHECK`) |

---

## License & Security

Licensed under the [Apache License 2.0](LICENSE). See [SECURITY.md](SECURITY.md) for cryptographic architecture and private vulnerability reporting, and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

*Disclaimer: `drive-bucket` is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Google LLC. Google Drive is a trademark of Google LLC.*
