# 2. Deployment Guide (Ubuntu 26.04+ & Podman Quadlets)

## Sizing a Small VM (e.g., 50 GB Disk) for Multi-Terabyte Cloud Storage

You do **not** need a matching local disk to use multi-terabyte Google Drive storage (2 TB, 5 TB, 20 TB, etc.). `drive-bucket` **auto-detects your Google Drive account's real storage quota** (`capacity_bytes: 0`) and only caches hot objects on local SSD:

| Disk Allocation (50 GB VM Example) | Recommended Size | Purpose |
| :--- | :--- | :--- |
| Ubuntu 26.04 + Podman + App DBs | ~15 GB | OS, container images, Postgres, Redis, Loki WAL, Immich thumbnails |
| `drive-bucket` SSD LRU Cache (`cache_max_bytes`) | **20–25 GB** | Hot read cache + async write-back staging (auto-evicts via LRU) |
| Metadata Catalog (`catalog.db` SQLite WAL) | ~25 MB per 100k objects | Fast ACID index for buckets, objects, virtual drives, throughput history & config |
| Free Headroom | ~10 GB | Safe buffer for large uploads & system updates |

> Because both the S3 gateway and read-only FUSE3 handles stream via **O(64 KiB) seekable AES-256-GCM decryption**, streaming multi-GB 4K movies uses negligible RAM.

---

## Option A: Full Host Daemon (S3 Gateway + Native Podman VolumeDriver + FUSE3)

Recommended when running **Jellyfin/Plex**, **Immich**, **Nextcloud**, **Loki**, and **Restic** on the same Ubuntu 26.04+ host.

### 1. Install Prerequisites
```bash
sudo apt update && sudo apt install -y podman fuse3
grep -qxF 'user_allow_other' /etc/fuse.conf || echo 'user_allow_other' | sudo tee -a /etc/fuse.conf
```

### 2. Install the Static Binary
Download the latest release from [GitHub Releases](https://github.com/daviantegroup/drive-bucket/releases) (or build with `make build-linux`):
```bash
tar -xzf drive-bucket_0.1.0_linux_amd64.tar.gz
install -Dm755 drive-bucket-linux-amd64 ~/.local/bin/drive-bucket
drive-bucket version
```

### 3. Initialize Config & Authorize Google Drive
```bash
drive-bucket init -credentials ~/client_secret.json
```
*(Add `-vault` to store all secrets directly in HashiCorp Vault—see [04-vault-security-and-dr.md](04-vault-security-and-dr.md).)*

### 4. Register Native Podman Volume Plugin
Create or edit `~/.config/containers/containers.conf` (replace `1000` with `id -u` if different):
```toml
[engine.volume_plugins]
drive-bucket = "/run/user/1000/drive-bucket/plugin.sock"
```

### 5. Enable the systemd User Service
```bash
install -Dm644 deploy/systemd/drive-bucket-daemon.service ~/.config/systemd/user/drive-bucket-daemon.service
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now drive-bucket-daemon.service
systemctl --user status drive-bucket-daemon.service
```

### 6. Verify Health & Native Volume Mount
```bash
curl -fsS http://127.0.0.1:5572/readyz
podman volume create --driver drive-bucket --opt bucket=media --opt readonly=true gdrive-media
podman run --rm -v gdrive-media:/media:ro,nocopy alpine df -h /media
```

> **Podman 5.7.0 Note (Rootful Quadlets & Images Declaring `VOLUME`):**
> Podman 5.7.0 stores `Mountpoint: ""` + `NeedsCopyUp: true` in its volume DB before calling `/VolumeDriver.Mount`, which can trigger `open : no such file or directory` on container start. Two clean workarounds:
> 1. **Pre-mount the volume** before container start (`ExecStartPre=/usr/bin/podman volume mount gdrive-media`) and pass `:ro,nocopy`, **or**
> 2. **Use the native FUSE3 systemd template unit** ([deploy/systemd/drive-bucket-mount@.service](../deploy/systemd/drive-bucket-mount@.service)) to mount `/mnt/drive-bucket/media` directly and bind-mount `Volume=/mnt/drive-bucket/media:/media:ro,rslave` in your Quadlet.

---

## Option B: Container-Only S3 Gateway (Podman Quadlet)

If you only need the **S3 Gateway** (for Loki, Nextcloud, Restic, or generic S3 apps) and want a hardened `FROM scratch` container (`9.42 MB`, 0 CVEs):

```bash
mkdir -p ~/.config/containers/systemd
cp deploy/quadlets/drive-bucket.network ~/.config/containers/systemd/
cp deploy/quadlets/drive-bucket.container ~/.config/containers/systemd/

loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user start drive-bucket-network.service drive-bucket.service
```

Other Podman containers attached to `Network=drive-bucket.network` connect directly to `http://drive-bucket:9000`.

---

## Option C: True Physical Block Device (`/dev/nbd0` — Real `XFS` / `ext4` Disk)

If you need full block-device semantics (`mkfs.xfs`, `mkfs.ext4`, hard links, `flock`, SQLite, Git), attach a thin-provisioned encrypted block device via Linux NBD. **XFS is strongly recommended** for virtual drives (especially multi-TiB volumes): XFS uses ~8 Allocation Groups instead of 65,536 `ext4` block groups, allocates inodes dynamically, formats an 8 TiB drive in ~2 seconds with minimal metadata writes, and avoids `ext4lazyinit` background write storms:

```bash
sudo apt update && sudo apt install -y nbd-client xfsprogs
sudo modprobe nbd

# Terminal 1: Start the encrypted NBD server (auto-detects Drive quota, or pass -size-gb <N>)
drive-bucket nbd -config ~/.config/drive-bucket/config.json -bucket nbd-disk0 -socket /run/user/$(id -u)/drive-bucket/nbd.sock

# Terminal 2: Attach /dev/nbd0, format as XFS (first time only), and mount!
sudo nbd-client -unix /run/user/$(id -u)/drive-bucket/nbd.sock /dev/nbd0 -b 4096
sudo mkfs.xfs -K /dev/nbd0
sudo mkdir -p /mnt/cloud-disk
sudo mount -t xfs -o discard,noatime /dev/nbd0 /mnt/cloud-disk
df -h /mnt/cloud-disk
```

> Use `-o discard,noatime` so deleted files issue `TRIM` and automatically delete unused 4 MiB encrypted blocks from Google Drive. Only mount a block device read-write on one host at a time. (For small drives under 100 GiB where `ext4` is preferred, use `sudo mkfs.ext4 -E nodiscard,lazy_itable_init=1,lazy_journal_init=1 /dev/nbd0`.)

---

## Multi-VM Deployments (1 Google Drive Account Across Multiple VMs)

You can safely share a single 20TB Google Drive account across multiple homelab VMs using either pattern:

### Pattern A: Isolated Vault Per VM (Recommended for Independent VMs)
Give each VM its own `gdrive.root_folder` (`DBKT_GDRIVE_ROOT_FOLDER`):
- **VM 1 (Media):** `DBKT_GDRIVE_ROOT_FOLDER=drive-bucket-vm-media`
- **VM 2 (Backups):** `DBKT_GDRIVE_ROOT_FOLDER=drive-bucket-vm-backups`
- **VM 3 (Apps):** `DBKT_GDRIVE_ROOT_FOLDER=drive-bucket-vm-apps`

All VMs share your 20TB storage pool with zero catalog collisions. Split `DBKT_QUOTA_DAILY_UPLOAD_BYTES` across VMs so their combined daily cap stays under 700 GiB (e.g. `230 GiB` each for 3 VMs).

### Pattern B: Centralized Virtual Drive Pool / Storage Appliance (1 Container Serving All VMs — Recommended)
Run a **single `drive-bucket` container** on one Storage VM with `DBKT_NBD_ENABLED=true` (exposing `:10809`) and `DBKT_UI_ENABLED=true`:
1. Set your pool size (e.g. `DBKT_MAX_STORAGE_BYTES=107374182400` for `100 GiB`, or `0` to auto-detect your Drive quota).
2. Open the Web Console (`:8080`) → **Virtual Drives** → **Create virtual drive** (e.g., `vm1-immich` `40 GiB` locked to `172.16.0.10`, `vm2-db` `30 GiB` locked to `172.16.0.11`). Strict hard allocation ensures you can never over-commit the pool.
3. Click **Attach** on any drive and run the generated `nbd-client` + `mount` snippet on the target VM (or install the **systemd auto-mount + `-persist` auto-reconnect** unit from the Attach modal or [deploy/systemd/drive-bucket-nbd@.service](../deploy/systemd/drive-bucket-nbd@.service) so the disk automatically re-mounts across VM reboots):
   ```bash
   sudo apt install -y nbd-client xfsprogs && sudo modprobe nbd
   sudo nbd-client -persist <storage-vm-ip> 10809 -N vm1-immich /dev/nbd0 -b 4096
   sudo mkfs.xfs -K /dev/nbd0   # first time only
   sudo mount -t xfs -o discard,noatime /dev/nbd0 /mnt/vm1-immich
   ```
4. You can also connect S3 apps (Loki, Nextcloud, Restic) to `:9000` on the same container simultaneously.

> **Important:** Never point two separate `drive-bucket` daemons at the **same** `gdrive.root_folder` simultaneously, as each daemon manages its own local `catalog.db` and encrypted `catalog.dbkt.snap`.

---

## Environment Variables Reference

All settings in `config.json` can be overridden via `DBKT_*` environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DBKT_LISTEN_ADDR` | `0.0.0.0:9000` | S3 HTTP gateway listen address |
| `DBKT_METRICS_ADDR` | `0.0.0.0:5572` | Prometheus `/metrics`, `/healthz`, `/readyz` address |
| `DBKT_METRICS_TOKEN` | *(empty = no auth)* | Optional Bearer token required on `/metrics` (`Authorization: Bearer <token>`); `/healthz` and `/readyz` stay unauthenticated for container probes. Strongly recommended when the metrics port is reachable from other hosts |
| `DBKT_MASTER_KEY_HEX` | *(required)* | 64-char hex (32-byte) AES-256 master encryption key |
| `DBKT_S3_ACCESS_KEY` | *(required)* | S3 SigV4 access key (min 8 chars) |
| `DBKT_S3_SECRET_KEY` | *(required)* | S3 SigV4 secret key (min 16 chars) |
| `DBKT_CACHE_MAX_BYTES` | `53687091200` (50 GiB) | Local SSD LRU cache cap (set `21474836480` for 20 GiB on a 50 GB VM) |
| `DBKT_MAX_STORAGE_BYTES` | `0` (auto-detect Drive quota) | Hard cloud storage cap (e.g. `107374182400` for 100 GiB out of 20TB); safe to grow or shrink anytime without data loss |
| `DBKT_WRITE_BACK` | `true` | Async background uploads from durable SSD cache |
| `DBKT_WRITE_WORKERS` | `4` | Concurrent Google Drive upload workers |
| `DBKT_QUOTA_DAILY_UPLOAD_BYTES` | `751619276800` (700 GiB) | UTC daily upload safety cap under Google's 750 GB limit |
| `DBKT_VOLUME_PLUGIN_ENABLED` | `false` (`true` via `init`) | Enable native Podman `VolumeDriver` Unix socket |
| `DBKT_NBD_ENABLED` | `false` | Enable centralized multi-VM NBD Virtual Drive Pool server (`:10809`) |
| `DBKT_NBD_ADDR` | `0.0.0.0:10809` | Multi-export NBD TCP listen address |
| `DBKT_NBD_PUBLIC_HOST` | *(auto-derived)* | Public IP/hostname shown in Web Console "Attach to VM" commands |
| `DBKT_NBD_BLOCK_SIZE` | `4194304` (4 MiB) | Encrypted cloud block size for virtual drives |
| `DBKT_UI_ENABLED` | `false` | Enable embedded PatternFly v6 Web Console (`:8080`) |
| `DBKT_UI_ADDR` | `127.0.0.1:8080` | Web Console listen address |
| `DBKT_UI_USER` | *(required if UI enabled)* | Web Console admin username (min 3 chars, separate from S3 keys) |
| `DBKT_UI_PASS` | *(required if UI enabled)* | Web Console admin password (min 12 chars, fail-closed). Prefer a PBKDF2 hash from `drive-bucket hash-password` (see below) |
| `DBKT_UI_TRUST_PROXY` | `false` | Trust `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Real-IP` / rightmost `X-Forwarded-For` from a reverse proxy. Enable **only** when the Web Console is reachable exclusively through that proxy |
| `DBKT_UI_PUBLIC_S3_URL` | *(auto-derived)* | Public S3 URL shown in Connect snippets & presigned links |
| `DBKT_TLS_CERT` / `DBKT_TLS_KEY` | *(optional)* | Native TLS 1.2/1.3 cert & key PEM for both S3 and Web Console (`DBKT_S3_TLS_*` / `DBKT_UI_TLS_*` override per listener) |
| `DBKT_KMS_PROVIDER` | `local` | Encryption key provider: `local`, `vault-transit`, or `oci-kms` |
| `DBKT_KMS_ACTIVE_KEY_ID` | `local-v1` | Active key ID for `DBK2` zero-downtime local key rotation |
| `DBKT_PREVIOUS_MASTER_KEYS` | *(optional)* | Comma-separated `keyid:64hex` retired keys for zero-downtime decryption |
| `DBKT_VAULT_ENABLED` | `false` | Hydrate all secrets & OAuth tokens from HashiCorp Vault KV v2 |
| `DBKT_VAULT_TRANSIT_MOUNT` / `DBKT_VAULT_TRANSIT_KEY` | `transit` / *(required)* | HashiCorp Vault Transit mount and key name (`DBKT_KMS_PROVIDER=vault-transit`) |
| `DBKT_OCI_CRYPTO_ENDPOINT`, `DBKT_OCI_KEY_OCID`, `DBKT_OCI_TENANCY_OCID`, `DBKT_OCI_USER_OCID`, `DBKT_OCI_FINGERPRINT`, `DBKT_OCI_PRIVATE_KEY_PATH` | *(required for OCI)* | Oracle Cloud Infrastructure Vault KMS / HSM configuration (`DBKT_KMS_PROVIDER=oci-kms`) |

### Hashing the Web Console Password (recommended)

Store a PBKDF2-HMAC-SHA256 hash instead of the plaintext admin password:

```bash
printf '%s' 'your-long-admin-password' | drive-bucket hash-password
# pbkdf2$sha256$210000$<salt>$<derived-key>
```

The hash is printed on stdout; quoting guidance is printed on stderr. Because the hash contains `$`, it must be quoted where shells or Compose would otherwise interpolate it:

| Where | How to set it |
| :--- | :--- |
| Shell / systemd `EnvironmentFile` | `DBKT_UI_PASS='pbkdf2$sha256$210000$…'` (single quotes) |
| Docker / Podman Compose `.env` or YAML | Escape every `$` as `$$`: `DBKT_UI_PASS=pbkdf2$$sha256$$210000$$…` |
| `config.json` | `"ui": { "password": "pbkdf2$sha256$210000$…" }` (no escaping needed) |

### Web Console API Clients and CSRF

Every state-changing `/api/*` request from an authenticated session must send both `X-Requested-With: drive-bucket-ui` **and** the per-session `X-CSRF-Token` returned as `csrf_token` by `POST /api/auth/login` and `GET /api/auth/me`. Requests missing the token are rejected with `403`.

### Virtual Drive Pool Capacity

Virtual drives are hard-allocated from the storage pool. The pool size is `DBKT_MAX_STORAGE_BYTES` when set, otherwise the Google Drive account's storage quota (accounts without a fixed limit use a 1 PiB ceiling). If the Drive quota cannot be read (for example while Drive is disconnected), creating or growing a virtual drive fails with `503` rather than over-allocating; set `DBKT_MAX_STORAGE_BYTES` to provision without a live quota lookup.
