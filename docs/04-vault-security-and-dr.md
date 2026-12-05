# 4. KMS / HSM, Vault, Key Rotation, Scoped S3 Keys & Disaster Recovery

## Direct HSM / KMS Envelope Encryption (`DBK2`)

In addition to local BYOK keys (`DBK1`), `drive-bucket` natively supports **`DBK2` envelope encryption** where every object gets a fresh random 256-bit AES-GCM Data Encryption Key (DEK) wrapped by an external KMS/HSM. The root Key Encryption Key (KEK) never leaves your HSM.

### Option A: Oracle Cloud Infrastructure (OCI) Vault KMS / HSM
Zero external dependencies — uses native OCI HTTP Request Signing v1 (`rsa-sha256`) against your OCI Vault Crypto Endpoint:

```bash
export DBKT_KMS_PROVIDER="oci-kms"
export DBKT_OCI_CRYPTO_ENDPOINT="https://<vault-id>-crypto.kms.ap-mumbai-1.oraclecloud.com"
export DBKT_OCI_KEY_OCID="ocid1.key.oc1.ap-mumbai-1.<key-id>"
export DBKT_OCI_TENANCY_OCID="ocid1.tenancy.oc1..<tenancy-id>"
export DBKT_OCI_USER_OCID="ocid1.user.oc1..<user-id>"
export DBKT_OCI_FINGERPRINT="aa:bb:cc:dd:..."
export DBKT_OCI_PRIVATE_KEY_PATH="/etc/drive-bucket/oci_api_key.pem"
```
*(When `DBKT_KMS_PROVIDER=oci-kms`, `DBKT_MASTER_KEY_HEX` is not required unless you also need to decrypt legacy `DBK1` objects.)*

### Option B: HashiCorp Vault Transit Engine
```bash
export DBKT_KMS_PROVIDER="vault-transit"
export DBKT_VAULT_ADDR="https://vault.example.com:8200"
export DBKT_VAULT_ROLE_ID="<approle-role-id>"
export DBKT_VAULT_SECRET_ID="<approle-secret-id>"
export DBKT_VAULT_TRANSIT_MOUNT="transit"
export DBKT_VAULT_TRANSIT_KEY="drive-bucket-master"
```
Grant `transit/encrypt/drive-bucket-master`, `transit/decrypt/drive-bucket-master`, and `transit/rewrap/drive-bucket-master` in your Vault policy.

---

## Zero-Secrets-on-Disk with HashiCorp Vault (KV v2)

`drive-bucket` includes a native, zero-dependency HashiCorp Vault KV v2 client supporting **AppRole** (recommended for daemons), **Token** auth, **Vault Namespaces**, and custom homelab TLS CA certificates.

### 1. Create a Least-Privilege Vault Policy (`drive-bucket.hcl`)
```hcl
path "secret/data/drive-bucket/config" {
  capabilities = ["read"]
}

# OAuth access tokens auto-refresh hourly and persist straight back to Vault
path "secret/data/drive-bucket/oauth" {
  capabilities = ["read", "create", "update"]
}
```
```bash
vault policy write drive-bucket drive-bucket.hcl
```

### 2. Initialize Directly Into Vault
```bash
export VAULT_ADDR="https://vault.homelab.local:8200"
export VAULT_TOKEN="hvs.your-bootstrap-token"

drive-bucket init -vault -credentials ~/Downloads/client_secret.json
```
This writes `master_key_hex`, `s3_access_key`, `s3_secret_key`, `gdrive_client_id`, `gdrive_client_secret`, and your auto-refreshing Google OAuth token directly to Vault—**zero `secrets.env` or `gdrive-token.json` files are created on disk**.

### 3. Run Unattended With AppRole
Create an AppRole attached to the `drive-bucket` policy and pass only `DBKT_VAULT_ROLE_ID` and `DBKT_VAULT_SECRET_ID` (plus `DBKT_VAULT_CACERT` if using a private CA) to `drive-bucket-daemon.service`. `drive-bucket` automatically re-authenticates before lease expiry.

---

## Master Encryption Key Rotation

### Option A: Zero-Downtime Key Rotation (`DBK2` Keyring — Recommended)
You can rotate your master key without re-encrypting existing objects on Google Drive:
```bash
export DBKT_KMS_ACTIVE_KEY_ID="local-2026-02"
export DBKT_MASTER_KEY_HEX="<NEW_64_CHAR_HEX_KEY>"
export DBKT_PREVIOUS_MASTER_KEYS="local-2026-01:<OLD_64_CHAR_HEX_KEY>"
```
All new uploads are encrypted as `DBK2` under `local-2026-02`, while existing `DBK1` and `DBK2` objects continue decrypting seamlessly. With Vault Transit or OCI KMS, rotate the key version directly inside Vault/OCI.

### Option B: Offline Full Re-Encryption (`rotate-key`)
To re-encrypt every existing object under a new key:

1. Generate a new key into a **new** file (`keygen -out` refuses to overwrite an existing secrets file unless you pass `-force`):
   ```bash
   drive-bucket keygen -out ~/.config/drive-bucket/secrets.new.env
   ```
2. Stop the running daemon and run `rotate-key`. It refuses to start while `serve` holds the data-directory lock. If your objects use `DBK2` envelope encryption (`DBKT_KMS_ACTIVE_KEY_ID` is set), also pass `-new-key-id`:
   ```bash
   systemctl --user stop drive-bucket-daemon.service
   drive-bucket rotate-key \
     -config ~/.config/drive-bucket/config.json \
     -new-master-key-hex "<NEW_64_CHAR_HEX_KEY>" \
     -new-key-id "local-2026-12"
   ```
   The command prints the exact configuration changes **before** touching any data. Each object is streamed through a temp file in the cache directory, so memory use stays low regardless of object size. Managed S3 keys created in the Web Console are re-wrapped under the new key as well.
3. If the command is interrupted, re-run it with the same flags: objects already rotated stay readable because the new key is attached for decryption during rotation.
4. After it reports success, apply the printed changes: set `DBKT_MASTER_KEY_HEX` (or `master_key_hex` in Vault) to the new key, set `DBKT_KMS_ACTIVE_KEY_ID` to the new key ID for `DBK2`, and optionally keep the old key in `DBKT_PREVIOUS_MASTER_KEYS` until you have verified reads. Then restart the daemon.

> **Note:** With `vault-transit` or `oci-kms`, `rotate-key` needs no new key material; it re-encrypts every object so all DEKs are wrapped by the provider's current key version.

> **Note:** Web Console presigned download links are signed with a read-only key derived from the root S3 secret. They survive restarts, and rotating `DBKT_S3_SECRET_KEY` revokes every outstanding link.

---

## Scoped S3 Access Keys (Per-Bucket RBAC)

In addition to the root admin S3 key (`DBKT_S3_ACCESS_KEY` / `DBKT_S3_SECRET_KEY`), you can issue least-privilege keys scoped to specific buckets and roles (`readonly`, `readwrite`, `admin`):

- **Via Web Console (recommended):** Open **Connect → Scoped S3 Access Keys → Create access key**. Keys are encrypted at rest in `<data_dir>/s3-keys.enc` using your active master key / KMS and can be revoked immediately.
- **Via `config.json`:**
  ```json
  "security": {
    "s3_access_key": "root_admin_key",
    "s3_secret_key": "root_admin_secret_123456",
    "s3_credentials": [
      {
        "name": "Restic Backups",
        "access_key": "dbkt_restic_key",
        "secret_key": "restic_secret_key_123456",
        "role": "readwrite",
        "buckets": ["backups"]
      }
    ]
  }
  ```

---

## Native TLS

Enable native TLS 1.2/1.3 termination directly on `:9000` (S3) and `:8080` (Web Console) without a reverse proxy:
```bash
export DBKT_TLS_CERT="/etc/drive-bucket/tls/fullchain.pem"
export DBKT_TLS_KEY="/etc/drive-bucket/tls/privkey.pem"
```
Use `DBKT_S3_TLS_CERT` / `DBKT_S3_TLS_KEY` or `DBKT_UI_TLS_CERT` / `DBKT_UI_TLS_KEY` for separate listener certificates. When TLS is active, the Web Console automatically enables `Secure` session cookies and `Strict-Transport-Security` (HSTS).

---

## Disaster Recovery (`restore` / `restore-catalog` & Web Console)

`drive-bucket` stores all metadata, virtual drive definitions, 24-hour throughput history, runtime storage cap, and encrypted managed S3 keys in a single **pure-Go SQLite (WAL mode) database (`catalog.db`)** (with automatic one-time migration from legacy `catalog.json`).

Periodically (every 15m by default) and on clean shutdown, `drive-bucket` runs SQLite's atomic online `VACUUM INTO` backup, encrypts the resulting database into `catalog.dbkt.snap`, and uploads it to your `drive-bucket-vault` folder on Google Drive.

If your server dies, rebuild on a fresh host in 3 steps:

1. Install `drive-bucket` and restore your `DBKT_MASTER_KEY_HEX` (or KMS config) + Google OAuth credentials.
2. Restore the unified SQLite catalog via **either**:
   - **CLI:** `drive-bucket restore -config ~/.config/drive-bucket/config.json` *(alias for `restore-catalog`)*
   - **Web Console:** Sign in to `:8080`, connect Google Drive, and click **Overview → Restore catalog**.
3. All buckets, objects, virtual drives, throughput history, storage cap, and managed S3 keys are immediately restored (backward-compatible with legacy `v0.1.0` JSON snapshots too).

---

## Reclaiming Google Drive Space & Complete Uninstall

If you lose your `DBKT_MASTER_KEY_HEX`, lose access to your server, or decide to stop using `drive-bucket`, you can permanently delete all encrypted data and reclaim 100% of your Google Drive storage without needing the master key or CLI:

1. **Delete the vault folder in Google Drive:**
   - Open [drive.google.com](https://drive.google.com) and locate the single top-level folder **`drive-bucket-vault`** *(or whatever custom `gdrive.root_folder` name you configured)*.
   - Right-click **`drive-bucket-vault`** → **Move to trash**.
2. **Empty Trash to reclaim quota immediately:**
   - Open **Trash** in the left sidebar of Google Drive → click **Empty trash** → **Delete forever**.
   - *Note: Google Drive continues counting trashed files against your storage quota until Trash is emptied (or 30 days elapse).*
3. **Revoke OAuth access:**
   - Visit [myaccount.google.com/permissions](https://myaccount.google.com/permissions), select **`drive-bucket`**, and click **Delete all connections you have with drive-bucket**.
4. **Clean up local host files (optional):**
   ```bash
   systemctl --user disable --now drive-bucket-daemon.service
   rm -rf ~/.local/bin/drive-bucket \
          ~/.config/drive-bucket \
          ~/.local/share/drive-bucket \
          ~/.cache/drive-bucket \
          ~/.config/systemd/user/drive-bucket-daemon.service
   systemctl --user daemon-reload
   ```

---

## Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `Error: reading contents of volume "...": open : no such file or directory` (Podman 5.7) | Podman 5.7 libpod checks `NeedsCopyUp` before calling `/VolumeDriver.Mount`. Either add `ExecStartPre=/usr/bin/podman volume mount <vol>` + `:nocopy` to your `.container` Quadlet, or mount via [drive-bucket-mount@.service](../deploy/systemd/drive-bucket-mount@.service) and bind-mount `/mnt/drive-bucket/<bucket>`. |
| Quadlet rejects `Options=` in `.volume` file | Podman 5.7 Quadlet requires `PodmanArgs=--opt bucket=media --opt readonly=true` when `Device=` is unset (see [media.volume](../deploy/quadlets/media.volume)). |
| `fusermount3: option allow_other only allowed if 'user_allow_other' is set` | Run `echo 'user_allow_other' \| sudo tee -a /etc/fuse.conf`. |
| `403 AccessDenied` on S3 requests | Verify system clock (SigV4 enforces ±15m skew) and ensure client uses **path-style** S3 (`s3forcepathstyle: true`). |
| `429 SlowDown` on uploads | Daily UTC upload safety cap (`700 GiB`) reached; async write-back automatically resumes after UTC midnight. |
| `google-oauth: invalid_grant` after 7 days | External OAuth app is in *Testing* mode; switch to **Publish app** (or Workspace **Internal**) in Google Cloud Console and re-run `drive-bucket auth`. |
