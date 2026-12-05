# 3. Homelab App Integration Guides

> **Golden Rule:** Store **bulk data** (media, photo archives, log chunks, backups, object blobs) on `drive-bucket`. Always keep **databases** (PostgreSQL, MariaDB, SQLite), **Redis**, **Loki WAL**, and **Immich thumbnails** on local SSD.

---

## 1. Grafana Loki (Logs on Encrypted Google Drive)

Configure Loki to ship log chunks and TSDB indexes to `drive-bucket` over S3 while keeping the active WAL on local SSD:

```yaml
schema_config:
  configs:
    - from: 2026-01-01
      store: tsdb
      object_store: s3
      schema: v13
      index:
        prefix: loki_index_
        period: 24h

storage_config:
  tsdb_shipper:
    active_index_directory: /loki/tsdb-index
    cache_location: /loki/tsdb-cache
  aws:
    bucketnames: loki-logs
    endpoint: drive-bucket:9000   # or 127.0.0.1:9000
    region: us-east-1
    access_key_id: ${DBKT_S3_ACCESS_KEY}
    secret_access_key: ${DBKT_S3_SECRET_KEY}
    insecure: true
    s3forcepathstyle: true

ingester:
  chunk_idle_period: 30m
  max_chunk_age: 2h
  chunk_target_size: 2097152 # 2 MB chunks minimize Drive API calls
  wal:
    dir: /loki/wal
```

---

## 2. Nextcloud (S3 Object Store)

Add to Nextcloud's `config/config.php` (or configure via **Administration → External storages → Amazon S3**):

```php
'objectstore' => [
  'class' => '\\OC\\Files\\ObjectStore\\S3',
  'arguments' => [
    'bucket' => 'nextcloud',
    'hostname' => 'drive-bucket',
    'port' => 9000,
    'use_ssl' => false,
    'use_path_style' => true,
    'autocreate' => true,
    'key' => 'YOUR_DBKT_S3_ACCESS_KEY',
    'secret' => 'YOUR_DBKT_S3_SECRET_KEY',
    'region' => 'us-east-1',
  ],
],
```

---

## 3. Jellyfin / Plex (Native Podman VolumeDriver)

1. Install [deploy/quadlets/media.volume](../deploy/quadlets/media.volume) into `~/.config/containers/systemd/`.
2. Mount `media.volume` natively in your Jellyfin Quadlet ([deploy/quadlets/jellyfin.container.example](../deploy/quadlets/jellyfin.container.example)):
   ```ini
   [Container]
   Volume=%h/.local/share/jellyfin/config:/config:rw
   Volume=%h/.cache/jellyfin:/cache:rw
   # Include ,nocopy so Podman 5.x skips copyUp into read-only cloud volumes
   Volume=media.volume:/media:ro,nocopy
   ```
   Read-only FUSE3 handles stream via **O(64 KiB) seekable AEAD decryption**, so seeking inside 4K movies works smoothly on low-RAM/small-disk VMs.

---

## 4. Immich (External Libraries + Encrypted S3 Backups)

Keep Immich's PostgreSQL, Redis, and `thumbs`/`encoded-video` on local SSD. Mount an encrypted `drive-bucket` volume for **External Libraries**:

```bash
podman volume create --driver drive-bucket --opt bucket=immich-archive --opt readonly=true immich-archive
```

Attach `-v immich-archive:/mnt/archive:ro` to `immich-server` and register `/mnt/archive` under **Administration → External Libraries**. Back up Immich's Postgres dumps and upload directory to S3 with Restic below.

---

## 5. Restic Backups (S3 Target)

```bash
export AWS_ACCESS_KEY_ID="YOUR_DBKT_S3_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="YOUR_DBKT_S3_SECRET_KEY"
export RESTIC_REPOSITORY="s3:http://127.0.0.1:9000/backups/homelab"
export RESTIC_PASSWORD="YOUR_RESTIC_PASSWORD"

restic init
restic backup ~/backups/postgres ~/immich/library
```

---

## 6. Prometheus & Grafana Monitoring

1. Scrape `drive-bucket:5572/metrics` (or `127.0.0.1:5572/metrics`) in Prometheus.
2. Load alert rules from [deploy/grafana/prometheus-alerts.yaml](../deploy/grafana/prometheus-alerts.yaml).
3. Import [deploy/grafana/drive-bucket-dashboard.json](../deploy/grafana/drive-bucket-dashboard.json) into Grafana for live gauges on daily 750 GB upload quota usage, SSD cache usage, pending async uploads, S3 throughput/errors, and active FUSE3 mounts.
