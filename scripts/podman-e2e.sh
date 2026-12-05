#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$HOME/drive-bucket-e2e/drive-bucket}"
WORKDIR="$(mktemp -d /tmp/dbkt-podman-e2e.XXXXXX)"
SOCK="/run/user/$(id -u)/drive-bucket/plugin.sock"
CONTAINERS_CONF="${HOME}/.config/containers/containers.conf"
DAEMON_PID=""

cleanup() {
    local code=$?
    podman volume rm -f gdrive-podman-vol >/dev/null 2>&1 || true
    if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    if [ "${code}" -ne 0 ]; then
        echo "=== DAEMON LOGS (FAILURE) ==="
        cat "${WORKDIR}/daemon.log" 2>/dev/null || true
    fi
    rm -rf "${WORKDIR}"
    exit "${code}"
}
trap cleanup EXIT INT TERM

echo "=== [1/5] Configuring Podman native volume plugin ==="
mkdir -p "${HOME}/.config/containers" "/run/user/$(id -u)/drive-bucket" "${WORKDIR}/mounts" "${WORKDIR}/data" "${WORKDIR}/cache"
if [ ! -f "${CONTAINERS_CONF}" ] || ! grep -q 'drive-bucket' "${CONTAINERS_CONF}"; then
    cat >> "${CONTAINERS_CONF}" <<EOF

[engine.volume_plugins]
drive-bucket = "${SOCK}"
EOF
fi
echo "Registered drive-bucket -> ${SOCK} in ${CONTAINERS_CONF}"

echo "=== [2/5] Starting drive-bucket daemon (allow_other=true) ==="
eval "$("${BIN}" keygen | grep '^DBKT_')"
export DBKT_MASTER_KEY_HEX DBKT_S3_ACCESS_KEY DBKT_S3_SECRET_KEY

cat > "${WORKDIR}/config.json" <<EOF
{
  "server": {
    "listen_addr": "127.0.0.1:19001",
    "region": "us-east-1",
    "read_header_timeout": "15s",
    "idle_timeout": "60s",
    "max_object_size_bytes": 104857600
  },
  "metrics": {
    "enabled": true,
    "listen_addr": "127.0.0.1:15573"
  },
  "volume_plugin": {
    "enabled": true,
    "socket_path": "${SOCK}",
    "mount_root": "${WORKDIR}/mounts",
    "capacity_bytes": 21990232555520,
    "allow_other": true
  },
  "storage": {
    "backend": "memory",
    "data_dir": "${WORKDIR}/data",
    "cache_dir": "${WORKDIR}/cache",
    "cache_max_bytes": 104857600,
    "write_back": true,
    "write_workers": 2,
    "sync_timeout": "30s"
  },
  "quota": {
    "max_tps": 100,
    "burst_tps": 100,
    "daily_upload_bytes": 10737418240
  },
  "log_level": "info"
}
EOF

"${BIN}" serve -config "${WORKDIR}/config.json" > "${WORKDIR}/daemon.log" 2>&1 &
DAEMON_PID=$!

for i in $(seq 1 50); do
    if curl -fsS http://127.0.0.1:15573/healthz >/dev/null 2>&1 && [ -S "${SOCK}" ]; then
        break
    fi
    sleep 0.1
done
curl -fsS http://127.0.0.1:15573/readyz | grep -qx "ready"
echo "Daemon ready on ${SOCK}"

echo "=== [3/5] Creating native Podman volume via --driver drive-bucket ==="
podman volume rm -f gdrive-podman-vol >/dev/null 2>&1 || true
podman volume create --driver drive-bucket --opt bucket=podman-media gdrive-podman-vol
podman volume inspect gdrive-podman-vol | grep -E '"Driver"|"Mountpoint"'

echo "=== [4/5] Running real Alpine Podman containers against encrypted FUSE3 volume ==="
WRITE_OUT="$(podman run --rm -v gdrive-podman-vol:/data docker.io/library/alpine:latest sh -c '
  set -e
  df -h /data
  mkdir -p /data/movies
  dd if=/dev/urandom of=/data/movies/podman-clip.bin bs=1024 count=256 status=none
  sha256sum /data/movies/podman-clip.bin
')"
echo "${WRITE_OUT}"
CTR1_SHA="$(echo "${WRITE_OUT}" | tail -n 1 | awk '{print $1}')"

# Second independent container mounts read-only and verifies exact SHA-256
CTR2_SHA="$(podman run --rm -v gdrive-podman-vol:/data:ro docker.io/library/alpine:latest sha256sum /data/movies/podman-clip.bin | awk '{print $1}')"
[ "${CTR1_SHA}" = "${CTR2_SHA}" ] || { echo "FAIL: container 2 SHA mismatch (${CTR1_SHA} != ${CTR2_SHA})"; exit 1; }
echo "Container 1 -> Container 2 (RO) SHA-256 verified: ${CTR2_SHA}"

# Cross-verify via S3 SigV4 HTTP gateway!
python3 - "${CTR1_SHA}" <<'PYEOF'
import hashlib, hmac, os, sys, urllib.request
from datetime import datetime, timezone
ak, sk = os.environ["DBKT_S3_ACCESS_KEY"], os.environ["DBKT_S3_SECRET_KEY"]
now = datetime.now(timezone.utc)
amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
path = "/podman-media/movies/podman-clip.bin"
cr = f"GET\n{path}\n\nhost:127.0.0.1:19001\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
scope = f"{ds}/us-east-1/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(cr.encode()).hexdigest()}"
k = hmac.new(("AWS4"+sk).encode(), ds.encode(), hashlib.sha256).digest()
for s in ("us-east-1", "s3", "aws4_request"):
    k = hmac.new(k, s.encode(), hashlib.sha256).digest()
sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
req = urllib.request.Request("http://127.0.0.1:19001"+path, headers={
    "Host": "127.0.0.1:19001", "X-Amz-Date": amz_date, "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
    "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
})
data = urllib.request.urlopen(req, timeout=15).read()
got_sha = hashlib.sha256(data).hexdigest()
assert got_sha == sys.argv[1], f"S3 read mismatch: {got_sha} != {sys.argv[1]}"
print("Podman Container -> S3 SigV4 cross-read SHA-256 verified:", got_sha)
PYEOF

echo "=== [5/5] Removing volume & verifying zero active FUSE mounts ==="
podman volume rm gdrive-podman-vol
sleep 0.3
curl -fsS http://127.0.0.1:15573/metrics | grep -qx 'drive_bucket_active_fuse_mounts 0'
echo "=== LIVE PODMAN + NATIVE drive-bucket VOLUME PLUGIN E2E PASSED! ==="
