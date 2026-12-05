#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-/tmp/nbd-e2e/drive-bucket}"
WORKDIR="$(mktemp -d /tmp/dbkt-nbd-e2e.XXXXXX)"
NBD_PID=""

cleanup() {
    local code=$?
    sudo umount "${WORKDIR}/mnt" 2>/dev/null || true
    sudo nbd-client -d /dev/nbd0 2>/dev/null || true
    if [ -n "${NBD_PID}" ] && kill -0 "${NBD_PID}" 2>/dev/null; then
        kill -TERM "${NBD_PID}" 2>/dev/null || true
        wait "${NBD_PID}" 2>/dev/null || true
    fi
    if [ "${code}" -ne 0 ]; then
        echo "=== NBD SERVER LOGS ==="
        cat "${WORKDIR}/nbd.log" 2>/dev/null || true
    fi
    rm -rf "${WORKDIR}"
    exit "${code}"
}
trap cleanup EXIT INT TERM

sudo modprobe nbd max_part=8
chmod +x "${BIN}"

eval "$("${BIN}" keygen | grep '^DBKT_')"
export DBKT_MASTER_KEY_HEX DBKT_S3_ACCESS_KEY DBKT_S3_SECRET_KEY
export DBKT_BACKEND=memory
export DBKT_DATA_DIR="${WORKDIR}/data"
export DBKT_CACHE_DIR="${WORKDIR}/cache"
mkdir -p "${WORKDIR}/data" "${WORKDIR}/cache" "${WORKDIR}/mnt"

echo "=== [1/4] Starting native drive-bucket NBD server (1 GiB thin-provisioned, 4 MiB encrypted blocks) ==="
"${BIN}" nbd -bucket nbd-test -size-gb 1 -listen 127.0.0.1:10809 > "${WORKDIR}/nbd.log" 2>&1 &
NBD_PID=$!
sleep 0.5

echo "=== [2/4] Attaching /dev/nbd0 via nbd-client & formatting as real ext4 ==="
sudo nbd-client 127.0.0.1 10809 /dev/nbd0 -b 4096 -N ""
sudo mkfs.ext4 -q -E nodiscard /dev/nbd0
sudo mount -o discard /dev/nbd0 "${WORKDIR}/mnt"
df -h "${WORKDIR}/mnt"

echo "=== [3/4] Writing 1 MiB binary + POSIX hardlink + remount persistence check ==="
sudo dd if=/dev/urandom of="${WORKDIR}/mnt/real-ext4.bin" bs=1024 count=1024 status=none
sudo ln "${WORKDIR}/mnt/real-ext4.bin" "${WORKDIR}/mnt/hardlink.bin"
ORIG_SHA="$(sudo sha256sum "${WORKDIR}/mnt/real-ext4.bin" | awk '{print $1}')"

sudo umount "${WORKDIR}/mnt"
sudo mount -o discard /dev/nbd0 "${WORKDIR}/mnt"
REMOUNT_SHA="$(sudo sha256sum "${WORKDIR}/mnt/hardlink.bin" | awk '{print $1}')"
[ "${ORIG_SHA}" = "${REMOUNT_SHA}" ] || { echo "FAIL: ext4 remount SHA mismatch (${ORIG_SHA} != ${REMOUNT_SHA})"; exit 1; }
echo "LIVE ext4 /dev/nbd0 REMOUNT + HARDLINK SHA-256 VERIFIED: ${REMOUNT_SHA}"

echo "=== [4/4] Clean unmount & disconnect ==="
sudo umount "${WORKDIR}/mnt"
sudo nbd-client -d /dev/nbd0
kill -TERM "${NBD_PID}"
wait "${NBD_PID}"
NBD_PID=""
echo "=== LIVE PHYSICAL NBD BLOCK DEVICE (/dev/nbd0 + ext4) E2E PASSED! ==="
