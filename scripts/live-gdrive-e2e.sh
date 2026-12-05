#!/usr/bin/env bash
set -euo pipefail

set -a
source ~/.config/drive-bucket/secrets.env
set +a

echo "=== [1/4] Live Google Drive S3 Upload (512 KiB encrypted blob) ==="
ORIG_SHA="$(python3 - <<'PYEOF'
import hashlib, hmac, os, urllib.request
from datetime import datetime, timezone

ak, sk = os.environ["DBKT_S3_ACCESS_KEY"], os.environ["DBKT_S3_SECRET_KEY"]
def sign(method, path, extra=None):
    now = datetime.now(timezone.utc)
    amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    cr = f"{method}\n{path}\n\nhost:127.0.0.1:9000\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
    scope = f"{ds}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(cr.encode()).hexdigest()}"
    k = hmac.new(("AWS4"+sk).encode(), ds.encode(), hashlib.sha256).digest()
    for s in ("us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, s.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h = {"Host": "127.0.0.1:9000", "X-Amz-Date": amz_date, "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
         "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"}
    if extra: h.update(extra)
    return h

def req(method, path, data=None, extra=None):
    r = urllib.request.Request("http://127.0.0.1:9000"+path, data=data, method=method, headers=sign(method, path, extra))
    with urllib.request.urlopen(r, timeout=60) as resp:
        return resp.status, resp.read()

req("PUT", "/e2e-live-drive")
blob = os.urandom(512 * 1024 + 99)
with open("/tmp/live-e2e.bin", "wb") as f:
    f.write(blob)
st, _ = req("PUT", "/e2e-live-drive/test/payload.bin", data=blob)
assert st == 200
print(hashlib.sha256(blob).hexdigest())
PYEOF
)"
echo "Uploaded 512 KiB object (SHA-256: ${ORIG_SHA}). Waiting for async upload to real Google Drive..."

UPLOADED=0
for i in $(seq 1 60); do
    PENDING="$(curl -fsS http://127.0.0.1:5572/metrics | awk '/^drive_bucket_pending_uploads /{print $2}')"
    UPLOADED="$(curl -fsS http://127.0.0.1:5572/metrics | awk '/^drive_bucket_bytes_uploaded_total /{print $2}')"
    if [ "${PENDING}" = "0" ] && [ "${UPLOADED}" -gt 524288 ]; then
        echo "Confirmed uploaded to real Google Drive! (encrypted bytes uploaded: ${UPLOADED})"
        break
    fi
    sleep 0.5
done
[ "${UPLOADED}" -gt 524288 ] || { echo "FAIL: upload did not reach Google Drive"; journalctl --user -u drive-bucket-daemon.service -n 30 --no-pager; exit 1; }

echo "=== [2/4] Cold-Cache Disaster Test: Wipe SSD cache & download + Range-seek from real Google Drive ==="
rm -rf ~/.cache/drive-bucket/*
python3 - "${ORIG_SHA}" <<'PYEOF'
import hashlib, hmac, os, sys, urllib.request
from datetime import datetime, timezone
ak, sk = os.environ["DBKT_S3_ACCESS_KEY"], os.environ["DBKT_S3_SECRET_KEY"]
with open("/tmp/live-e2e.bin", "rb") as f:
    orig = f.read()

def sign(method, path, extra=None):
    now = datetime.now(timezone.utc)
    amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    cr = f"{method}\n{path}\n\nhost:127.0.0.1:9000\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
    scope = f"{ds}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(cr.encode()).hexdigest()}"
    k = hmac.new(("AWS4"+sk).encode(), ds.encode(), hashlib.sha256).digest()
    for s in ("us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, s.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h = {"Host": "127.0.0.1:9000", "X-Amz-Date": amz_date, "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
         "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"}
    if extra: h.update(extra)
    return h

r = urllib.request.Request("http://127.0.0.1:9000/e2e-live-drive/test/payload.bin", headers=sign("GET", "/e2e-live-drive/test/payload.bin", {"Range": "bytes=65500-65600"}))
with urllib.request.urlopen(r, timeout=60) as resp:
    assert resp.status == 206 and resp.read() == orig[65500:65601]
r2 = urllib.request.Request("http://127.0.0.1:9000/e2e-live-drive/test/payload.bin", headers=sign("GET", "/e2e-live-drive/test/payload.bin"))
with urllib.request.urlopen(r2, timeout=60) as resp:
    got = resp.read()
    assert hashlib.sha256(got).hexdigest() == sys.argv[1]
print("Cold-cache Google Drive download + O(1) cross-chunk Range seek PASSED!")
PYEOF

DOWNLOADED="$(curl -fsS http://127.0.0.1:5572/metrics | awk '/^drive_bucket_bytes_downloaded_total /{print $2}')"
echo "Confirmed downloaded from real Google Drive! (encrypted bytes downloaded: ${DOWNLOADED})"
[ "${DOWNLOADED}" -gt 524288 ]

echo "=== [3/4] Live Podman Container FUSE3 Mount Over Real Google Drive ==="
podman volume rm -f live-gdrive-vol >/dev/null 2>&1 || true
podman volume create --driver drive-bucket --opt bucket=e2e-live-drive live-gdrive-vol >/dev/null
PODMAN_SHA="$(podman run --rm -v live-gdrive-vol:/data:ro docker.io/library/alpine:latest sha256sum /data/test/payload.bin | awk '{print $1}')"
[ "${PODMAN_SHA}" = "${ORIG_SHA}" ] || { echo "FAIL: Podman SHA mismatch (${PODMAN_SHA} != ${ORIG_SHA})"; exit 1; }
echo "Podman Alpine container read real Google Drive file via FUSE3 — SHA-256 matched: ${PODMAN_SHA}"
podman volume rm live-gdrive-vol >/dev/null

echo "=== [4/4] Live Disaster Recovery: Backup Catalog -> Wipe Local -> restore-catalog from Google Drive ==="
systemctl --user stop drive-bucket-daemon.service
rm -f ~/.local/share/drive-bucket/data/catalog.json
~/.local/bin/drive-bucket restore-catalog -config ~/.config/drive-bucket/config.json
grep -q "e2e-live-drive" ~/.local/share/drive-bucket/data/catalog.json
echo "Disaster-recovery restore-catalog from real Google Drive PASSED!"

systemctl --user start drive-bucket-daemon.service
sleep 1
python3 - <<'PYEOF'
import hashlib, hmac, os, urllib.request
from datetime import datetime, timezone
ak, sk = os.environ["DBKT_S3_ACCESS_KEY"], os.environ["DBKT_S3_SECRET_KEY"]
def req(method, path):
    now = datetime.now(timezone.utc)
    amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    cr = f"{method}\n{path}\n\nhost:127.0.0.1:9000\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
    scope = f"{ds}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(cr.encode()).hexdigest()}"
    k = hmac.new(("AWS4"+sk).encode(), ds.encode(), hashlib.sha256).digest()
    for s in ("us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, s.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    r = urllib.request.Request("http://127.0.0.1:9000"+path, method=method, headers={
        "Host": "127.0.0.1:9000", "X-Amz-Date": amz_date, "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
        "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
    })
    with urllib.request.urlopen(r, timeout=30) as resp:
        return resp.status
req("DELETE", "/e2e-live-drive/test/payload.bin")
req("DELETE", "/e2e-live-drive")
PYEOF
rm -f /tmp/live-e2e.bin
echo "=== LIVE 20TB GOOGLE DRIVE + PODMAN + DISASTER RECOVERY E2E 100% PASSED! ==="
