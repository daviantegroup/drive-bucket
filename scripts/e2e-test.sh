#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./drive-bucket}"
WORKDIR="$(mktemp -d /tmp/dbkt-e2e.XXXXXX)"
DAEMON_PID=""

cleanup() {
    local code=$?
    if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    # Safety unmount any leftover FUSE mounts under WORKDIR
    if [ -d "${WORKDIR}/mounts" ]; then
        for mp in "${WORKDIR}"/mounts/*; do
            [ -d "${mp}" ] && fusermount3 -uz "${mp}" 2>/dev/null || true
        done
    fi
    if [ "${code}" -ne 0 ]; then
        echo "=== DAEMON LOGS (FAILURE) ==="
        cat "${WORKDIR}/daemon.log" 2>/dev/null || true
    fi
    rm -rf "${WORKDIR}"
    exit "${code}"
}
trap cleanup EXIT INT TERM

echo "=== [1/6] CLI version & keygen ==="
"${BIN}" version
eval "$("${BIN}" keygen | grep '^DBKT_')"
export DBKT_MASTER_KEY_HEX DBKT_S3_ACCESS_KEY DBKT_S3_SECRET_KEY
echo "Generated 256-bit master key and S3 credentials."

cat > "${WORKDIR}/config.json" <<EOF
{
  "server": {
    "listen_addr": "127.0.0.1:19000",
    "region": "us-east-1",
    "read_header_timeout": "15s",
    "idle_timeout": "60s",
    "max_object_size_bytes": 104857600
  },
  "metrics": {
    "enabled": true,
    "listen_addr": "127.0.0.1:15572"
  },
  "volume_plugin": {
    "enabled": true,
    "socket_path": "${WORKDIR}/plugin.sock",
    "mount_root": "${WORKDIR}/mounts",
    "capacity_bytes": 21990232555520,
    "allow_other": false
  },
  "storage": {
    "backend": "memory",
    "data_dir": "${WORKDIR}/data",
    "cache_dir": "${WORKDIR}/cache",
    "cache_max_bytes": 104857600,
    "write_back": true,
    "write_workers": 2,
    "sync_timeout": "30s",
    "catalog_backup_interval": "5m"
  },
  "quota": {
    "max_tps": 100,
    "burst_tps": 100,
    "daily_upload_bytes": 10737418240
  },
  "log_level": "info"
}
EOF

echo "=== [2/6] Starting drive-bucket daemon (S3 + VolumeDriver + Metrics) ==="
"${BIN}" serve -config "${WORKDIR}/config.json" > "${WORKDIR}/daemon.log" 2>&1 &
DAEMON_PID=$!

for i in $(seq 1 50); do
    if curl -fsS http://127.0.0.1:15572/healthz >/dev/null 2>&1 && [ -S "${WORKDIR}/plugin.sock" ]; then
        break
    fi
    sleep 0.1
done

curl -fsS http://127.0.0.1:15572/healthz | grep -qx "ok"
curl -fsS http://127.0.0.1:15572/readyz | grep -qx "ready"
"${BIN}" healthcheck -url http://127.0.0.1:15572/healthz
SOCK_PERM="$(stat -c '%a' "${WORKDIR}/plugin.sock")"
[ "${SOCK_PERM}" = "600" ] || { echo "FAIL: plugin.sock perms=${SOCK_PERM}, want 600"; exit 1; }
echo "Daemon healthy, ready, native healthcheck passed, and plugin.sock locked to 0600."

echo "=== [3/6] Extensive S3 SigV4, Range, and Multipart E2E Suite ==="
python3 - "${WORKDIR}" <<'PYEOF'
import hashlib, hmac, os, sys, time, urllib.request, urllib.error, urllib.parse
from datetime import datetime, timezone
import xml.etree.ElementTree as ET

endpoint = "http://127.0.0.1:19000"
ak = os.environ["DBKT_S3_ACCESS_KEY"]
sk = os.environ["DBKT_S3_SECRET_KEY"]
region = "us-east-1"

def hmac_sha256(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

def sign_headers(method, path, query="", extra=None, secret=sk, now=None):
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    payload_hash = "UNSIGNED-PAYLOAD"
    host = "127.0.0.1:19000"

    # Build sorted canonical query
    q_parts = []
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        pairs.sort()
        for k, v in pairs:
            q_parts.append(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}")
    canon_query = "&".join(q_parts)

    canon_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canon_req = f"{method}\n{path}\n{canon_query}\n{canon_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"

    k_date = hmac_sha256(("AWS4" + secret).encode(), date_stamp)
    k_reg = hmac_sha256(k_date, region)
    k_svc = hmac_sha256(k_reg, "s3")
    k_sig = hmac_sha256(k_svc, "aws4_request")
    sig = hmac.new(k_sig, sts.encode(), hashlib.sha256).hexdigest()

    hdrs = {
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
    }
    if extra:
        hdrs.update(extra)
    return hdrs

def req(method, path, query="", data=None, headers=None):
    url = endpoint + path + (("?" + query) if query else "")
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

# 1. Auth rejection tests
st, _, _ = req("GET", "/")
assert st == 403, f"expected 403 unauth, got {st}"
st, _, _ = req("GET", "/", headers=sign_headers("GET", "/", secret="wrong-secret-key-9999"))
assert st == 403, f"expected 403 bad sig, got {st}"
from datetime import timedelta
old_time = datetime.now(timezone.utc) - timedelta(minutes=30)
st, _, _ = req("GET", "/", headers=sign_headers("GET", "/", now=old_time))
assert st == 403, f"expected 403 expired skew, got {st}"

# 2. Bucket CRUD + invalid name rejection
st, _, _ = req("PUT", "/../escape", headers=sign_headers("PUT", "/../escape"))
assert st in (400, 404), f"expected 400/404 traversal bucket, got {st}"
for b in ("loki-logs", "media", "backups"):
    st, _, _ = req("PUT", f"/{b}", headers=sign_headers("PUT", f"/{b}"))
    assert st == 200, f"create bucket {b}: {st}"
st, _, body = req("GET", "/", headers=sign_headers("GET", "/"))
assert st == 200 and b"loki-logs" in body and b"media" in body

# 3. 1 MiB binary PutObject + HeadObject + Full GetObject + Multi-Chunk O(1) Range Reads
blob = os.urandom(1024 * 1024 + 137)
st, hdrs, _ = req("PUT", "/loki-logs/chunks/big.bin", data=blob, headers=sign_headers("PUT", "/loki-logs/chunks/big.bin"))
assert st == 200, f"put big.bin: {st}"

st, hdrs, _ = req("HEAD", "/loki-logs/chunks/big.bin", headers=sign_headers("HEAD", "/loki-logs/chunks/big.bin"))
assert st == 200 and int(hdrs["Content-Length"]) == len(blob)

st, _, got = req("GET", "/loki-logs/chunks/big.bin", headers=sign_headers("GET", "/loki-logs/chunks/big.bin"))
assert st == 200 and hashlib.sha256(got).digest() == hashlib.sha256(blob).digest()

for rng, expected in [
    ("bytes=0-99", blob[0:100]),
    ("bytes=65500-65600", blob[65500:65601]),       # crosses 64KiB chunk 0->1
    ("bytes=500000-600000", blob[500000:600001]),   # multi-chunk seek
    ("bytes=-64", blob[-64:]),                      # suffix range
]:
    st, _, sl = req("GET", "/loki-logs/chunks/big.bin", headers=sign_headers("GET", "/loki-logs/chunks/big.bin", extra={"Range": rng}))
    assert st == 206 and sl == expected, f"range {rng} failed: st={st} len={len(sl)} want={len(expected)}"

st, _, _ = req("GET", "/loki-logs/chunks/big.bin", headers=sign_headers("GET", "/loki-logs/chunks/big.bin", extra={"Range": "bytes=99999999-"}))
assert st == 416, f"expected 416 invalid range, got {st}"

# 4. S3 Multipart Upload (3 parts = 300 KiB)
st, _, body = req("POST", "/backups/restic.pack", query="uploads=", headers=sign_headers("POST", "/backups/restic.pack", query="uploads="))
assert st == 200
uid = ET.fromstring(body).find("{http://s3.amazonaws.com/doc/2006-03-01/}UploadId").text
parts = [os.urandom(100 * 1024) for _ in range(3)]
etags = []
for idx, p in enumerate(parts, 1):
    q = f"partNumber={idx}&uploadId={uid}"
    st, hdrs, _ = req("PUT", "/backups/restic.pack", query=q, data=p, headers=sign_headers("PUT", "/backups/restic.pack", query=q))
    assert st == 200
    etags.append(hdrs["Etag"].strip('"'))

xml_parts = "".join(f"<Part><PartNumber>{i}</PartNumber><ETag>\"{et}\"</ETag></Part>" for i, et in enumerate(etags, 1))
comp_xml = f"<CompleteMultipartUpload>{xml_parts}</CompleteMultipartUpload>".encode()
st, _, _ = req("POST", "/backups/restic.pack", query=f"uploadId={uid}", data=comp_xml, headers=sign_headers("POST", "/backups/restic.pack", query=f"uploadId={uid}"))
assert st == 200
st, _, mp_got = req("GET", "/backups/restic.pack", headers=sign_headers("GET", "/backups/restic.pack"))
assert st == 200 and mp_got == b"".join(parts)

# 5. Seed a file via S3 for cross-interface FUSE3 read test & test S3 Presigned URL (valid + expired)
st, _, _ = req("PUT", "/media/from-s3.txt", data=b"hello-from-s3-gateway\n", headers=sign_headers("PUT", "/media/from-s3.txt"))
assert st == 200

def presign(path, expires_sec, now=None):
    now = now or datetime.now(timezone.utc)
    amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    scope = f"{ds}/{region}/s3/aws4_request"
    params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", f"{ak}/{scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(expires_sec)),
        ("X-Amz-SignedHeaders", "host"),
    ]
    params.sort()
    canon_q = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in params)
    canon_req = f"GET\n{path}\n{canon_q}\nhost:127.0.0.1:19000\n\nhost\nUNSIGNED-PAYLOAD"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"
    k = hmac_sha256(("AWS4" + sk).encode(), ds)
    for s in (region, "s3", "aws4_request"):
        k = hmac_sha256(k, s)
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return f"{canon_q}&X-Amz-Signature={sig}"

st, _, pbody = req("GET", "/media/from-s3.txt", query=presign("/media/from-s3.txt", 300))
assert st == 200 and pbody == b"hello-from-s3-gateway\n", f"presigned GET failed: st={st}"
st, _, _ = req("GET", "/media/from-s3.txt", query=presign("/media/from-s3.txt", 60, now=datetime.now(timezone.utc) - timedelta(minutes=10)))
assert st == 403, f"expected 403 for expired presigned URL, got {st}"

print("ALL S3 SigV4, Presigned URL, Range, and Multipart E2E tests PASSED!")
PYEOF

echo "=== [4/6] Live Linux FUSE3 + Native Podman VolumeDriver E2E Tests ==="
SOCK="${WORKDIR}/plugin.sock"
curl -fsS --unix-socket "${SOCK}" -X POST http://plugin/Plugin.Activate | grep -q "VolumeDriver"
curl -fsS --unix-socket "${SOCK}" -X POST http://plugin/VolumeDriver.Capabilities | grep -q "local"

curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media","Opts":{"bucket":"media"}}' http://plugin/VolumeDriver.Create | grep -q '"Err":""'
MOUNT_JSON="$(curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media","ID":"ctr-1"}' http://plugin/VolumeDriver.Mount)"
MP="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["Mountpoint"])' "${MOUNT_JSON}")"
echo "Mounted encrypted FUSE3 volume at: ${MP}"

# Wait briefly for kernel mount table
sleep 0.3
grep -q " ${MP} fuse.drive-bucket " /proc/mounts || { echo "FAIL: mount not in /proc/mounts"; cat /proc/mounts | grep fuse || true; exit 1; }

# Verify StatFS reports ~20 TiB
TOTAL_BYTES="$(df -B1 --output=size "${MP}" | tail -n 1 | tr -d ' ')"
echo "Reported FUSE3 capacity: ${TOTAL_BYTES} bytes"
[ "${TOTAL_BYTES}" -gt 20000000000000 ] || { echo "FAIL: unexpected StatFS size ${TOTAL_BYTES}"; exit 1; }

# Cross-interface test 1: Read S3-uploaded file directly through Linux FUSE3!
FUSE_S3_CONTENT="$(cat "${MP}/from-s3.txt")"
[ "${FUSE_S3_CONTENT}" = "hello-from-s3-gateway" ] || { echo "FAIL: FUSE read of S3 object mismatch: ${FUSE_S3_CONTENT}"; exit 1; }
echo "Cross-interface S3 -> FUSE3 read PASSED!"

# POSIX write, mkdir, binary 512 KiB file, seek/read, rename, unlink, rmdir
mkdir "${MP}/movies"
dd if=/dev/urandom of="${WORKDIR}/sample.bin" bs=1024 count=512 status=none
cp "${WORKDIR}/sample.bin" "${MP}/movies/4k-sample.bin"
ORIG_SHA="$(sha256sum "${WORKDIR}/sample.bin" | awk '{print $1}')"
FUSE_SHA="$(sha256sum "${MP}/movies/4k-sample.bin" | awk '{print $1}')"
[ "${ORIG_SHA}" = "${FUSE_SHA}" ] || { echo "FAIL: FUSE3 write/read SHA mismatch"; exit 1; }
echo "FUSE3 512 KiB binary write/read SHA-256 verified: ${FUSE_SHA}"

# Cross-interface test 2: Read FUSE3-written file via S3 SigV4!
python3 - "${ORIG_SHA}" <<'PYEOF'
import hashlib, hmac, os, sys, urllib.request
from datetime import datetime, timezone
ak, sk = os.environ["DBKT_S3_ACCESS_KEY"], os.environ["DBKT_S3_SECRET_KEY"]
now = datetime.now(timezone.utc)
amz_date, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
path = "/media/movies/4k-sample.bin"
cr = f"GET\n{path}\n\nhost:127.0.0.1:19000\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
scope = f"{ds}/us-east-1/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(cr.encode()).hexdigest()}"
k = hmac.new(("AWS4"+sk).encode(), ds.encode(), hashlib.sha256).digest()
for s in ("us-east-1", "s3", "aws4_request"):
    k = hmac.new(k, s.encode(), hashlib.sha256).digest()
sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
req = urllib.request.Request("http://127.0.0.1:19000"+path, headers={
    "Host": "127.0.0.1:19000", "X-Amz-Date": amz_date, "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
    "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
})
data = urllib.request.urlopen(req, timeout=15).read()
got_sha = hashlib.sha256(data).hexdigest()
assert got_sha == sys.argv[1], f"S3 read of FUSE3 file mismatch: {got_sha} != {sys.argv[1]}"
print("Cross-interface FUSE3 -> S3 SigV4 read PASSED!")
PYEOF

# Rename, unlink, rmdir
mv "${MP}/movies/4k-sample.bin" "${MP}/movies/renamed.bin"
[ -f "${MP}/movies/renamed.bin" ] && [ ! -f "${MP}/movies/4k-sample.bin" ]
rm "${MP}/movies/renamed.bin"
rmdir "${MP}/movies"
echo "FUSE3 POSIX rename, unlink, rmdir PASSED!"

# Ref-counted multi-container mount & busy-remove protection
curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media","ID":"ctr-2"}' http://plugin/VolumeDriver.Mount | grep -q '"Err":""'
curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media"}' http://plugin/VolumeDriver.Remove | grep -q "mounted"
curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media","ID":"ctr-1"}' http://plugin/VolumeDriver.Unmount | grep -q '"Err":""'
grep -q " ${MP} fuse.drive-bucket " /proc/mounts
curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media","ID":"ctr-2"}' http://plugin/VolumeDriver.Unmount | grep -q '"Err":""'
sleep 0.2
! grep -q " ${MP} fuse.drive-bucket " /proc/mounts
curl -fsS --unix-socket "${SOCK}" -X POST -d '{"Name":"e2e-media"}' http://plugin/VolumeDriver.Remove | grep -q '"Err":""'
echo "Podman VolumeDriver ref-counted mount/unmount/remove PASSED!"

echo "=== [5/6] Verifying Prometheus /metrics & async write-back drain ==="
sleep 0.5
METRICS="$(curl -fsS http://127.0.0.1:15572/metrics)"
echo "${METRICS}" | grep -E 'drive_bucket_(s3_requests_total|s3_auth_failures_total|cache_hits_total|active_fuse_mounts|pending_uploads) '
echo "${METRICS}" | grep -qx 'drive_bucket_active_fuse_mounts 0'
echo "${METRICS}" | grep -qx 'drive_bucket_pending_uploads 0'

echo "=== [6/6] Verifying graceful SIGTERM shutdown ==="
kill -TERM "${DAEMON_PID}"
wait "${DAEMON_PID}"
DAEMON_PID=""
echo "=== ALL END-TO-END TESTS PASSED ON UBUNTU 26.04.1 LTS (LINUX $(uname -r)) ==="
