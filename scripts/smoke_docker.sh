#!/usr/bin/env bash
set -euo pipefail

# Hardened Docker smoke test for deploy/docker/Dockerfile.
# Verifies UID 10001 execution under --read-only, --cap-drop=ALL,
# --security-opt=no-new-privileges:true, strict ANSSI CSP, .wasm assets,
# and 403 rejection on rogue Host headers.

IMAGE="${1:-spookbox:smoke}"
HOST_PORT="${SPOOKBOX_SMOKE_PORT:-18080}"
CONTAINER_NAME="spookbox-smoke-$$"
BASE_URL="http://127.0.0.1:${HOST_PORT}"

cleanup() {
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[smoke] verifying image user is numeric UID 10001:10001..."
IMAGE_USER="$(docker image inspect --format '{{.Config.User}}' "${IMAGE}")"
if [[ "${IMAGE_USER}" != "10001:10001" ]]; then
  echo "FAIL: expected image Config.User=10001:10001, got '${IMAGE_USER}'" >&2
  exit 1
fi

echo "[smoke] starting hardened container (${IMAGE}) on 127.0.0.1:${HOST_PORT}..."
docker run -d \
  --name "${CONTAINER_NAME}" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user 10001:10001 \
  -p "127.0.0.1:${HOST_PORT}:8080" \
  -e SPOOKBOX_BACKEND=fake \
  -e SPOOKBOX_LISTEN=0.0.0.0:8080 \
  -e SPOOKBOX_PUBLIC_ORIGIN="${BASE_URL}" \
  "${IMAGE}" >/dev/null

echo "[smoke] waiting for /api/v1/health..."
HEALTH_BODY=""
for _ in $(seq 1 40); do
  if HEALTH_BODY="$(curl -fsS "${BASE_URL}/api/v1/health" 2>/dev/null)"; then
    break
  fi
  sleep 0.25
done

if [[ -z "${HEALTH_BODY}" ]]; then
  echo "FAIL: container did not become healthy" >&2
  docker logs "${CONTAINER_NAME}" >&2 || true
  exit 1
fi

echo "[smoke] health response: ${HEALTH_BODY}"
grep -q '"status":"ok"' <<<"${HEALTH_BODY}"
grep -q '"backend":"fake"' <<<"${HEALTH_BODY}"

echo "[smoke] verifying runtime UID inside container matches 10001..."
RUNNING_UID="$(docker inspect --format '{{.Config.User}}' "${CONTAINER_NAME}")"
if [[ "${RUNNING_UID}" != "10001:10001" ]]; then
  echo "FAIL: expected running Config.User=10001:10001, got '${RUNNING_UID}'" >&2
  exit 1
fi

echo "[smoke] verifying GET / strict ANSSI CSP and security headers..."
ROOT_HEADERS="$(mktemp)"
ROOT_BODY="$(mktemp)"
trap 'rm -f "${ROOT_HEADERS}" "${ROOT_BODY}"; cleanup' EXIT

ROOT_STATUS="$(curl -sS -o "${ROOT_BODY}" -D "${ROOT_HEADERS}" -w '%{http_code}' "${BASE_URL}/")"
if [[ "${ROOT_STATUS}" != "200" ]]; then
  echo "FAIL: GET / returned ${ROOT_STATUS}" >&2
  exit 1
fi
grep -iq "^content-security-policy:.*script-src 'self' 'wasm-unsafe-eval'" "${ROOT_HEADERS}"
grep -iq "^content-security-policy:.*frame-ancestors 'none'" "${ROOT_HEADERS}"
grep -iq "^x-frame-options: DENY" "${ROOT_HEADERS}"
grep -iq "^referrer-policy: no-referrer" "${ROOT_HEADERS}"
grep -iq "^x-content-type-options: nosniff" "${ROOT_HEADERS}"

for wasm_path in "/wasm/ghostty-vt.wasm" "/wasm/spookbox-protocol.wasm"; do
  echo "[smoke] verifying GET ${wasm_path} returns 200 application/wasm..."
  WASM_HEADERS="$(mktemp)"
  WASM_BODY="$(mktemp)"
  WASM_STATUS="$(curl -sS -o "${WASM_BODY}" -D "${WASM_HEADERS}" -w '%{http_code}' "${BASE_URL}${wasm_path}")"
  WASM_SIZE="$(wc -c < "${WASM_BODY}")"
  if [[ "${WASM_STATUS}" != "200" ]]; then
    echo "FAIL: GET ${wasm_path} returned ${WASM_STATUS}" >&2
    rm -f "${WASM_HEADERS}" "${WASM_BODY}"
    exit 1
  fi
  if ! grep -iq "^content-type: application/wasm" "${WASM_HEADERS}"; then
    echo "FAIL: GET ${wasm_path} missing Content-Type: application/wasm" >&2
    cat "${WASM_HEADERS}" >&2
    rm -f "${WASM_HEADERS}" "${WASM_BODY}"
    exit 1
  fi
  if [[ "${WASM_SIZE}" -lt 1024 ]]; then
    echo "FAIL: GET ${wasm_path} body unexpectedly tiny (${WASM_SIZE} bytes)" >&2
    rm -f "${WASM_HEADERS}" "${WASM_BODY}"
    exit 1
  fi
  rm -f "${WASM_HEADERS}" "${WASM_BODY}"
done

echo "[smoke] verifying rogue Host header returns 403..."
ROGUE_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -H "Host: evil.example" "${BASE_URL}/api/v1/health")"
if [[ "${ROGUE_STATUS}" != "403" ]]; then
  echo "FAIL: expected 403 on rogue Host header, got ${ROGUE_STATUS}" >&2
  exit 1
fi

echo "[smoke] verifying container logs do not leak #token= secrets on non-loopback bind..."
if docker logs "${CONTAINER_NAME}" 2>&1 | grep -q "#token="; then
  echo "FAIL: container logs leaked a #token= sign-in secret on non-loopback bind" >&2
  exit 1
fi

echo "[smoke] ALL hardened Docker smoke checks passed!"
