# Spookbox Live Qualification Runbook

This runbook records exact end-to-end verification commands for environments that cannot be exercised inside GitHub-hosted CI or restricted cloud egress proxies:

1. **Local macOS (`darwin-arm64`)** using Apple `Hypervisor.framework` (`--backend local`)
2. **Linux KVM (`linux-x86_64` / nested-virt `linux-arm64`)** using `/dev/kvm` (`--backend local`, native and Docker)
3. **Microsandbox Managed Cloud (`api.microsandbox.dev`)** live WebSocket PTY and TLS secret proxy (direct local network outside egress proxies that block outbound WS upgrades)
4. **Hardened Docker image** (`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, UID `10001`) + OSV container scan

---

## 0. Build Prerequisites

```sh
bun install --frozen-lockfile
bun run build
```

> `bun run build` runs `moon run :build` in dependency order (`spookbox-protocol-wasm:build` → `web:build` → `spookbox-cli:build`), producing `./target/release/spookbox` with embedded web assets. On first run it automatically downloads, SHA-256 verifies, and caches pinned `wasm-bindgen 0.2.130` under `target/.tools/` (on macOS `arm64`/`x86_64` and Linux `x86_64`/`arm64`) if not already installed on `PATH`.

For cloud-only lean builds (no `libkrun` / local hypervisor dependency):

```sh
bunx moon run web:build
cargo build --release -p spookbox-cli --no-default-features --features cloud,server --locked
```

---

## 1. Local macOS (`darwin-arm64`, Hypervisor.framework)

Build the sync-capable BYO shell guest image (includes `tar`, `zstd`, and `git`):

```sh
docker build -f images/shell.Containerfile -t spookbox-shell:local .
```

Verify `microsandbox` local runtime boot, browser CSP workspace, simultaneous CLI + browser multi-client attach, and conflict-safe sealed workspace sync:

```sh
export SPOOKBOX_AUTH_TOKEN="$(openssl rand -hex 32)"

./target/release/spookbox serve \
  --backend local \
  --listen 127.0.0.1:8080 \
  --templates-dir ./templates
```

In a second terminal:

```sh
export SPOOKBOX_GATEWAY_URL="http://127.0.0.1:8080"
export SPOOKBOX_AUTH_TOKEN="<same token>"

mkdir -p /tmp/sbx-qual && printf 'hello=world\n' > /tmp/sbx-qual/app.txt && printf 'SECRET=do-not-sync\n' > /tmp/sbx-qual/.env

./target/release/spookbox up /tmp/sbx-qual --template shell --detach --json
```

Expected checks:

- Inside `spookbox attach <id>`: `ls -la /workspace` shows `app.txt` and **does NOT** contain `.env`.
- Opening the printed loopback single-use `#token=` URL in a browser shows the live terminal with `0` console CSP errors, strips `#token=` from the URL bar, and mirrors keystrokes with `spookbox attach <id> --readonly`.
- Detaching with `Ctrl-]` leaves the microVM running (`spookbox ls` still lists it).
- After editing `/workspace/app.txt` inside the guest and modifying `/tmp/sbx-qual/app.txt` on the host:
  - `./target/release/spookbox diff <id>` prints a unified diff.
  - `./target/release/spookbox apply <id>` exits with status **`2`** without modifying the host file.
  - `./target/release/spookbox apply <id> --patch /tmp/sbx.patch` writes a valid unified patch.
  - `./target/release/spookbox apply <id> --force` applies the guest file cleanly.
- `./target/release/spookbox rm <id>` stops and deletes the microVM.

---

## 2. Linux KVM (`linux-x86_64` / Nested-Virt `linux-arm64`, `/dev/kvm`)

Confirm KVM availability and group membership:

```sh
test -r /dev/kvm && test -w /dev/kvm && echo "KVM accessible"
```

### 2a. Native Binary Qualification

Run the exact same `spookbox serve --backend local` + `up` / `attach` / `diff` / `apply` / `rm` sequence from Section 1 above. Verify microVM boot latency and `dmesg` / `journalctl -u spookbox` show zero seccomp or device denials.

### 2b. Docker `/dev/kvm` Container Qualification

Build with both `local` and `cloud` features enabled:

```sh
docker build \
  -f deploy/docker/Dockerfile \
  --build-arg SPOOKBOX_FEATURES=local,cloud,server \
  -t spookbox:kvm-qual .

KVM_GID="$(stat -c '%g' /dev/kvm)"
export SPOOKBOX_AUTH_TOKEN="$(openssl rand -hex 32)"

docker run --rm -it \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /var/lib/spookbox:rw,nosuid,nodev,size=2g \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user "10001:10001" \
  --group-add "${KVM_GID}" \
  --device /dev/kvm:/dev/kvm \
  -p 127.0.0.1:8080:8080 \
  -e SPOOKBOX_BACKEND=local \
  -e SPOOKBOX_LISTEN=0.0.0.0:8080 \
  -e SPOOKBOX_PUBLIC_ORIGIN=http://127.0.0.1:8080 \
  -e SPOOKBOX_AUTH_TOKEN \
  -e MSB_HOME=/var/lib/spookbox \
  spookbox:kvm-qual
```

Verify `spookbox up` boots a real KVM microVM inside the hardened non-root container and passes the Section 1 checks.

---

## 3. Direct-Network `api.microsandbox.dev` Live WS PTY & Secret Proxy

> Run this on a direct network connection (egress proxies that intercept HTTP CONNECT without WebSocket passthrough block live cloud PTY upgrades).

```sh
export MSB_API_KEY="<your-microsandbox-cloud-api-key>"
export SPOOKBOX_AUTH_TOKEN="$(openssl rand -hex 32)"

./target/release/spookbox serve \
  --backend cloud \
  --listen 127.0.0.1:8080 \
  --templates-dir ./templates
```

In a second terminal:

```sh
export SPOOKBOX_GATEWAY_URL="http://127.0.0.1:8080"
export SPOOKBOX_AUTH_TOKEN="<same token>"
export GITHUB_TOKEN="<read-only test PAT>"

./target/release/spookbox up \
  --template shell \
  --secret GITHUB_TOKEN \
  --detach
```

Expected checks:

- `spookbox attach <id>` connects cleanly to the live cloud microVM PTY and echoes interactive commands + handles terminal resize (`SIGWINCH`).
- Inside the guest, `printf '%s\n' "$GITHUB_TOKEN"` prints an opaque `$MSB_SECRET_*` placeholder — **never** the real PAT.
- `curl -sS -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user` succeeds via host-side TLS proxy substitution, while sending `$GITHUB_TOKEN` to any non-allowlisted host is blocked and logged (`block_and_log`).
- Simultaneous browser attach + CLI `--readonly` attach render identical output, and a 200k-line flood (`seq 1 200000`) completes without freezing the browser tab.
- `spookbox rm <id>` destroys the remote cloud microVM cleanly.

---

## 4. Hardened Docker Smoke Test & OSV Container Scan

Run the automated container smoke test (works offline via `--backend fake` and also runs in CI):

```sh
docker build -f deploy/docker/Dockerfile -t spookbox:smoke .
bash scripts/smoke_docker.sh spookbox:smoke
docker save spookbox:smoke -o /tmp/spookbox-smoke.tar
osv-scanner scan image --config deploy/docker/osv-scanner-image.toml --archive /tmp/spookbox-smoke.tar
rm -f /tmp/spookbox-smoke.tar
```

Expected checks:

- Container starts as UID `10001` under `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.
- `GET /api/v1/health` returns `200` JSON with `"status":"ok"`.
- `GET /` returns `200` with strict ANSSI `Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
- `GET /wasm/ghostty-vt.wasm` and `GET /wasm/spookbox-protocol.wasm` return `200` with `Content-Type: application/wasm`.
- Rogue `Host: evil.example` returns `403`.
- `osv-scanner scan image` reports `0` unaddressed high/critical vulnerabilities.
