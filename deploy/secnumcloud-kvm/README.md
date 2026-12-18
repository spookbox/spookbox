# SecNumCloud / Self-Hosted KVM Deployment Guide

This directory contains hardened Phase 1 deployment manifests for running the single-binary `spookbox` gateway directly on a Linux VM with `/dev/kvm` (SecNumCloud IaaS, bare-metal Linux, or nested-virtualization KVM).

## Prerequisites

1. **Verify KVM hardware virtualization:**

   ```sh
   ls -l /dev/kvm
   ```

   `/dev/kvm` must be readable/writable by the `kvm` group (`crw-rw---- root kvm`).
2. **Create the dedicated non-root service account (UID/GID `10001`):**

   ```sh
   sudo groupadd --gid 10001 spookbox
   sudo useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin spookbox
   sudo usermod -aG kvm spookbox
   ```
3. **Install the `spookbox` binary and starter templates:**

   ```sh
   sudo install -m 0755 target/release/spookbox /usr/local/bin/spookbox
   sudo install -d -m 0755 /etc/spookbox/templates
   sudo cp templates/*.toml /etc/spookbox/templates/
   ```
4. **Configure environment variables:**

   ```sh
   sudo install -m 0640 -o root -g spookbox deploy/secnumcloud-kvm/spookbox.env.example /etc/spookbox/spookbox.env
   sudo "$EDITOR" /etc/spookbox/spookbox.env
   ```

   Set `SPOOKBOX_PUBLIC_ORIGIN` to your canonical HTTPS URL and generate a 256-bit `SPOOKBOX_AUTH_TOKEN` (`openssl rand -hex 32`).
5. **Install and start the `systemd` unit:**

   ```sh
   sudo install -m 0644 deploy/secnumcloud-kvm/spookbox.service /etc/systemd/system/spookbox.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now spookbox.service
   sudo systemctl status spookbox.service
   ```

## Reverse Proxy & Anti-Spoofing Requirements

- **Never expose `spookbox serve --trust-proxy` directly to untrusted networks.** Keep `SPOOKBOX_LISTEN=127.0.0.1:8080`.
- Your TLS reverse proxy (`nginx-reverse-proxy.conf.example`) MUST unconditionally overwrite `X-Forwarded-User` from a verified identity source (mutual TLS client certificate DN or an OIDC reverse proxy such as `oauth2-proxy`) so external clients cannot spoof the header.
- Leave `proxy_buffering off` and long WebSocket read/send timeouts (`3600s`) so binary `0x00`–`0x05` PTY traffic and `FlowAck` backpressure stream without stalls.
- If you do not run an OIDC/mTLS front-end yet, set `SPOOKBOX_TRUST_PROXY=false` and authenticate CLI clients with `SPOOKBOX_AUTH_TOKEN` (and issue a bootstrap browser URL via `--print-login-url` when needed).

## Logging & Backup Policy

- **Audit logs (`/var/log/spookbox/audit.jsonl`):** ISO 8601 UTC JSONL containing session lifecycle, auth outcomes, and workspace transfer metadata only. Raw PTY output and secret values are never logged. Configure `logrotate` (`copytruncate` or `systemctl reload-or-restart`, `0640 spookbox adm`, retention aligned with your security policy).
- **Backups:** Back up `/etc/spookbox/` (declarative templates and service configuration, encrypting `spookbox.env` at rest). Do **not** back up `/var/lib/spookbox/microsandbox` ephemeral VM disk overlays; treat sandboxes as disposable and persist user code through Git or `spookbox diff` / `spookbox apply`.
