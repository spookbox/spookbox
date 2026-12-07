# SecNumCloud / Sovereign Bare-Metal KVM Deploy Plugin

Templates for deploying Spookbox on EU / SecNumCloud-qualified dedicated bare-metal Linux hosts with `/dev/kvm`, running the embedded Apache-2.0 `microsandbox` runtime under `"deployment_profile": "multi-tenant"` (`ANSSI Domains 9, 10, 15, 17`).

- `microsandbox-config.json` — Host-enforced multi-tenant floor (cannot be weakened by per-sandbox flags).
- `spookbox-gateway.service` — Hardened non-root systemd unit (`ANSSI-BP-028 R65, R66`), placed behind a dedicated DMZ reverse proxy terminating TLS 1.3 (0-RTT disabled).
