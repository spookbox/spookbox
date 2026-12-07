# Cloudflare Containers Deploy Plugin

Deploys the shared portable Docker image (`deploy/docker/Dockerfile`) behind a Cloudflare Worker + SQLite Durable Object container proxy.

> **Phase 0 Gate:** Do **not** deploy publicly before Phase 1 adds OIDC / Cloudflare Access authentication and per-user authorization (`ANSSI Domains 4, 8, 16`).

## Required Secrets (Phase 1+)

- `MSB_API_KEY` — Microsandbox Managed Cloud API key (`wrangler secret put MSB_API_KEY`)
- `CLOUDFLARE_ACCOUNT_ID` — Target Cloudflare account ID (set via environment, never committed)
