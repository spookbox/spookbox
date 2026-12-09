# Spookbox

Browser-based terminal and microVM workspace powered by `libghostty` (`restty` / `ghostty-web`) and `microsandbox`.

Spookbox ships a portable, hardened Docker image (`apps/gateway`) backed by a pluggable `HostingAdapter` boundary so the same gateway deploys across Cloudflare Containers, GCP Cloud Run, sovereign SecNumCloud bare-metal/container infrastructure, and local developer machines.

## Repository structure

- `.github/` — GitHub Actions CI workflows (`quality.yml`, `gitleaks.yml`, `osv-scanner.yml`, `release-please.yml`) and Dependabot configuration
- `.moon/` — Moon v2 monorepo workspace configuration
- `apps/` — Deployable applications (`gateway` Hono HTTP/WS server + CLI, `web` Vite + React + Tailwind CSS workspace)
- `deploy/` — Portable hardened Docker image (`docker/`) and pluggable hosting target templates (`cloudflare-containers/`, `gcp-cloudrun/`, `secnumcloud-kvm/`)
- `packages/` — Shared TypeScript workspace libraries (`@spookbox/protocol`, `@spookbox/sandbox-provider`, `@spookbox/terminal-adapter`)
- `private/` — Gitignored local directory for sensitive audit notes, credentials, or diagnostic captures (created on demand; never committed)
- `scripts/` — Standalone verification scripts (`spike-local.ts` for local `microsandbox` microVM validation, `spike-cloud.ts` for Managed Cloud validation)

## Prerequisites

- [Bun `1.4.5`](https://bun.sh/) (`packageManager: bun@1.4.5`)
- Local `microsandbox` runtime (`msb` + `libkrunfw`, via Apple Silicon Hypervisor.framework on macOS or `/dev/kvm` on Linux) for `SPOOKBOX_MODE=local` and `bun run spike:local`
- [pre-commit](https://pre-commit.com/) (`uv tool install pre-commit`) and Go (for the local Gitleaks hook)
- Docker (for building and smoke-testing `deploy/docker/Dockerfile`)

## Setup

Install dependencies using the committed lockfile (Bun enforces a 7-day `minimumReleaseAge = 604800` in `bunfig.toml`):

```bash
bun install --frozen-lockfile
```

Install the local pre-commit (Gitleaks) and pre-push (CVE Lite) security hooks in every clone and worktree:

```bash
pre-commit install --install-hooks
```

Copy `.env.example` to `.env` if running Managed Cloud checks; never commit `.env` or real credentials.

## Verification commands

```bash
bun run lint
bun run typecheck
bun run test
bun run build
bun run cve:check
pre-commit run gitleaks
pre-commit run cve-lite --all-files --hook-stage pre-push
```

Run the local Phase 0 loopback gateway backed by local `microsandbox` microVMs (binds `127.0.0.1` with a 256-bit one-time `#token=`):

```bash
bun run build
bun run dev:local
```

Run the live local `microsandbox` microVM PTY spike (Apple Silicon macOS or Linux `/dev/kvm`; set `SPOOKBOX_LOCAL_AUTO_INSTALL=true` to auto-install `msb` + `libkrunfw` if not already installed):

```bash
bun run spike:local
```

Run the live Managed Cloud PTY validation spike (requires `MSB_API_KEY`):

```bash
bun run spike:cloud
```

Build and smoke-test the hardened non-root Docker image locally:

```bash
docker build -f deploy/docker/Dockerfile -t spookbox-gateway:phase0 .
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8787:8787 -e SPOOKBOX_MODE=cloud -e SPOOKBOX_HOST=0.0.0.0 \
  -e SPOOKBOX_ALLOWED_HOSTS=127.0.0.1:8787 -e MSB_API_KEY="$MSB_API_KEY" \
  spookbox-gateway:phase0
```

## CI and supply-chain controls

- **Quality CI (`quality.yml`):** Frozen Bun install, Biome lint/format check, Moon typecheck, tests, and builds.
- **Secret scanning (`gitleaks.yml`):** Full-history open-source Gitleaks v8.30.1 CLI scan (SHA-256 verified) plus GitHub secret scanning and push protection.
- **Dependency scanning (`osv-scanner.yml` & `dependabot.yml`):** Scheduled + PR differential OSV-Scanner with SARIF upload, local `cve-lite` pre-push checks, and weekly Dependabot updates with a 7-day cooldown and grouped minor/patch PRs (auto-merge disabled).
- **Releases (`release-please.yml`):** Pre-1.0 SemVer (`0.0.0` manifest -> `0.1.0` initial release, `default` + `bump-minor-pre-major: true`, `always-update: true`) with signed release commits once `RELEASE_PLEASE` and `GIT_SIGNING_KEY` repository secrets are configured.

## Security

See [SECURITY.md](./SECURITY.md) for vulnerability reporting, local developer workstation prerequisites, and secret rotation procedures.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
