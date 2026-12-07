# Spookbox

Browser-based terminal and microVM workspace powered by `libghostty` (`restty` / `ghostty-web`) and `microsandbox`.

Spookbox ships a portable, hardened Docker image (`apps/gateway`) backed by a pluggable `HostingAdapter` boundary so the same gateway deploys across Cloudflare Containers, GCP Cloud Run, sovereign SecNumCloud bare-metal/container infrastructure, and local developer machines.

## Repository structure

- `.github/` — GitHub Actions CI workflows (`quality.yml`, `gitleaks.yml`, `osv-scanner.yml`, `release-please.yml`) and Dependabot configuration
- `.moon/` — Moon v2 monorepo workspace configuration
- `apps/` — Deployable applications (gateway server and web workspace added in Phase 0+)
- `packages/` — Shared TypeScript workspace libraries (`@spookbox/protocol` and Phase 0+ adapters)
- `private/` — Gitignored local directory for sensitive audit notes, credentials, or diagnostic captures (created on demand; never committed)

## Prerequisites

- [Bun `1.4.5`](https://bun.sh/) (`packageManager: bun@1.4.5`)
- [pre-commit](https://pre-commit.com/) (`uv tool install pre-commit`) and Go (for the local Gitleaks hook)
- Docker (for building and smoke-testing the hardened gateway container in Phase 0+)

## Setup

Install dependencies using the committed lockfile (Bun enforces a 7-day `minimumReleaseAge = 604800` in `bunfig.toml`):

```bash
bun install --frozen-lockfile
```

Install the local pre-commit (Gitleaks) and pre-push (CVE Lite) security hooks in every clone and worktree:

```bash
pre-commit install --install-hooks
```

Copy `.env.example` to `.env` if running local or Managed Cloud checks; never commit `.env` or real credentials.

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

## CI and supply-chain controls

- **Quality CI (`quality.yml`):** Frozen Bun install, Biome lint/format check, Moon typecheck, tests, and builds.
- **Secret scanning (`gitleaks.yml`):** Full-history open-source Gitleaks v8.30.1 CLI scan (SHA-256 verified) plus GitHub secret scanning and push protection.
- **Dependency scanning (`osv-scanner.yml` & `dependabot.yml`):** Scheduled + PR differential OSV-Scanner with SARIF upload, local `cve-lite` pre-push checks, and weekly Dependabot updates with a 7-day cooldown and grouped minor/patch PRs (auto-merge disabled).
- **Releases (`release-please.yml`):** Pre-1.0 SemVer (`0.0.0` manifest -> `0.1.0` initial release, `default` + `bump-minor-pre-major: true`, `always-update: true`) with signed release commits once `RELEASE_PLEASE` and `GIT_SIGNING_KEY` repository secrets are configured.

## Security

See [SECURITY.md](./SECURITY.md) for vulnerability reporting, local developer workstation prerequisites, and secret rotation procedures.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
