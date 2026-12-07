# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Private Vulnerability Reporting on `spookbox/spookbox` rather than opening a public issue.

## Supported Security Controls

- **Dependency hygiene:** 7-day minimum release age in `bunfig.toml` (`minimumReleaseAge = 604800`) and `.github/dependabot.yml`, local `cve-lite` pre-push checks, and CI OSV-Scanner SARIF + PR ratchet.
- **Secret protection:** Local pre-commit Gitleaks hook, CI full-history Gitleaks scan, GitHub Secret Scanning with push protection, and placeholder-only `.env.example`.
- **Signed commits & branch protection:** Verified signed commits and required CI checks enforced on `main`.
- **Browser & gateway hardening (Phase 0+):** Strict HTTP Content-Security-Policy (`script-src 'self' 'wasm-unsafe-eval'`, static `.wasm`, zero `'unsafe-inline'`, `'unsafe-eval'`, or `data:` URIs), zero raw PTY byte logging, and non-root hardened containers.

## Local Developer Workstation Prerequisites

When running Spookbox locally (`--mode local` or self-hosted development), ensure your workstation satisfies baseline hygiene:

- Full-disk encryption enabled (FileVault, LUKS, or BitLocker).
- Daily development under a non-administrator account.
- Active host firewall, up-to-date OS/security patches, and VPN on untrusted networks.
- Dedicated, project-scoped API keys stored outside Git (never committed to source or shared across environments).

## Emergency Secret Rotation

If a credential (`MSB_API_KEY`, `RELEASE_PLEASE`, `GIT_SIGNING_KEY`, or any OIDC/session secret) is suspected exposed:

1. Immediately revoke and rotate the credential at its issuer (`microsandbox`, GitHub, Cloudflare, or GCP).
2. Terminate active sandboxes or sessions associated with the exposed key.
3. Audit repository history and centralized logs; purge leaked secrets rather than merely adding them to `.gitignore`.
