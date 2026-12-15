# Spookbox

Remote-first browser terminal workspace and single-binary Rust CLI (`spookbox`) built on [microsandbox](https://github.com/superradcompany/microsandbox) microVMs and `libghostty` (`restty`) under strict ANSSI security defaults.

## Prerequisites

- **Rust `1.100.0`** (pinned via `rust-toolchain.toml` with `rustfmt`, `clippy`, and `wasm32-unknown-unknown`)
- **`wasm-bindgen` `0.2.130`** (exact match with `Cargo.lock`) and **`cargo-deny` `0.22.3`**
- **Bun `1.4.5`** (documented exception to the `pnpm` baseline, matching `gizzi-app/gizzi`, enforcing `[install] minimumReleaseAge = 604800` in `bunfig.toml`)
- **Python `>= 3.11`** (for `scripts/build_protocol_wasm.py` and `.github/scripts/`)
- **`pre-commit`** (installed via `uv tool install pre-commit`) and **Go** (used by the official Gitleaks pre-commit hook)

## Contributor Setup

Install dependencies and activate both local security hook stages (`pre-commit` Gitleaks + `pre-push` CVE Lite):

```bash
bun install --frozen-lockfile
pre-commit install --install-hooks
```

## Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
python3 -m unittest discover -s .github/scripts -p "test_*.py"
bun run lint
bun run typecheck
bun run test
bun run build
pre-commit run gitleaks
pre-commit run cve-lite --all-files --hook-stage pre-push
```

## Configuration & Secrets

Copy `.env.example` to `.env` for local runs. Never commit `.env` files, keys, or derived credentials. Sensitive local audit or qualification evidence belongs in the gitignored `private/` directory (created locally on demand).

## Supply Chain & CI

- **7-day dependency cooldowns:** enforced natively in Cargo (`.cargo/config.toml` `global-min-publish-age = "7 days"`), Bun (`bunfig.toml` `minimumReleaseAge = 604800`), and Dependabot (`.github/dependabot.yml` covering `cargo`, `bun`, `github-actions`, and `pre-commit` with grouped `minor`/`patch` updates and auto-merge disabled).
- **CI gates (`.github/workflows/`):**
  - `quality.yml` (`Lint, typecheck, test, and build`): Rust fmt/clippy/test, WASM protocol build, `cargo-deny`, CI helper unit tests, Biome lint/format, and Moon v2 typecheck/test/build.
  - `gitleaks.yml` (`Scan for leaked secrets`): full-history open-source Gitleaks CLI scan (`v8.30.1`, SHA-256 verified).
  - `osv-scanner.yml` (`scan-pr / osv-scan` + weekly/push SARIF): multi-ecosystem vulnerability scanning across `Cargo.lock` and `bun.lock`.
  - `release-please.yml`: pre-1.0 SemVer release automation (`0.0.0` → `0.1.0` initial release, `default` versioning with `bump-minor-pre-major: true`, `always-update: true`) signed via GitHub App installation tokens (`RELEASE_PLEASE_APP_CLIENT_ID` var / `RELEASE_PLEASE_APP_PRIVATE_KEY` secret).

## Repository Structure

- `.cargo/` — Cargo registry 7-day minimum publish-age configuration
- `.github/` — GitHub Actions CI workflows, tested CI helper scripts, and Dependabot configuration
- `.moon/` — Moon v2 polyglot workspace configuration
- `apps/` — Thin browser terminal workspace (`apps/web`)
- `crates/` — Rust workspace crates (`spookbox-protocol`, `spookbox-protocol-wasm`, `spookbox-core`, `spookbox-gateway`, `spookbox-cli`)
- `private/` — Gitignored local directory for sensitive audit evidence and qualification artifacts
- `scripts/` — Repository build automation helpers (`build_protocol_wasm.py`)

## License

Apache-2.0 — see [LICENSE](./LICENSE).
