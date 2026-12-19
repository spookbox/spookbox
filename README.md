# Spookbox

Remote-first browser terminal workspace and single-binary Rust CLI (`spookbox`) built on [microsandbox](https://github.com/superradcompany/microsandbox) microVMs and `libghostty` (`restty`) under strict ANSSI security defaults.

## Quickstart

### Build & Run Locally

```bash
bun install --frozen-lockfile
# Builds protocol WASM -> apps/web/dist -> ./target/release/spookbox via Moon
bun run build

# Start the 12-factor gateway on loopback (prints a single-use browser #token= URL)
export SPOOKBOX_AUTH_TOKEN="$(openssl rand -hex 32)"
./target/release/spookbox serve --backend local --templates-dir ./templates
```

### CLI Workflows

```bash
export SPOOKBOX_GATEWAY_URL="http://127.0.0.1:8080"
export SPOOKBOX_AUTH_TOKEN="<your-token>"

# List declarative pure-data templates
spookbox templates

# Create a sandbox from a template, upload a sealed directory (.env/keys excluded), and attach
spookbox up . --template shell

# Forward a host env secret memory-only (never in argv, logs, or guest plaintext)
spookbox up . --template claude-code --secret ANTHROPIC_API_KEY

# Attach simultaneously as an interactive writer or read-only observer
spookbox attach <session-id>
spookbox attach <session-id> --readonly

# Inspect guest changes and apply safely back to host (fails closed with exit 2 on conflict)
spookbox diff <session-id>
spookbox apply <session-id>
spookbox apply <session-id> --patch changes.patch
spookbox apply <session-id> --force

# Manage session lifecycle
spookbox ls
spookbox stop <session-id>
spookbox rm <session-id>
```

### Hardened Docker Image

```bash
# Default lean build (`cloud,server`, non-root UID 10001 distroless runtime)
docker build -f deploy/docker/Dockerfile -t spookbox:cloud .

# Verify under --read-only, --cap-drop=ALL, --security-opt=no-new-privileges:true
bash scripts/smoke_docker.sh spookbox:cloud
```

For SecNumCloud / bare-metal Linux `/dev/kvm` deployments, see [`deploy/secnumcloud-kvm/README.md`](./deploy/secnumcloud-kvm/README.md). For live `darwin-arm64`, Linux KVM, and `api.microsandbox.dev` verification steps, see [`docs/qualification.md`](./docs/qualification.md).

## Prerequisites

- **Rust `1.100.0`** (pinned via `rust-toolchain.toml` with `rustfmt`, `clippy`, and `wasm32-unknown-unknown`)
- **`wasm-bindgen` `0.2.130`** (auto-downloaded, SHA-256 verified, and cached under `target/.tools/` on first `bun run build` on macOS arm64/x86_64 and Linux x86_64/arm64 when not already on `PATH`), **`cargo-deny` `0.22.3`**, and **`osv-scanner` `2.7.1`**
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
cargo clippy -p spookbox-cli --no-default-features --features cloud,server --all-targets --locked -- -D warnings
cargo clippy -p spookbox-cli --no-default-features --all-targets --locked -- -D warnings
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

- **7-day dependency cooldowns:** enforced natively in Cargo (`.cargo/config.toml` `global-min-publish-age = "7 days"`), Bun (`bunfig.toml` `minimumReleaseAge = 604800`), and Dependabot (`.github/dependabot.yml` covering `cargo`, `bun`, `github-actions`, `pre-commit`, and `docker` with grouped `minor`/`patch` updates and auto-merge disabled).
- **CI gates (`.github/workflows/`):**
  - `quality.yml` (`Lint, typecheck, test, and build` + `Hardened Docker smoke test and OSV container scan`): Rust fmt/clippy/test across full and cloud-only feature sets, WASM protocol build, `cargo-deny`, CI helper unit tests, Biome lint/format, Moon v2 typecheck/test/build, hardened Docker smoke test, and `osv-scanner scan image`.
  - `gitleaks.yml` (`Scan for leaked secrets`): full-history open-source Gitleaks CLI scan (`v8.30.1`, SHA-256 verified).
  - `osv-scanner.yml` (`scan-pr / osv-scan` + weekly/push SARIF): multi-ecosystem vulnerability scanning across `Cargo.lock` and `bun.lock`.
  - `release-please.yml`: pre-1.0 SemVer release automation (`0.0.0` → `0.1.0` initial release, `default` versioning with `bump-minor-pre-major: true`, `always-update: true`) signed via GitHub App installation tokens (`RELEASE_PLEASE_APP_CLIENT_ID` var / `RELEASE_PLEASE_APP_PRIVATE_KEY` secret).

## Repository Structure

- `.cargo/` — Cargo registry 7-day minimum publish-age configuration
- `.github/` — GitHub Actions CI workflows, tested CI helper scripts, and Dependabot configuration
- `.moon/` — Moon v2 polyglot workspace configuration
- `apps/` — Thin browser terminal workspace (`apps/web`)
- `crates/` — Rust workspace crates (`spookbox-protocol`, `spookbox-protocol-wasm`, `spookbox-core`, `spookbox-gateway`, `spookbox-cli`)
- `deploy/` — Production deployment artifacts (`deploy/docker/`, `deploy/secnumcloud-kvm/`)
- `docs/` — Operational and qualification documentation (`docs/qualification.md`)
- `images/` — Reference BYO guest sandbox `Containerfile` recipes
- `private/` — Gitignored local directory for sensitive audit evidence and qualification artifacts
- `scripts/` — Repository build and verification helpers (`build_protocol_wasm.py`, `smoke_docker.sh`)
- `templates/` — Pure-data declarative sandbox TOML templates (`shell`, `opencode`, `claude-code`, `codex`, `pi`)

## License

Apache-2.0 — see [LICENSE](./LICENSE).
