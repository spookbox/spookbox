# Security Policy

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected or confirmed security vulnerabilities.

Report vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/spookbox/spookbox/security/advisories/new) on `spookbox/spookbox`. Include reproduction steps, affected component/version, and impact.

## Security Architecture Principles

- **Hardware microVM isolation:** Untrusted code and agents execute inside `microsandbox` microVMs rather than host processes or shared containers.
- **Zero plaintext guest credentials:** Secrets are never placed in guest environment variables or files in plaintext; substitution is delegated to `microsandbox`'s network boundary scoped by destination host.
- **ANSSI Rust & Browser defaults:** Core Rust crates enforce `unsafe_code = "forbid"` (isolating `wasm-bindgen` macro glue in `spookbox-protocol-wasm`), deny panics on untrusted input, and serve the browser UI under strict HTTP CSP (`script-src 'self' 'wasm-unsafe-eval'`, `style-src 'self'`, zero `data:` URIs).
- **Supply-chain gates:** 7-day release cooldowns across Cargo, Bun, and Dependabot; local Gitleaks + CVE Lite hooks; CI Gitleaks + `cargo-deny` + OSV-Scanner; verified signed commits enforced on `main`.
