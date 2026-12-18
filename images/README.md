# Reference Guest Sandbox Images (BYO)

Spookbox is strictly agent-agnostic: every sandbox image is a standard OCI image referenced by a declarative template in [`../templates/`](../templates/) or passed via `spookbox up --image <ref>`.

In Phase 1, Spookbox ships documented **bring-your-own (BYO)** `Containerfile` recipes instead of auto-publishing images to a public registry.

## Guest Requirements for Sealed Workspace Sync

For `spookbox up [dir]`, `spookbox diff`, and `spookbox apply` to transfer sealed `tar.zst` archives cleanly, guest images must include:

- GNU `tar` with `--zstd` support and `zstd`
- `ca-certificates` (for outbound HTTPS through `microsandbox`'s TLS secret proxy)
- `git` (for `GitClone` workspaces and optional sanitized baselines)
- Non-root runtime UID (`10001`) owning `/workspace`

## Available Recipes

| File                                                     | Purpose                                                                                                                                                           |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`shell.Containerfile`](./shell.Containerfile)           | Minimal Debian `bookworm-slim` interactive shell with `tar`, `zstd`, `git`, `rg`, `jq`, and non-root UID `10001`.                                                 |
| [`agent-node.Containerfile`](./agent-node.Containerfile) | Node.js 22 `bookworm-slim` base with `AGENT_PACKAGES` build argument for pinning coding-agent CLIs (`claude`, `codex`, `opencode`, `pi`) with `--ignore-scripts`. |

## Example Build

```sh
docker build -f images/shell.Containerfile -t spookbox-shell:local .

docker build -f images/agent-node.Containerfile \
  --build-arg AGENT_PACKAGES="@anthropic-ai/claude-code@<pinned-version>" \
  -t spookbox-agent-node:local .
```

When targeting `api.microsandbox.dev`, push your built image to an OCI registry reachable by Microsandbox Managed Cloud and reference that digest-pinned image in your custom template under `~/.config/spookbox/templates/`.
