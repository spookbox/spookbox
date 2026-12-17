# Reference BYO guest sandbox image for Node-based coding agents (Claude Code, Codex, OpenCode, Pi).
# Pin exact package versions and verify digests before deploying to production.
#
# Example build (choose the CLI packages you actually need via build args):
#   docker build -f images/agent-node.Containerfile \
#     --build-arg AGENT_PACKAGES="@anthropic-ai/claude-code@<pinned-version>" \
#     -t spookbox-agent-node:local .

FROM docker.io/library/node:22-bookworm-slim

ARG AGENT_PACKAGES=""
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        jq \
        python3 \
        ripgrep \
        tar \
        zstd \
    && rm -rf /var/lib/apt/lists/* \
    && if [ -n "${AGENT_PACKAGES}" ]; then \
        npm install --global --ignore-scripts --no-audit --no-fund ${AGENT_PACKAGES}; \
    fi \
    && groupadd --gid 10001 spookbox \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash spookbox \
    && mkdir -p /workspace \
    && chown 10001:10001 /workspace

WORKDIR /workspace
USER 10001:10001

CMD ["/bin/bash", "-l"]
