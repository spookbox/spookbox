# Reference BYO guest sandbox image for plain interactive shells + sealed workspace sync.
# Build locally or push to your private registry; Spookbox does not auto-publish images in Phase 1.
#
#   docker build -f images/shell.Containerfile -t spookbox-shell:local .

FROM docker.io/library/debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        jq \
        openssh-client \
        ripgrep \
        tar \
        zstd \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 spookbox \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash spookbox \
    && mkdir -p /workspace \
    && chown 10001:10001 /workspace

WORKDIR /workspace
USER 10001:10001

CMD ["/bin/bash", "-l"]
