# syntax=docker/dockerfile:1.7

FROM oven/bun:1.4.5-slim AS builder
WORKDIR /build

COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/sandbox-provider/package.json packages/sandbox-provider/tsconfig.json ./packages/sandbox-provider/
COPY packages/terminal-adapter/package.json packages/terminal-adapter/tsconfig.json ./packages/terminal-adapter/
COPY apps/gateway/package.json apps/gateway/tsconfig.json ./apps/gateway/
COPY apps/web/package.json apps/web/tsconfig.json ./apps/web/

RUN bun install --frozen-lockfile --ignore-scripts

COPY packages ./packages
COPY apps ./apps

RUN bun run --cwd apps/web build
RUN bun run --cwd apps/gateway build

FROM oven/bun:1.4.5-slim AS runtime
WORKDIR /app

RUN groupadd --gid 10001 spookbox \
  && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home spookbox

COPY --from=builder --chown=10001:10001 /build/apps/gateway/dist/cli.js /app/gateway/cli.js
COPY --from=builder --chown=10001:10001 /build/apps/web/dist /app/web

ENV NODE_ENV=production \
    SPOOKBOX_MODE=cloud \
    SPOOKBOX_HOST=0.0.0.0 \
    SPOOKBOX_PORT=8787 \
    SPOOKBOX_STATIC_DIR=/app/web

EXPOSE 8787

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD bun -e 'const r = await fetch("http://127.0.0.1:8787/api/v1/health"); if (!r.ok) process.exit(1);'

ENTRYPOINT ["bun", "/app/gateway/cli.js"]
CMD ["serve"]
