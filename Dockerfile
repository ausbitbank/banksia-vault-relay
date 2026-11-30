# syntax=docker/dockerfile:1.7
FROM node:24.15.0-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24.15.0-bookworm-slim AS runtime
ARG RELAY_VERSION=""
ENV NODE_ENV=production \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning \
    RELAY_VERSION=${RELAY_VERSION}
RUN groupadd --system --gid 10001 relay \
 && useradd --system --uid 10001 --gid relay --home-dir /app --shell /usr/sbin/nologin relay
WORKDIR /app
COPY --from=build --chown=relay:relay /app/package.json /app/package-lock.json ./
COPY --from=build --chown=relay:relay /app/node_modules ./node_modules
COPY --from=build --chown=relay:relay /app/dist ./dist
COPY --chown=relay:relay README.md LICENSE SECURITY.md ./
USER relay:relay
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>r.json()).then(b=>process.exit(b.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node", "dist/cli.js"]
CMD ["run"]
