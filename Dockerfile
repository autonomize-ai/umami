# genesis-base-images flavors, rebuilt nightly with the OS upgrade, package floors and Wiz. The build
# stages (deps, builder, runtime-deps) need a shell, apk and npm/pnpm, so they use node-22-dev. The
# runner is node-22-slim: nodejs + glibc only, no shell, apk or npm. That keeps the -dev toolchain's
# packages (npm-12, node-gyp, and the base openssl/nodejs when -dev lags upstream) out of the shipped
# image. Startup is scripts/start-docker.mjs, a node entry point, because there is no sh to run a script.
# Digest and tag are rewritten together by the genesis-base bump.
# genesis-base-bump: node-22-dev 20261130-r1
ARG NODE_IMAGE=sprintregistry.azurecr.io/genesis-base/node-22-dev@sha256:aa6c2ee841f0162ac265f76caa74a2dab873c46ecfac53309875a74ac0bc90f8
# genesis-base-bump: node-22-slim 20261211-r1
ARG NODE_RUNTIME_IMAGE=sprintregistry.azurecr.io/genesis-base/node-22-slim@sha256:2d272a2d16f4503741974dce1405f75eeb7b3ad1396651fb62116df91bbcb1cb
# 11.28.8 bundles undici 6.29.1 in dist/node_modules; 11.28.2 bundled 6.28.1
# (CVE-2026-109869 / GHSA-xjj6-f33q-929c, high), which image scanning reports
# against /usr/local/lib/node_modules/pnpm in the runner stage.
# 11.29.1 (2026-12): bundles tar 8.0.2 and undici 7.30.2, clearing the 3.17.1 Wiz tar/undici findings.
ARG PNPM_VERSION="11.29.1"
# Keep in sync with the prisma/@prisma/* versions in package.json
ARG PRISMA_VERSION="7.9.1"
# @azure/identity is installed into the runtime dependencies for the startup scripts
# (scripts/azure-db.js), which run outside the Next.js bundle.
ARG AZURE_IDENTITY_VERSION="4.13.1"
# pg is installed into the runtime dependencies for the login bridge's query API
# (bridge/db.mjs), which runs outside the Next.js bundle and so cannot rely on
# the bundle's traced copy. Keep in sync with "pg" in package.json.
ARG PG_VERSION="8.23.0"
# Keep in sync with the deepmerge-ts override in pnpm-workspace.yaml
ARG DEEPMERGE_TS_VERSION="^8.0.2"
# Keep in sync with the effect override in pnpm-workspace.yaml
ARG EFFECT_VERSION=">=3.22.1 <4"
# Keep in sync with the mysql2 override in pnpm-workspace.yaml
ARG MYSQL2_VERSION="^3.23.1"
# Keep in sync with the @azure/msal-node override in pnpm-workspace.yaml
ARG MSAL_NODE_VERSION=">=7.1.0 <8"

# Install dependencies only when needed
FROM ${NODE_IMAGE} AS deps
ARG PNPM_VERSION

USER root
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN npm install -g pnpm@${PNPM_VERSION}

# pnpm-workspace.yaml has to be copied, not written from scratch: pnpm 11 reads
# `overrides` only from that file (a package.json `pnpm.overrides` block is
# ignored), and --frozen-lockfile fails with ERR_PNPM_LOCKFILE_CONFIG_MISMATCH
# if the overrides it sees do not match the ones recorded in the lockfile.
# Append the build-only setting rather than overwriting the file.
RUN printf 'strictDepBuilds: false\n' >> pnpm-workspace.yaml

RUN pnpm install --frozen-lockfile

# Rebuild the source code only when needed
FROM ${NODE_IMAGE} AS builder
USER root
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
COPY docker/proxy.ts ./src

ARG BASE_PATH

ENV BASE_PATH=$BASE_PATH
ENV NEXT_TELEMETRY_DISABLED=1
ENV DATABASE_URL="postgresql://user:pass@localhost:5432/dummy"

RUN npm run build-docker

# Runtime dependencies for the startup scripts and the bridge, resolved on -dev (it has the shell,
# npm and pnpm this needs) and copied into the slim runner as a finished /app/node_modules.
FROM ${NODE_IMAGE} AS runtime-deps
USER root
WORKDIR /app

ARG PNPM_VERSION
ARG PRISMA_VERSION
ARG AZURE_IDENTITY_VERSION
ARG PG_VERSION
ARG DEEPMERGE_TS_VERSION
ARG EFFECT_VERSION
ARG MYSQL2_VERSION
ARG MSAL_NODE_VERSION

RUN npm install -g pnpm@${PNPM_VERSION}
RUN echo {} > package.json

# The overrides have to be repeated here. This stage resolves its own dependency
# tree from scratch, and prisma pulls @prisma/config -> deepmerge-ts 7.1.5 and
# effect 3.20.0, and mysql2 3.15.3, and @azure/identity pulls @azure/msal-node 5.x; the app
# lockfile does not constrain it. Without these the runtime install puts the
# vulnerable copies back into /app/node_modules - and writes them into the
# /app/pnpm-lock.yaml that `pnpm add` generates - so the image stays flagged
# even though the app lockfile is clean. Both of those are paths image scanning
# reports against.
RUN printf "allowBuilds:\n  '@prisma/engines': true\n  prisma: false\nverifyDepsBeforeRun: false\noverrides:\n  deepmerge-ts: '${DEEPMERGE_TS_VERSION}'\n  effect: '${EFFECT_VERSION}'\n  mysql2: '${MYSQL2_VERSION}'\n  '@azure/msal-node': '${MSAL_NODE_VERSION}'\n" > pnpm-workspace.yaml

# Script dependencies
RUN pnpm add npm-run-all dotenv chalk semver \
    @azure/identity@${AZURE_IDENTITY_VERSION} \
    pg@${PG_VERSION} \
    prisma@${PRISMA_VERSION} \
    @prisma/client@${PRISMA_VERSION} \
    @prisma/adapter-pg@${PRISMA_VERSION}

# Assert the @prisma/engines postinstall actually downloaded the engine
# binaries. If pnpm blocked the build script (e.g. allowBuilds not honored by
# the installed pnpm version), prisma would try to download engines at runtime
# as the non-root user and fail with a permissions error.
RUN ls node_modules/.pnpm/@prisma+engines@${PRISMA_VERSION}/node_modules/@prisma/engines/*engine* \
    || (echo "ERROR: Prisma engine binaries missing - @prisma/engines postinstall was blocked" && exit 1)

# Production image: node-22-slim, nothing installed here (no shell to run RUN with), only copied in.
FROM ${NODE_RUNTIME_IMAGE} AS runner
WORKDIR /app

ARG NODE_OPTIONS

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV NODE_OPTIONS=$NODE_OPTIONS

# Root-owned, as before: node_modules, the pnpm lockfile/workspace and package.json from the runtime install.
COPY --from=runtime-deps /app ./

COPY --from=builder --chown=1001:1001 /app/public ./public
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/prisma.config.ts ./prisma.config.ts
COPY --from=builder /app/scripts ./scripts
COPY --from=builder /app/generated ./generated

# Automatically leverage output traces to reduce image size
# https://nextjs.org/docs/advanced-features/output-file-tracing
COPY --from=builder --chown=1001:1001 /app/.next/standalone ./
COPY --from=builder --chown=1001:1001 /app/.next/static ./.next/static

# Login bridge — a second entry point into the SAME image, run as a sidecar
# with `node bridge/server.mjs` instead of the default CMD. Deliberately not a
# separate image: it is ~200 lines of dependency-free Node, and a second image
# would mean a second build, a second tag to keep in step with this one, and a
# second thing for image scanning to clear.
COPY --chown=1001:1001 bridge ./bridge

# uid/gid 1001, as the old nextjs:nodejs user had (the chart runs as 1001). The slim base has no
# adduser, and none is needed: nothing here looks the user up by name.
USER 1001:1001

EXPOSE 3000

ENV HOSTNAME=0.0.0.0
ENV PORT=3000

# The Chainguard node image sets ENTRYPOINT /usr/bin/node, which would receive this CMD as arguments.
# start-docker.mjs runs the DB check/migration and tracker update, then loads the server in its own
# process, so node stays PID 1 just as `exec node` made it under the old shell script.
ENTRYPOINT []
CMD ["/usr/bin/node", "scripts/start-docker.mjs"]
