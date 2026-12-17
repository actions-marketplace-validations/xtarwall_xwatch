# XWatch as a container image: run it in any CI or on any machine without installing Node.
#
#   docker run --rm --read-only --tmpfs /tmp --network none --user "$(id -u):$(id -g)" -v "$PWD:/repo" ghcr.io/xtarwall/xwatch:0 check
#
# Published as ghcr.io/xtarwall/xwatch:<version> and :0 by .github/workflows/release-image.yml (with a build
# provenance attestation). Runs as a non-root user, works with a read-only root file system (its only writes go to
# $XWATCH_HOME under /tmp and to output paths you mount), and needs no network for `check` (offline checks) or `scan`.
# The run user must own the mounted checkout: XWatch runs git with no global config, so git's "dubious ownership"
# guard is not waved through by default; pass --user "$(id -u):$(id -g)" as above, or, where the CI cannot (its clone
# belongs to another user), set XWATCH_TRUST_REPO_OWNER=1 to trust that one checkout.
#
# Base: Node LTS on Debian trixie slim, pinned by digest (trixie's git is >= 2.40, which XWatch needs for --attr-source).
ARG NODE_IMAGE=node:26-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818

FROM ${NODE_IMAGE} AS build
WORKDIR /src
# Runtime dependencies only, exactly as locked; no install scripts.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY jsr.json ./
COPY bin ./bin
COPY engine/src ./engine/src
COPY scripts/build-dist.mjs scripts/gen-version.mjs ./scripts/
RUN node scripts/build-dist.mjs

FROM ${NODE_IMAGE}
LABEL org.opencontainers.image.source="https://github.com/xtarwall/xwatch" \
      org.opencontainers.image.title="XWatch" \
      org.opencontainers.image.description="Local, change-aware security checks (xwatch check, xwatch scan, xwatch mcp)." \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.vendor="Xtarwall"
# git is the one system package XWatch needs (scan reads the change with git). The package manager tools that ship in
# the base image (npm, corepack, yarn) are removed: nothing in the image installs anything at run time.
# git and ca-certificates are not pinned to a Debian version on purpose: Debian drops superseded versions from its
# mirrors (a pin would break the build at the next security update), and the base is pinned by digest. What a release
# ships is fixed by its attested image digest, which is what the ci/ templates pin.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && groupadd --gid 10001 xwatch \
 && useradd --uid 10001 --gid 10001 --home-dir /home/xwatch --create-home --shell /usr/sbin/nologin xwatch
WORKDIR /opt/xwatch
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/dist ./dist
COPY package.json README.md LICENSE NOTICE SECURITY.md CONSENT.md CHANGELOG.md ./
RUN chmod 0755 dist/bin/dh.js && ln -s /opt/xwatch/dist/bin/dh.js /usr/local/bin/xwatch
ENV NODE_ENV=production \
    HOME=/home/xwatch \
    XWATCH_HOME=/tmp/.xwatch
USER 10001:10001
WORKDIR /repo
ENTRYPOINT ["xwatch"]
CMD ["--help"]
