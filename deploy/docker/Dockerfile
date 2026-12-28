# syntax=docker/dockerfile:1.19
# One image with the API server, the web vault and Nginx. Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t cyphrnex:dev .

# Builds run on the native platform and cross-compile, which avoids slow emulation.
FROM --platform=$BUILDPLATFORM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS rust
WORKDIR /src
RUN apt-get update && apt-get install --yes --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
# Installs the exact toolchain that the repository pins.
COPY rust-toolchain.toml ./
RUN rustup toolchain install && rustup target add wasm32-unknown-unknown x86_64-unknown-linux-musl aarch64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY deploy/docker/rust-licenses.sh /
# Once for both builds below, which run at the same time.
RUN cargo fetch --locked && sh /rust-licenses.sh > /rust-licenses.txt

FROM rust AS server
ARG TARGETARCH
# Only ring, the cryptography for TLS, contains C and assembly. Clang compiles them for
# both architectures, for AMD64 with a few headers of musl. Rust's own linker is sufficient.
RUN apt-get update && apt-get install --yes --no-install-recommends clang llvm musl-dev && rm -rf /var/lib/apt/lists/* \
    && ln -s /usr/include/*-linux-musl /usr/include/musl
ENV CC_x86_64_unknown_linux_musl=clang \
    CC_aarch64_unknown_linux_musl=clang \
    AR_x86_64_unknown_linux_musl=llvm-ar \
    AR_aarch64_unknown_linux_musl=llvm-ar \
    CFLAGS_x86_64_unknown_linux_musl="-nostdlibinc -isystem /usr/include/musl" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
RUN --mount=type=cache,target=/src/target,id=server-$TARGETARCH \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-musl ;; \
      arm64) target=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && cargo build --locked --release --package cyphrnex-server --target "$target" \
    && cp "target/$target/release/cyphrnex-server" /cyphrnex-server

FROM rust AS wasm
ARG BUILDARCH
RUN case "$BUILDARCH" in \
      amd64) arch=x86_64-unknown-linux-musl; sum=98086fb6ceb07d67906c476c7d1ea86fa1a0c6b8ccf5d1023acdaf7088fec862 ;; \
      arm64) arch=aarch64-unknown-linux-gnu; sum=53f98cf62011e94bf073516921f15e48498a153677959921280a075797ca4709 ;; \
    esac \
    && curl -fsSL --retry 5 --retry-all-errors -o /tmp/tool.tar.gz "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.131/wasm-bindgen-0.2.131-$arch.tar.gz" \
    && echo "$sum  /tmp/tool.tar.gz" | sha256sum --check \
    && tar -xzf /tmp/tool.tar.gz -C /usr/local/bin --strip-components=1
# The same steps as scripts/build-wasm.mjs, without Node.js.
# The date keeps the time of unpacking out of the result. Cargo does not notice when it changes.
RUN --mount=type=cache,target=/src/target,id=wasm-dated \
    SOURCE_DATE_EPOCH=0 CARGO_PROFILE_RELEASE_STRIP=debuginfo cargo build --locked --release --package cyphrnex-client-wasm --target wasm32-unknown-unknown \
    && wasm-bindgen --target web --out-name cyphrnex_client --remove-name-section --remove-producers-section \
      --out-dir /generated target/wasm32-unknown-unknown/release/cyphrnex_client_wasm.wasm \
    && cp /rust-licenses.txt /generated/

# Exports the WebAssembly client for builds outside of Docker:
#   docker buildx build -f deploy/docker/Dockerfile --target client-core --output packages/client-core/generated .
FROM scratch AS client-core
COPY --from=wasm /generated /

FROM --platform=$BUILDPLATFORM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS web
WORKDIR /src
RUN npm install --global pnpm@10.34.6 && pnpm config set --global store-dir /pnpm
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps apps
COPY packages packages
COPY scripts/npm-licenses.mjs scripts/
RUN --mount=type=cache,target=/pnpm pnpm install --frozen-lockfile --filter "@cyphrnex/web..." \
    && node scripts/npm-licenses.mjs @cyphrnex/web > /npm-licenses.txt
COPY --from=wasm /generated packages/client-core/generated
RUN pnpm --filter @cyphrnex/web build

FROM nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS runtime
# The base image is rebuilt less often than Alpine fixes its packages. Nothing here uses curl.
RUN rm -rf /etc/nginx/conf.d /etc/nginx/nginx.conf /docker-entrypoint.d /docker-entrypoint.sh /usr/share/nginx/html \
    && apk upgrade --no-cache \
    && apk del --no-cache curl \
    && apk add --no-cache 'age=~1.3' 'postgresql18-client=~18' \
    && install -d -o nginx -g nginx -m 0700 /data /backups
COPY --from=server /cyphrnex-server /usr/local/bin/cyphrnex-server
COPY --from=web /src/apps/web/dist /srv/web
COPY --from=server /rust-licenses.txt /usr/share/doc/cyphrnex/
COPY --from=web /npm-licenses.txt /usr/share/doc/cyphrnex/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/cyphrnex/
COPY deploy/docker/nginx /etc/cyphrnex
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/entrypoint
COPY --chmod=0755 deploy/docker/backup.sh /usr/local/bin/backup
COPY --chmod=0755 deploy/docker/certificates.sh /usr/local/bin/certificates
ENV CYPHRNEX_BIND=127.0.0.1:8081 \
    CYPHRNEX_SECRET_FILE=/data/server.secret \
    CYPHRNEX_BACKUP_DIRECTORY=/backups \
    CYPHRNEX_TLS=manual
USER nginx
VOLUME /data /backups
EXPOSE 8080 8443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --start-interval=2s \
    CMD ["entrypoint", "health"]
ENTRYPOINT ["entrypoint"]
