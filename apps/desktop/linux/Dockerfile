# syntax=docker/dockerfile:1.19
# Packages of the desktop application for Linux. Uses the oldest supported system, because
# programs run on newer ones only. Start it with: node scripts/build-desktop-linux.mjs

FROM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS rust
FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS node

FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
      build-essential ca-certificates curl file libayatana-appindicator3-dev librsvg2-dev \
      libwebkit2gtk-4.1-dev patchelf rpm wget xdg-utils \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=node /usr/local /usr/local
ENV PATH=/usr/local/cargo/bin:$PATH CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
WORKDIR /src
COPY rust-toolchain.toml clippy.toml ./
RUN rustup toolchain install && npm install --global pnpm@10.34.6
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml LICENSE ./
COPY apps/desktop/package.json apps/desktop/
COPY packages packages
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile --filter @cyphrnex/desktop
COPY apps/desktop apps/desktop
WORKDIR /src/apps/desktop
RUN --mount=type=cache,target=/src/apps/desktop/src-tauri/target,id=desktop-linux \
    cd src-tauri && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked
# The interface is the same everywhere and was built before.
RUN --mount=type=cache,target=/src/apps/desktop/src-tauri/target,id=desktop-linux \
    rm -rf src-tauri/target/release/bundle \
    && pnpm tauri build --bundles deb,rpm --config src-tauri/bundle.conf.json --config '{"build":{"beforeBuildCommand":null}}' -- --locked \
    && mkdir /packages \
    && find src-tauri/target/release/bundle -maxdepth 2 -type f \( -name '*.deb' -o -name '*.rpm' \) \
      -exec cp {} /packages/ \;

FROM scratch AS packages
COPY --from=build /packages /

# Installs the package like a person would and drives the window, see tests/desktop.
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS test
COPY --from=build /packages/*.deb /tmp/
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
      /tmp/*.deb dbus-x11 fonts-dejavu-core webkit2gtk-driver xauth xclip xvfb \
    && rm -rf /var/lib/apt/lists/* /tmp/*.deb \
    && useradd --create-home person
COPY --from=node /usr/local/bin/node /usr/local/bin/node
USER person
WORKDIR /home/person
ENTRYPOINT ["xvfb-run", "--auto-servernum", "--server-args=-screen 0 1280x900x24", "dbus-run-session", "--", "node"]
