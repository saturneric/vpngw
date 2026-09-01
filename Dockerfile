# --- build stage ---
FROM rust:1-bookworm AS build
# binutils provides ld.gold, which .cargo/config.toml selects (bfd mis-links this binary).
# nodejs+npm build the React UI in web/ — build.rs runs `npm run build` and the
# resulting web/dist is embedded into the binary via rust-embed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils nodejs npm \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src

# --- dependency caching layers ---
# These layers only re-run when the manifests change, so day-to-day source edits
# reuse the compiled crates and installed node_modules from cache.
#
# 1. npm deps: install into web/node_modules. build.rs skips reinstalling when this
#    directory already exists (and .dockerignore keeps the later COPY from clobbering it).
COPY web/package.json web/package-lock.json web/
RUN npm --prefix web ci
# 2. cargo deps: compile just the dependency crates against a stub bin/lib. Needs
#    .cargo/config.toml (linker flags) + the manifests. VPNGW_SKIP_WEB_BUILD avoids
#    invoking npm here; removing the stub's own artifacts forces a real recompile later.
COPY .cargo .cargo
COPY Cargo.toml Cargo.lock ./
RUN mkdir src benches \
    && echo 'fn main() {}' > src/main.rs \
    && : > src/lib.rs \
    && echo 'fn main() {}' > benches/core.rs \
    && VPNGW_SKIP_WEB_BUILD=1 cargo build --release \
    && rm -rf src benches target/release/deps/vpngw* target/release/vpngw

# --- real build ---
COPY . .
# `.dockerignore` excludes `.git`, so the git sha can't be read at build time inside the
# image — the caller (scripts/update.sh) passes it as a build-arg; build.rs embeds it.
# Declared here (not earlier) so a new sha doesn't bust the dependency cache layers above.
ARG GIT_SHA=""
ENV VPNGW_GIT_SHA=$GIT_SHA
RUN cargo build --release

# --- runtime stage ---
# trixie (not bookworm): its nftables is v1.1.x. bookworm's nft v1.0.6 SEGFAULTS when it
# reads a ruleset containing iptables-nft `xt target` compat rules — which is exactly what
# Docker (and fail2ban etc.) install on a modern host. Our firewall applies via `nft -f`
# and reads current state (delete-table reset, Docker coexistence probe, health check), so
# every one of those calls crashed nft and the apply returned non-zero. See git blame.
FROM debian:trixie-slim AS runtime
# nftables provides the `nft` binary the firewall module drives; iproute2 +
# wireguard-tools are handy for diagnostics inside the container.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nftables iproute2 wireguard-tools ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/vpngw /usr/local/bin/vpngw
COPY config.example.yaml /etc/vpngw/config.example.yaml

# /etc/vpngw is NOT a volume: config.yaml is bind-mounted in from the host, and a
# volume there shadows the bind (and auto-creates config.yaml as a dir on first run).
VOLUME ["/var/lib/vpngw"]
ENTRYPOINT ["/usr/local/bin/vpngw"]
CMD ["--config", "/etc/vpngw/config.yaml"]
