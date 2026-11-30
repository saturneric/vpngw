# --- build stage ---
FROM rust:1-bookworm AS build
# nodejs+npm build the React UI in web/ — build.rs runs `npm run build` and the
# resulting web/dist is embedded into the binary via rust-embed. binutils is kept for the
# occasional need for a real `objdump`/`nm` when diagnosing a build; the default linker is
# what this crate builds with (there is no .cargo/config.toml).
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
# 2. cargo deps: compile just the dependency crates against a stub bin/lib. Every workspace
#    member needs a manifest and a source file to exist for cargo to resolve the graph, so the
#    evidence crate's manifest is copied and its lib stubbed alongside the root's.
#    VPNGW_SKIP_WEB_BUILD avoids invoking npm here; removing the stubs' own artifacts forces a
#    real recompile later. `cargo clean -p` does that removal because only cargo knows where
#    its artifacts live: this step used to `rm target/release/deps/*vpngw*`, and when a newer
#    toolchain (the base image floats on `rust:1`) moved them under `target/release/build/`, the
#    glob matched nothing. The empty evidence stub survived, the real sources arrived with older
#    mtimes than the stub build, cargo judged the stub fresh, and the real build linked against
#    an empty crate — 181 "could not find `schema` in `vpngw_evidence`" errors.
#    `cargo fetch` precedes the build because `build --release` downloads only what the release
#    binary needs. The `kerneltest` stage compiles the test targets with no network at all, so
#    the dev-dependencies (proptest, criterion, tempfile and their trees) have to be in the
#    registry by the time the image is finished, not discovered when the tests run.
COPY Cargo.toml Cargo.lock ./
COPY crates/evidence/Cargo.toml crates/evidence/Cargo.toml
RUN mkdir -p src/bin benches crates/evidence/src \
    && echo 'fn main() {}' > src/main.rs \
    && : > src/lib.rs \
    && echo 'fn main() {}' > src/bin/vpngw-test.rs \
    && : > crates/evidence/src/lib.rs \
    && echo 'fn main() {}' > benches/core.rs \
    && cargo fetch --locked \
    && VPNGW_SKIP_WEB_BUILD=1 cargo build --release \
    && cargo clean --release -p vpngw -p vpngw-evidence \
    && rm -rf src benches crates/evidence/src

# --- real build ---
COPY . .
# `.dockerignore` excludes `.git`, so the git sha can't be read at build time inside the
# image — the caller (scripts/update.sh) passes it as a build-arg; build.rs embeds it.
# Declared here (not earlier) so a new sha doesn't bust the dependency cache layers above.
ARG GIT_SHA=""
ENV VPNGW_GIT_SHA=$GIT_SHA
RUN cargo build --release

# --- kernel-test stage ---
# The tests that need a real kernel also need the tools to inspect and program one. They are
# installed into the image rather than by the test command, because the test container runs
# with `network_mode: none` (see docker-compose.test.yml) and so cannot reach a package mirror
# at runtime. Nothing here reaches the runtime image.
FROM build AS kerneltest
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nftables iproute2 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*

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
