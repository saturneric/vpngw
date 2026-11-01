#!/usr/bin/env bash
# remote-setup.sh — prepare the remote build host that scripts/remote.sh drives.
#
# Idempotent: run it once, and again whenever the host is rebuilt. Everything it installs is
# what a plain `cargo build`/`cargo test` and the kernel tiers need there:
#
#   * the Rust toolchain this machine has (same version, so a lint or a warning there means
#     what it would here), with clippy and rustfmt
#   * mold, wired in through the *user-level* ~/.cargo/config.toml on the remote — not a
#     `.cargo/config.toml` in this tree, which stays deliberately absent
#   * Node, so a remote build embeds the real web UI rather than the placeholder
#   * nft, ip and wg, so `scripts/remote.sh kernel` can run the tiers natively under sudo
#
# Usage:
#   scripts/remote-setup.sh                # host from $VPNGW_REMOTE, default debian.local
set -euo pipefail

REMOTE="${VPNGW_REMOTE:-debian.local}"
TOOLCHAIN=$(rustc -V | awk '{print $2}')

echo "==> preparing $REMOTE (rust $TOOLCHAIN)"
ssh "$REMOTE" TOOLCHAIN="$TOOLCHAIN" bash -s <<'EOF'
set -euo pipefail

sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  build-essential pkg-config curl rsync util-linux mold \
  nftables iproute2 wireguard-tools nodejs npm

if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
fi
"$HOME/.cargo/bin/rustup" toolchain install "$TOOLCHAIN" --profile minimal -c clippy -c rustfmt
"$HOME/.cargo/bin/rustup" default "$TOOLCHAIN"

# One place for the linker choice, read by unprivileged and sudo runs alike, so switching
# between `cargo` and `kernel` never changes the flags and forces a full rebuild.
mkdir -p "$HOME/.cargo"
cat > "$HOME/.cargo/config.toml" <<'TOML'
# Written by vpngw's scripts/remote-setup.sh.
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "link-arg=-fuse-ld=mold"]
TOML

export PATH="$HOME/.cargo/bin:/usr/sbin:/sbin:$PATH"
echo "--- toolchain"
rustc -V
cargo clippy -V
mold --version
nft --version
wg --version
echo "node $(node -v), npm $(npm -v)"
EOF
