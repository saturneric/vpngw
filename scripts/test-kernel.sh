#!/usr/bin/env bash
# Run the kernel-conformance tests.
#
# These need a real kernel to talk to: network namespaces, nftables, and the privileges to
# create both. Locally that means a privileged container, which this script brings up. On a
# host that already has `nft` and root, `--host` skips Docker and runs them directly.
#
#   ./scripts/test-kernel.sh            # in a privileged container (default)
#   ./scripts/test-kernel.sh --host     # directly, needs root + nft
#
# The routing tier (tests/kernel_routing.rs) also runs unprivileged as part of a normal
# `cargo test`, because `unshare -rn` is enough for it. Only the packet tier needs this.
set -euo pipefail
cd "$(dirname "$0")/.."

run_host() {
  if ! command -v nft >/dev/null; then
    echo "error: nft is not installed; use the container mode instead" >&2
    exit 1
  fi
  if [ "$(id -u)" -ne 0 ]; then
    echo "error: the packet tier needs root; re-run with sudo or use the container mode" >&2
    exit 1
  fi
  # `--test-threads=1`: the namespaces and their nftables tables are shared global state, so
  # the cases must not interleave.
  VPNGW_SKIP_WEB_BUILD=1 cargo test \
    --test kernel_routing --test kernel_packets \
    -- --include-ignored --test-threads=1
}

run_container() {
  if ! docker compose version >/dev/null 2>&1; then
    echo "error: docker compose is required (or use --host)" >&2
    exit 1
  fi
  echo "==> building the test container"
  docker compose -f docker-compose.test.yml build kerneltest
  echo "==> running kernel conformance"
  docker compose -f docker-compose.test.yml run --rm kerneltest
  docker compose -f docker-compose.test.yml down -v --remove-orphans >/dev/null 2>&1 || true
}

case "${1:-}" in
  --host) run_host ;;
  "" ) run_container ;;
  *) echo "usage: $0 [--host]" >&2; exit 2 ;;
esac
