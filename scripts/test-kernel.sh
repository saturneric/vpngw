#!/usr/bin/env bash
# Run the kernel-conformance tests.
#
# These need a real kernel to talk to: network namespaces, nftables, and the privileges to
# create both. Locally that means a privileged container, which this script brings up. On a
# host that already has `nft` and root, `--host` skips Docker and runs them directly.
#
# Three tiers run here: the routing and packet conformance tests, and the data-plane evidence
# tier, which injects real traffic and verifies the resulting bundle offline.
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
  # The evidence tiers re-execute this binary inside namespaces to listen and to send.
  VPNGW_SKIP_WEB_BUILD=1 cargo build --bin vpngw-test
  # `--test-threads=1`: the namespaces and their nftables tables are shared global state, so
  # the cases must not interleave.
  # `--no-fail-fast`: cargo runs the test binaries alphabetically and stops at the first
  # failure, which would hide the remaining tiers behind one broken assertion.
  VPNGW_SKIP_WEB_BUILD=1 cargo test --no-fail-fast \
    --test kernel_routing --test kernel_packets --test e2e_dataplane --test e2e_evidence \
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
  # No `-v`: the `target-cache` volume is the whole reason a second run takes a minute
  # instead of ten. `docker compose -f docker-compose.test.yml down -v` clears it.
  docker compose -f docker-compose.test.yml down --remove-orphans >/dev/null 2>&1 || true
}

case "${1:-}" in
  --host) run_host ;;
  "" ) run_container ;;
  *) echo "usage: $0 [--host]" >&2; exit 2 ;;
esac
