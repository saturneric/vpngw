#!/usr/bin/env bash
# remote.sh — run cargo (and the kernel tiers) on a faster build host.
#
# The working tree is mirrored to the remote first, then the command runs there with its exit
# code passed back unchanged — so `check-tiers.sh`'s 10/11/12 survive the trip. Prepare the host
# once with scripts/remote-setup.sh.
#
# Usage:
#   scripts/remote.sh cargo <args…>    e.g. cargo test --workspace
#   scripts/remote.sh kernel           scripts/test-kernel.sh --host, under sudo, no Docker
#   scripts/remote.sh sh '<command>'   anything else, from the remote checkout
#   scripts/remote.sh pull <path>…     copy results back (regenerated fixtures, bundles, binaries)
#
# What is synced is decided by .gitignore: `git ls-files -co --exclude-standard`, i.e. tracked
# files and untracked-but-not-ignored ones, uncommitted edits included. Real configs, keys,
# `.env`, evidence and `.git` therefore never leave this machine. `docs/` is the one ignored
# directory that goes too, because `the_coverage_matrix_names_every_invariant` reads it. A file
# deleted or moved here is deleted there; the remote's own `target/`, `web/node_modules` (native
# esbuild/rollup binaries) and `web/dist` are kept.
#
# Every VPNGW_* variable set here is forwarded (VPNGW_SKIP_WEB_BUILD, VPNGW_REQUIRE_TIER,
# VPNGW_UPDATE_FIXTURES, …), as are RUST_BACKTRACE, RUST_LOG and PROPTEST_*. Anything a run
# writes stays on the remote until `pull` fetches it — `VPNGW_UPDATE_FIXTURES=1` included.
#
# Environment:
#   VPNGW_REMOTE       build host (default debian.local)
#   VPNGW_REMOTE_DIR   checkout directory on it, relative to its home (default vpngw)
set -euo pipefail
cd "$(dirname "$0")/.."

REMOTE="${VPNGW_REMOTE:-debian.local}"
DIR="${VPNGW_REMOTE_DIR:-vpngw}"

usage() {
  sed -n '8,12p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

sync_tree() {
  local list
  list=$(mktemp)
  # Anchored so a name matches only itself, not the same name in another directory.
  { git ls-files -co --exclude-standard; find docs -type f 2>/dev/null; } \
    | sed 's|^|/|' | sort -u >"$list"
  rsync -am --delete-excluded \
    --filter='P /target/' --filter='P /web/node_modules/' --filter='P /web/dist/' \
    --exclude='/target/' --exclude='/web/node_modules/' --exclude='/web/dist/' \
    --include-from="$list" --include='*/' --exclude='*' \
    ./ "$REMOTE:$DIR/" || { rm -f "$list"; return 1; }
  rm -f "$list"
}

# Run a command line in the remote checkout.
run_remote() {
  local envs=() name
  for name in $(compgen -e); do
    case "$name" in
      VPNGW_REMOTE | VPNGW_REMOTE_DIR) ;;
      VPNGW_* | RUST_BACKTRACE | RUST_LOG | PROPTEST_*) envs+=("$name=${!name}") ;;
    esac
  done
  # `.git` is not synced, so build.rs cannot ask git; it reads this first.
  local sha
  sha=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
  [ -n "$(git status --porcelain 2>/dev/null)" ] && sha="$sha-dirty"
  envs+=("VPNGW_GIT_SHA=$sha" "CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-always}")

  local script
  script="export PATH=\"\$HOME/.cargo/bin:/usr/sbin:/sbin:\$PATH\"; cd \"\$HOME\"/$(printf %q "$DIR") &&"
  script+=" exec env $(printf '%q ' "${envs[@]}") $1"

  local tty=()
  [ -t 0 ] && [ -t 1 ] && tty=(-t)
  ssh "${tty[@]}" "$REMOTE" "bash -c $(printf %q "$script")"
}

[ "$#" -ge 1 ] || usage
cmd="$1"
shift

# One invocation at a time, sync included: a second run's rsync would otherwise rewrite the
# sources beneath a build that is still going. Waits rather than fails.
exec 9>"${XDG_RUNTIME_DIR:-/tmp}/vpngw-remote-$REMOTE.lock"
if ! flock -n 9; then
  echo "==> waiting for another remote.sh run against $REMOTE" >&2
  flock 9
fi

case "$cmd" in
  cargo)
    sync_tree
    run_remote "cargo $(printf '%q ' "$@")"
    ;;
  kernel)
    sync_tree
    # Root runs cargo against the user's toolchain and target dir; hand everything it touched
    # back afterwards, or the next unprivileged build trips over root-owned fingerprints.
    # `sudo -E` carries the forwarded variables across; the toolchain paths are named
    # explicitly because sudo may still reset HOME.
    run_remote "bash -c $(printf %q 'trap "sudo chown -R $(id -u):$(id -g) target $HOME/.cargo" EXIT
      sudo -E env PATH="$PATH" HOME="$HOME" CARGO_HOME="$HOME/.cargo" RUSTUP_HOME="$HOME/.rustup" \
        ./scripts/test-kernel.sh --host')"
    ;;
  sh)
    [ "$#" -eq 1 ] || usage
    sync_tree
    run_remote "bash -c $(printf %q "$1")"
    ;;
  pull)
    [ "$#" -ge 1 ] || usage
    for p in "$@"; do
      # `/./` makes rsync recreate the path below it, so `pull tests/fixtures` lands in place.
      rsync -aR "$REMOTE:$DIR/./$p" ./
    done
    ;;
  *)
    usage
    ;;
esac
