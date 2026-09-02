#!/usr/bin/env bash
# Assert that the test tiers a job asked for actually ran.
#
# Every kernel-facing test in this suite skips itself when the environment cannot host it, which
# is right on a laptop and dangerous in CI: a skipped tier and a passing tier both leave a green
# job. This reads the markers `tests/common/tier.rs` writes and turns "it did not run" back into
# a failure — with an exit code that says which kind of not-running it was, because a machine
# that cannot create namespaces and an image missing a package it was supposed to carry are
# different problems with different owners.
#
#   ./scripts/check-tiers.sh e0 kernel_routing kernel_packets e2e_dataplane e2e_evidence
#
# Markers accumulate, so the caller must clear the directory before the run it is about to
# check — otherwise a tier whose binary stopped being built would still be vouched for by the
# markers it left last time, which is exactly the false green this exists to prevent. Every
# caller in this repository does that; `--clean` does it here for anyone else.
#
# Exit codes:
#   0   every named tier ran
#   10  a tier skipped because the environment cannot provide what it needs
#   11  a tier skipped because something that should have been installed was not
#   12  a tier left no markers at all — its binary never ran, or never reached a gate
set -uo pipefail
cd "$(dirname "$0")/.."

MARKERS="${VPNGW_TIER_MARKERS:-target/tier-markers}"

if [ "${1:-}" = "--clean" ]; then
  rm -rf "$MARKERS"
  shift
  # Nothing to check yet: this form is called *before* the tests, to clear the ground.
  [ "$#" -eq 0 ] && exit 0
fi

if [ "$#" -eq 0 ]; then
  echo "usage: $0 [--clean] <tier>..." >&2
  exit 2
fi

status=0
printf '%-18s %-8s %s\n' TIER RESULT DETAIL
printf '%-18s %-8s %s\n' ------------------ -------- ------

for tier in "$@"; do
  dir="$MARKERS/$tier"
  if [ ! -d "$dir" ] || [ -z "$(ls -A "$dir" 2>/dev/null)" ]; then
    printf '%-18s %-8s %s\n' "$tier" MISSING "no markers: the tier's tests never reached a gate"
    [ "$status" -lt 12 ] && status=12
    continue
  fi

  ran=$(grep -l '"status": "ran"' "$dir"/*.json 2>/dev/null | wc -l)
  skipped=$(grep -l '"status": "skipped"' "$dir"/*.json 2>/dev/null | wc -l)

  if [ "$skipped" -gt 0 ]; then
    # The first skip's class decides the exit code; all of them are printed.
    class=$(grep -h '"class"' "$dir"/*.json | grep -o '"capability"\|"infra"' | head -1)
    reason=$(grep -h '"reason"' "$dir"/*.json | grep -v 'null' | head -1 | sed 's/.*: *"//; s/",*$//')
    case "$class" in
      '"infra"') code=11 ;;
      *) code=10 ;;
    esac
    printf '%-18s %-8s %s\n' "$tier" SKIPPED "$skipped skipped, $ran ran — ${reason:-no reason recorded}"
    [ "$status" -lt "$code" ] && status=$code
  else
    printf '%-18s %-8s %s\n' "$tier" OK "$ran ran"
  fi
done

if [ "$status" -ne 0 ]; then
  echo
  echo "A tier this job asked for did not run. A green build that skipped the tier it was"
  echo "asked to run is worse than a red one, because nobody looks at it again." >&2
fi
exit "$status"
