#!/usr/bin/env bash
# update.sh — safe, health-gated upgrade of the vpngw container with automatic rollback.
#
# The daemon is only a control plane: wg0/wgvpn, policy routing and the `inet vpngw`
# nftables table live in the host kernel (network_mode: host) and keep forwarding while
# the container is swapped. Combined with the SIGTERM-graceful shutdown (which no longer
# tears the firewall down), an upgrade keeps your network up — only the in-process DNS/API
# blips for a moment. This script adds the safety net: it builds the new image, proves it
# boots and is healthy end-to-end, and if anything fails it automatically reverts to the
# image you were running.
#
# Flow:
#   1. build a uniquely-tagged candidate image (never touches the running tag)
#   2. pre-flight `--check` the candidate against your live config (no swap yet)
#   3. promote it (docker compose up -d) — kernel data plane persists across the recreate
#   4. health-gate: poll /api/health, confirm the new git sha is live, probe real DNS
#   5. success -> advance the pointer + prune old images; failure -> roll back and re-verify
#
# Usage: scripts/update.sh
# Requires: docker (with compose), git, curl. `dig` enables the extra DNS probe if present.
set -euo pipefail

cd "$(dirname "$0")/.."

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; }

# How many built images to keep (newest), and how long to wait for the new one to go
# healthy before rolling back. Override via env.
KEEP_IMAGES="${KEEP_IMAGES:-3}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-60}"

# --- preconditions -----------------------------------------------------------
command -v docker >/dev/null || { err "docker not found"; exit 1; }
command -v git    >/dev/null || { err "git not found"; exit 1; }
command -v curl   >/dev/null || { err "curl not found"; exit 1; }
[[ -f config.yaml ]] || { err "config.yaml not found (copy config.example.yaml)"; exit 1; }

# docker compose v2 (plugin) or the legacy v1 binary.
if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  err "docker compose not available"; exit 1
fi

# --- read the endpoints from the live config ---------------------------------
# The UI has an explicit `ui.listen` (default 0.0.0.0:51821). The resolver does NOT:
# it always binds on the wg0 gateway — the `.1` host of `server.wg.address` — on
# `dns.port` (default 53). So the probe target is derived, not read from a key.
ui_listen=$(awk '/^ui:/{f=1; next} /^[^[:space:]]/{f=0} f&&/^[[:space:]]*listen:/{print $2; exit}' config.yaml)
UI_PORT="${ui_listen##*:}"; UI_PORT="${UI_PORT:-51821}"

# server.wg.address (the wg0 CIDR), scoped to the server: > wg: block.
wg_cidr=$(awk '
  /^server:/{s=1; next} /^[^[:space:]]/{s=0}
  s&&/^[[:space:]]{2}wg:/{w=1; next} s&&/^[[:space:]]{2}[^[:space:]]/{w=0}
  s&&w&&$1=="address:"{print $2; exit}' config.yaml)
# dns.port, scoped to the dns: block (default 53).
dns_port=$(awk '/^dns:/{f=1; next} /^[^[:space:]]/{f=0} f&&/^[[:space:]]*port:/{print $2; exit}' config.yaml)
dns_port="${dns_port:-53}"

# Gateway address = network base of the CIDR + 1 (mirrors config.rs gateway_host_v4).
DNS_ADDR=""
if [[ "$wg_cidr" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)/([0-9]+)$ ]]; then
  base=$(( (BASH_REMATCH[1]<<24) | (BASH_REMATCH[2]<<16) | (BASH_REMATCH[3]<<8) | BASH_REMATCH[4] ))
  mask=$(( BASH_REMATCH[5] == 0 ? 0 : (0xFFFFFFFF << (32 - BASH_REMATCH[5])) & 0xFFFFFFFF ))
  gw=$(( (base & mask) + 1 ))
  DNS_ADDR="$(( (gw>>24)&255 )).$(( (gw>>16)&255 )).$(( (gw>>8)&255 )).$(( gw&255 ))"
fi

HEALTH_URL="http://127.0.0.1:${UI_PORT}/api/health"
VERSION_URL="http://127.0.0.1:${UI_PORT}/api/version"

# --- identify current (rollback target) and the new candidate ----------------
# The tag currently in .env is what's running and known-good — our rollback target.
ROLLBACK_TAG="current"
[[ -f .env ]] && ROLLBACK_TAG="$(awk -F= '/^VPNGW_TAG=/{print $2}' .env | tail -1)"
ROLLBACK_TAG="${ROLLBACK_TAG:-current}"

SHA="$(git rev-parse --short HEAD)"
if [[ -n "$(git status --porcelain)" ]]; then
  # Keep dirty builds uniquely tagged so a rollback image is never overwritten.
  NEW_TAG="${SHA}-dirty.$(date +%H%M%S)"
  log "working tree is dirty — building candidate ${NEW_TAG} (commit for reproducible tags)"
else
  NEW_TAG="$SHA"
fi

if [[ "$NEW_TAG" == "$ROLLBACK_TAG" ]]; then
  err "candidate tag ($NEW_TAG) equals the running tag — nothing to upgrade (commit first?)"
  exit 1
fi

# --- write the .env pointer (VPNGW_TAG + VPNGW_GIT_SHA) -----------------------
write_env() { # $1=tag  $2=git_sha
  cat > .env <<EOF
# Managed by scripts/update.sh — see .env.example.
VPNGW_TAG=$1
VPNGW_GIT_SHA=$2
EOF
}

# --- health gate: 200 from /api/health AND the expected sha is live ----------
wait_healthy() { # $1=expected git sha  -> 0 healthy, 1 timed out
  local want="$1" deadline=$(( SECONDS + HEALTH_TIMEOUT ))
  while (( SECONDS < deadline )); do
    if curl -fsS --max-time 4 "$HEALTH_URL" >/dev/null 2>&1; then
      local live; live="$(curl -fsS --max-time 4 "$VERSION_URL" 2>/dev/null || true)"
      if [[ "$live" == *"\"$want\""* ]]; then
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

# --- deep probe: does the gateway actually resolve a name? --------------------
# Best-effort: the health gate already proved the new version is live, so a probe
# hiccup (no dig, netns not enterable) must NOT trigger a rollback — it only warns.
#
# The resolver binds on the wg0 gateway (DNS_ADDR:dns_port) INSIDE the container's
# own network namespace. Under bridge mode (docker-compose.yml) that address is not
# reachable from the host — only 51820/udp + 51821/tcp are published, not port 53 —
# so we must query from within the container's netns, not from the host.
dns_probe() {
  if [[ -z "$DNS_ADDR" ]]; then
    log "could not derive the DNS gateway address from config — skipping DNS egress probe"
    return 0
  fi
  local cid; cid="$("${DC[@]}" ps -q vpngw 2>/dev/null | head -1)"
  if [[ -z "$cid" ]]; then
    log "vpngw container not found — skipping DNS egress probe"
    return 0
  fi

  # Method 1: host `dig` executed inside the container's netns via nsenter. Honors a
  # non-standard dns.port (dig -p) and reuses the host toolchain. Needs root + nsenter.
  local pid; pid="$(docker inspect -f '{{.State.Pid}}' "$cid" 2>/dev/null || true)"
  if [[ -n "$pid" && "$pid" != 0 ]] && command -v nsenter >/dev/null && command -v dig >/dev/null; then
    if nsenter -t "$pid" -n dig +short +time=3 +tries=2 -p "${dns_port}" "@${DNS_ADDR}" example.com A \
         | grep -qE '^[0-9]'; then
      ok "DNS egress probe passed (@${DNS_ADDR}:${dns_port} in vpngw netns resolved example.com)"
      return 0
    fi
  # Method 2: throwaway busybox sharing the container's netns (works without nsenter/dig;
  # busybox nslookup targets port 53 only, so skip it for a non-standard dns.port).
  elif [[ "${dns_port}" == "53" ]] \
       && docker run --rm --network "container:${cid}" busybox nslookup example.com "${DNS_ADDR}" \
            >/dev/null 2>&1; then
    ok "DNS egress probe passed (@${DNS_ADDR}:53 in vpngw netns resolved example.com)"
    return 0
  else
    log "no in-netns resolver available (need nsenter+dig, or docker+busybox for port 53) — skipping DNS egress probe"
    return 0
  fi

  err "DNS egress probe warning: @${DNS_ADDR}:${dns_port} (in vpngw netns) did not resolve example.com"
  err "  (health is green, so NOT rolling back — verify DNS manually if this is unexpected)"
  return 0
}

rollback() {
  err "rolling back to '${ROLLBACK_TAG}'"
  if ! docker image inspect "vpngw:${ROLLBACK_TAG}" >/dev/null 2>&1; then
    err "no image 'vpngw:${ROLLBACK_TAG}' to roll back to — leaving the failed version up."
    err "investigate with: ${DC[*]} logs --tail=100 vpngw"
    exit 3
  fi
  local prev_sha; prev_sha="$(docker image inspect vpngw:${ROLLBACK_TAG} \
    -f '{{ index .Config.Env }}' 2>/dev/null | tr ' ' '\n' | sed -n 's/^VPNGW_GIT_SHA=//p' | head -1)"
  write_env "$ROLLBACK_TAG" "${prev_sha:-}"
  "${DC[@]}" up -d
  if wait_healthy "${prev_sha:-}"; then
    ok "rolled back and healthy on '${ROLLBACK_TAG}'. Your network is on the previous known-good version."
  else
    err "rollback restarted but health did not recover — check: ${DC[*]} logs --tail=100 vpngw"
  fi
  exit 2
}

# =============================================================================
log "current (rollback) tag: ${ROLLBACK_TAG}   candidate: ${NEW_TAG}"

# 1. Build the candidate under its own tag — the running tag is untouched.
log "building vpngw:${NEW_TAG} …"
if ! docker build --target runtime --build-arg "GIT_SHA=${NEW_TAG}" -t "vpngw:${NEW_TAG}" .; then
  err "build failed — nothing changed, network untouched."
  exit 1
fi
ok "built vpngw:${NEW_TAG}"

# 2. Pre-flight: validate the candidate against the LIVE config without swapping.
log "pre-flight: vpngw:${NEW_TAG} --check against ./config.yaml"
if ! docker run --rm -v "$PWD/config.yaml:/etc/vpngw/config.yaml:ro" "vpngw:${NEW_TAG}" --check; then
  err "pre-flight --check failed — nothing swapped, network untouched."
  docker rmi "vpngw:${NEW_TAG}" >/dev/null 2>&1 || true
  exit 1
fi
ok "pre-flight config check passed"

# 3. Promote: recreate the container on the new tag. The kernel data plane persists.
log "promoting vpngw:${NEW_TAG} (recreating container; forwarded traffic keeps flowing) …"
write_env "$NEW_TAG" "$NEW_TAG"
"${DC[@]}" up -d

# 4. Health-gate the new version end-to-end.
log "waiting up to ${HEALTH_TIMEOUT}s for vpngw:${NEW_TAG} to become healthy …"
if ! wait_healthy "$NEW_TAG"; then
  err "new version did not report healthy (sha ${NEW_TAG}) within ${HEALTH_TIMEOUT}s."
  rollback
fi
ok "/api/health is green and the live git sha is ${NEW_TAG}"
dns_probe   # advisory only — never rolls back (see dns_probe)

# 5. Success: advance the known-good pointer and prune old builds.
docker tag "vpngw:${NEW_TAG}" vpngw:current
ok "promoted — vpngw:current now points at ${NEW_TAG}"

# Keep the newest KEEP_IMAGES sha-tagged builds; never touch current/previous/latest.
mapfile -t old < <(docker images 'vpngw' --format '{{.Tag}}' \
  | grep -vE '^(current|previous|latest)$' | tail -n +"$((KEEP_IMAGES + 1))")
for t in "${old[@]:-}"; do
  [[ -n "$t" ]] && docker rmi "vpngw:$t" >/dev/null 2>&1 && log "pruned old image vpngw:$t" || true
done

ok "upgrade complete — now running $(curl -fsS "$VERSION_URL" 2>/dev/null || echo "vpngw:${NEW_TAG}")"
