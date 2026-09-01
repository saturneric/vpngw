#!/usr/bin/env bash
# dev.sh — run vpngw for local development via Docker Compose.
#
# Wraps `docker compose -f docker-compose.dev.yml`, which is the prod compose minus the
# external `vpn` network and the AdGuard service (so it runs standalone) and mounts
# config.dev.yaml instead of the prod config.yaml.
#
# Usage:
#   scripts/dev.sh [up]      build + start in the background (default)
#   scripts/dev.sh down      stop and remove the dev stack
#   scripts/dev.sh restart   recreate the stack (build + up)
#   scripts/dev.sh build     (re)build the image only
#   scripts/dev.sh logs      follow the vpngw container logs
#   scripts/dev.sh sh        open a shell in the running container
#   scripts/dev.sh ps        show dev stack status
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE=(docker compose -f docker-compose.dev.yml)

if [[ ! -f config.dev.yaml ]]; then
  echo "error: config.dev.yaml not found. Copy the example first:" >&2
  echo "       cp config.example.yaml config.dev.yaml" >&2
  exit 1
fi

cmd="${1:-up}"

case "$cmd" in
  up)
    "${COMPOSE[@]}" up -d --build
    echo "==> vpngw dev stack is up. Follow logs with: scripts/dev.sh logs"
    ;;
  down)
    "${COMPOSE[@]}" down
    ;;
  restart)
    "${COMPOSE[@]}" up -d --build --force-recreate
    ;;
  build)
    "${COMPOSE[@]}" build
    ;;
  logs)
    exec "${COMPOSE[@]}" logs -f vpngw
    ;;
  sh)
    exec "${COMPOSE[@]}" exec vpngw sh
    ;;
  ps)
    "${COMPOSE[@]}" ps
    ;;
  *)
    echo "usage: $0 [up|down|restart|build|logs|sh|ps]" >&2
    exit 2
    ;;
esac
