#!/usr/bin/env bash
set -euo pipefail

EMAILBRIDGE_PORT="${EMAILBRIDGE_PORT:-7840}"
EMAILBRIDGE_SOCK="${EMAILBRIDGE_SOCK:-/run/emailbridge/http.sock}"

if ! command -v tailscale >/dev/null 2>&1; then
  echo "error: tailscale CLI not found in PATH" >&2
  exit 1
fi

if [[ "${1:-}" == "--reset" ]]; then
  tailscale serve --https="${EMAILBRIDGE_PORT}" off
  tailscale serve status
  exit 0
fi

if [[ ! -S "${EMAILBRIDGE_SOCK}" ]]; then
  echo "warning: socket ${EMAILBRIDGE_SOCK} does not exist yet; ensure emailbridge.service is running" >&2
fi

tailscale serve --bg --https="${EMAILBRIDGE_PORT}" "unix:${EMAILBRIDGE_SOCK}"
tailscale serve status
