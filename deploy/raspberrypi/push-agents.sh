#!/usr/bin/env bash
# Roll out static linux/arm64 netsec-agent binary + hardened systemd unit to Raspberry Pi scanners over Tailscale SSH.
# Usage:
#   ORCHESTRATOR_URL="http://100.100.1.1:8080" ./deploy/raspberrypi/push-agents.sh pi@rpi-us:pi-us pi@rpi-eu:pi-eu pi@rpi-ap:pi-ap
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ORCHESTRATOR_URL="${ORCHESTRATOR_URL:-http://100.64.0.1:8080}"
NETSECOBS_TOKEN="${NETSECOBS_TOKEN:-}"

if [[ $# -lt 1 ]]; then
  echo "Usage: ORCHESTRATOR_URL=http://<tailscale-ip>:8080 $0 <user@host[:vantage]> [...]" >&2
  exit 1
fi

echo "==> Building static linux/arm64 netsec-agent binary..."
make -C "${REPO_ROOT}" build-pi

BIN_PATH="${REPO_ROOT}/bin/netsec-agent-linux-arm64"
UNIT_PATH="${REPO_ROOT}/deploy/raspberrypi/netsec-agent.service"

for spec in "$@"; do
  host="${spec%%:*}"
  vantage="${spec#*:}"
  if [[ "${vantage}" == "${host}" ]]; then
    vantage="${host#*@}"
  fi

  echo "==> Deploying to ${host} (vantage=${vantage})..."
  scp -q "${BIN_PATH}" "${host}:/tmp/netsec-agent.new"
  scp -q "${UNIT_PATH}" "${host}:/tmp/netsec-agent.service"
  ssh "${host}" "sudo install -m 0755 /tmp/netsec-agent.new /usr/local/bin/netsec-agent && \
    sudo install -m 0644 /tmp/netsec-agent.service /etc/systemd/system/netsec-agent.service && \
    printf 'ORCHESTRATOR_URL=%s\nVANTAGE_LABEL=%s\nNETSECOBS_TOKEN=%s\n' '${ORCHESTRATOR_URL}' '${vantage}' '${NETSECOBS_TOKEN}' | sudo tee /etc/default/netsec-agent >/dev/null && \
    rm -f /tmp/netsec-agent.new /tmp/netsec-agent.service && \
    sudo systemctl daemon-reload && \
    sudo systemctl enable --now netsec-agent && \
    sudo systemctl restart netsec-agent && \
    sudo systemctl --no-pager --full status netsec-agent | head -n 15"
done

echo "==> Fleet rollout complete."
