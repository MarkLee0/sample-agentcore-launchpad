#!/usr/bin/env bash
# Enable or disable Ed25519 user assertions (assertion.py <-> backend services/mcp_assertion.py).
# Root, idempotent; the private key is generated on-host and never printed.
#   sudo bash mcp-server/deploy/assertion-setup.sh <console SSO provider id>     # enable
#   sudo bash mcp-server/deploy/assertion-setup.sh --off                         # roll back
#
# Enable: Ed25519 key -> /etc/launchpad-mcp/assertion.key (root:launchpad-mcp 0640);
#   its public half -> backend EnvironmentFile /etc/launchpad-backend-mcp.env;
#   nginx strips X-Launchpad-Assertion on public /api traffic; backend, then MCP restart.
# Off: MCP stops signing and falls back to the service account; backend keeps accepting
#   assertions until its key line is removed (nothing signs any longer).
set -Eeuo pipefail
APP=/home/ubuntu/agentcore_launchpad
MCP_ENV=/etc/launchpad-mcp.env
KEY=/etc/launchpad-mcp/assertion.key
BE_ENV=/etc/launchpad-backend-mcp.env
DROP=/etc/systemd/system/launchpad-backend.service.d/mcp-assertion.conf
SITE=/etc/nginx/sites-available/launchpad
log() { echo "-- $*"; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 64; }
set_key() {
  if grep -q "^$1=" "$MCP_ENV"; then sed -i "s|^$1=.*|$1=$2|" "$MCP_ENV"; else echo "$1=$2" >>"$MCP_ENV"; fi
}
wait_health() {
  for _ in $(seq 1 40); do curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 2; done
  echo "not healthy: $1" >&2; return 1
}

if [ "${1:-}" = "--off" ]; then
  sed -i '/^LAUNCHPAD_MCP_ASSERTION_KEY_FILE=/d' "$MCP_ENV"
  systemctl restart launchpad-mcp && wait_health http://127.0.0.1:8100/healthz
  log "MCP rolled back to legacy service-account mode"; exit 0
fi
IDP="${1:?usage: assertion-setup.sh <sso-provider-id> | --off}"
[[ "$IDP" =~ ^[a-z0-9-]{3,32}$ ]] || { echo "bad provider id" >&2; exit 64; }

if [ ! -f "$KEY" ]; then
  log "new Ed25519 key"
  ( umask 027; openssl genpkey -algorithm ed25519 -out "$KEY" )
fi
chown root:launchpad-mcp "$KEY"; chmod 0640 "$KEY"
# kid = first 12 hex chars of the public key's sha256; raw 32-byte key, base64url
PUB_DER="$(openssl pkey -in "$KEY" -pubout -outform DER | base64 -w0)"
KID="$(echo "$PUB_DER" | base64 -d | sha256sum | cut -c1-12)"
PUB="$(echo "$PUB_DER" | base64 -d | tail -c 32 | base64 -w0 | tr '+/' '-_' | tr -d '=')"

log "backend accepts kid $KID for provider $IDP"
umask 077
printf 'LAUNCHPAD_MCP_ASSERTION_KEYS={"%s":"%s"}\nLAUNCHPAD_MCP_ASSERTION_IDPS=["%s"]\n' \
  "$KID" "$PUB" "$IDP" >"$BE_ENV"
chmod 0600 "$BE_ENV"
install -d -m 0755 "$(dirname "$DROP")"
printf '[Service]\nEnvironmentFile=%s\n' "$BE_ENV" >"$DROP"; chmod 0644 "$DROP"
systemctl daemon-reload

if ! grep -q 'X-Launchpad-Assertion' "$SITE"; then
  log "nginx: clear X-Launchpad-Assertion on public /api"
  cp -p "$SITE" "$SITE.bak-$(date -u +%Y%m%d%H%M%S)"
  sed -i '/location ~ \^\/(api|v1)\/ {/a\    proxy_set_header X-Launchpad-Assertion "";' "$SITE"
  nginx -t && systemctl reload nginx
fi

set +e
runuser -u ubuntu -- env HOME=/home/ubuntu PATH=/usr/local/bin:/usr/bin:/bin \
  bash -c "cd $APP/backend && uv run --no-sync python scripts/inflight.py"
RC=$?; set -e
[ "$RC" = 3 ] && { echo "in-flight jobs: backend not restarted; re-run when they finish" >&2; exit 67; }
systemctl restart launchpad-backend && wait_health http://127.0.0.1:8000/api/health

set_key LAUNCHPAD_MCP_ASSERTION_KEY_FILE "$KEY"
set_key LAUNCHPAD_MCP_ASSERTION_KID "$KID"
set_key LAUNCHPAD_MCP_IDP_ID "$IDP"
chmod 0600 "$MCP_ENV"
systemctl restart launchpad-mcp && wait_health http://127.0.0.1:8100/healthz
code="$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Launchpad-Assertion: x.y.z' http://127.0.0.1/api/me/access)"
log "public /api with a forged assertion -> $code (401, or 403 from the origin check, expected)"
log "enabled: MCP signs as the end user (kid $KID)"
