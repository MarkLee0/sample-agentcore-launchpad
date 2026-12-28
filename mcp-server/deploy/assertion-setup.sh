#!/usr/bin/env bash
# Set up the Ed25519 key the MCP server signs user assertions and sign-in exchanges with
# (assertion.py <-> backend services/mcp_assertion.py and the mcp-authorize routes).
# Root, idempotent; the private key is generated on-host and never printed. Run after
# install.sh (it reads LAUNCHPAD_MCP_PUBLIC_URL from /etc/launchpad-mcp.env):
#   sudo bash mcp-server/deploy/assertion-setup.sh [<console SSO provider id> ...]
#
# Ed25519 key -> /etc/launchpad-mcp/assertion.key (root:launchpad-mcp 0640);
#   its public half, the SSO providers whose people may be named, and the sign-in
#   hand-off return URL (<public-url>/mcp/oauth/callback) -> backend EnvironmentFile
#   /etc/launchpad-backend-mcp.env; nginx strips X-Launchpad-Assertion on public /api
#   traffic; backend, then MCP restart. Local console accounts need no provider id.
# There is no fallback mode: to take MCP offline, `systemctl disable --now launchpad-mcp`.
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

PUBLIC_URL="$(sed -n 's/^LAUNCHPAD_MCP_PUBLIC_URL=//p' "$MCP_ENV")"
[[ "$PUBLIC_URL" =~ ^https://[^/]+$ ]] || { echo "run install.sh first (no public URL)" >&2; exit 64; }
IDPS=""
for IDP in "$@"; do
  [[ "$IDP" =~ ^[a-z0-9-]{3,32}$ ]] || { echo "bad provider id: $IDP" >&2; exit 64; }
  IDPS="${IDPS:+$IDPS,}\"$IDP\""
done

if [ ! -f "$KEY" ]; then
  log "new Ed25519 key"
  ( umask 027; openssl genpkey -algorithm ed25519 -out "$KEY" )
fi
chown root:launchpad-mcp "$KEY"; chmod 0640 "$KEY"
# kid = first 12 hex chars of the public key's sha256; raw 32-byte key, base64url
PUB_DER="$(openssl pkey -in "$KEY" -pubout -outform DER | base64 -w0)"
KID="$(echo "$PUB_DER" | base64 -d | sha256sum | cut -c1-12)"
PUB="$(echo "$PUB_DER" | base64 -d | tail -c 32 | base64 -w0 | tr '+/' '-_' | tr -d '=')"

log "backend accepts kid $KID (SSO providers: [${IDPS}])"
umask 077
printf 'LAUNCHPAD_MCP_ASSERTION_KEYS={"%s":"%s"}\nLAUNCHPAD_MCP_ASSERTION_IDPS=[%s]\nLAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS=["%s/mcp/oauth/callback"]\n' \
  "$KID" "$PUB" "$IDPS" "$PUBLIC_URL" >"$BE_ENV"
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
chmod 0600 "$MCP_ENV"
systemctl restart launchpad-mcp && wait_health http://127.0.0.1:8100/healthz
code="$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Launchpad-Assertion: x.y.z' http://127.0.0.1/api/me/access)"
log "public /api with a forged assertion -> $code (401, or 403 from the origin check, expected)"
log "enabled: MCP signs as the end user (kid $KID)"
