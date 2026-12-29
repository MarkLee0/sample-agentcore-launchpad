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
#   /etc/launchpad-backend-mcp.env (loaded by the drop-in
#   launchpad-backend.service.d/mcp-assertion.conf). Before that, nginx is made to strip
#   X-Launchpad-Assertion on every location that serves /api (nginx-assertion-strip.awk);
#   then backend, then MCP restart. Local console accounts need no provider id.
# There is no fallback mode: to take MCP offline, `systemctl disable --now launchpad-mcp`.
set -Eeuo pipefail
# The checkout: the repo this script sits in, or LAUNCHPAD_APP (as for install.sh)
APP="${LAUNCHPAD_APP:-$(cd "$(dirname "$0")/../.." && pwd)}"
MCP_ENV=/etc/launchpad-mcp.env
KEY=/etc/launchpad-mcp/assertion.key
BE_ENV=/etc/launchpad-backend-mcp.env
DROP=/etc/systemd/system/launchpad-backend.service.d/mcp-assertion.conf
SITE=/etc/nginx/sites-available/launchpad
log() { echo "-- $*"; }
find_uv() {  # the uv on PATH, else the two known installs; the backend unit names its own
  local c
  for c in "$(command -v uv || true)" /usr/local/bin/uv /home/ubuntu/.local/bin/uv; do
    if [ -n "$c" ] && [ -x "$c" ]; then echo "$c"; return 0; fi
  done
  echo "uv not found (PATH, /usr/local/bin/uv, /home/ubuntu/.local/bin/uv): install uv," \
    "or use the one the backend unit runs (systemctl show launchpad-backend -p ExecStart)" >&2
  return 1
}
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 64; }
[ -f "$APP/backend/scripts/inflight.py" ] || { echo "$APP is not a Launchpad checkout" >&2; exit 64; }
UV="$(find_uv)" || exit 64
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

# nginx first: the backend must never trust the key while a public /api location can
# still pass a client's own X-Launchpad-Assertion through. Every location that serves
# /api (or proxies to :8000) gets `proxy_set_header X-Launchpad-Assertion "";`; one that
# already has it is left alone, and the run stops if any is still missing.
STRIP_AWK=$APP/mcp-server/deploy/nginx-assertion-strip.awk
NEW_SITE="$(mktemp)"
awk -v mode=fix -f "$STRIP_AWK" "$SITE" >"$NEW_SITE" || true
if ! cmp -s "$NEW_SITE" "$SITE"; then
  log "nginx: clear X-Launchpad-Assertion on every public /api location"
  BAK="$SITE.bak-$(date -u +%Y%m%d%H%M%S)"
  cp -p "$SITE" "$BAK"
  cat "$NEW_SITE" >"$SITE"   # in place: keeps the file's owner and mode
  if ! nginx -t; then
    cat "$BAK" >"$SITE"; rm -f "$NEW_SITE"
    echo "nginx -t failed; $SITE restored from $BAK" >&2; exit 65
  fi
  systemctl reload nginx
fi
rm -f "$NEW_SITE"
awk -v mode=check -f "$STRIP_AWK" "$SITE" || {
  echo "a location in $SITE that serves /api still forwards X-Launchpad-Assertion;" \
    "add proxy_set_header X-Launchpad-Assertion \"\"; to it and re-run" >&2
  exit 65
}

log "backend accepts kid $KID (SSO providers: [${IDPS}])"
umask 077
printf 'LAUNCHPAD_MCP_ASSERTION_KEYS={"%s":"%s"}\nLAUNCHPAD_MCP_ASSERTION_IDPS=[%s]\nLAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS=["%s/mcp/oauth/callback"]\n' \
  "$KID" "$PUB" "$IDPS" "$PUBLIC_URL" >"$BE_ENV"
chmod 0600 "$BE_ENV"
install -d -m 0755 "$(dirname "$DROP")"
printf '[Service]\nEnvironmentFile=%s\n' "$BE_ENV" >"$DROP"; chmod 0644 "$DROP"
systemctl daemon-reload

set +e
# shellcheck disable=SC2016 # $1/$2 belong to the inner shell
runuser -u ubuntu -- env HOME=/home/ubuntu PATH=/usr/local/bin:/usr/bin:/bin \
  bash -c 'cd "$1" && "$2" run --no-sync python scripts/inflight.py' _ "$APP/backend" "$UV"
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
