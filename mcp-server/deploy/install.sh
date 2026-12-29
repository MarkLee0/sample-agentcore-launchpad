#!/usr/bin/env bash
# Install / upgrade the Launchpad MCP server on the Launchpad host (idempotent).
# Run as root from the checkout:
#   sudo bash mcp-server/deploy/install.sh <public-url> <console-url>
# The checkout is the repo this script sits in (any path); `sudo LAUNCHPAD_APP=<path>`
# overrides it. uv: the one on PATH, else /usr/local/bin/uv, else ~ubuntu/.local/bin/uv.
#
# <public-url> is the MCP server's own base URL (https://host, no path): the OAuth
# issuer and the audience of every token. <console-url> is the console as a browser
# sees it. Usually both are the same origin behind one nginx.
#
# Then run `deploy/assertion-setup.sh [<sso-provider-id>]` once: it creates the Ed25519
# key the server signs with and tells the backend to trust it; the server does not
# start without that key.
#
# What this script sets up:
#   * system user `launchpad-mcp` -- the server never runs as `ubuntu` or root;
#   * /etc/launchpad-mcp.env (0600, root): non-secret settings (no shared secret exists:
#     callers sign in through OAuth or use personal access tokens);
#   * launchpad-mcp.service (hardened, loopback only, no AWS metadata access);
#   * nginx `location /mcp` and `location /.well-known/oauth-` proxying to 127.0.0.1:8100.
# Check the result from anywhere with `bash mcp-server/deploy/verify.sh <public-url>`.
set -Eeuo pipefail

PUBLIC_URL="${1:?usage: install.sh <public-url> <console-url>}"
CONSOLE_URL="${2:?usage: install.sh <public-url> <console-url>}"
# The checkout: the repo this script sits in, or LAUNCHPAD_APP
# (`sudo LAUNCHPAD_APP=/path bash .../install.sh ...`: sudo drops other variables).
APP="${LAUNCHPAD_APP:-$(cd "$(dirname "$0")/../.." && pwd)}"
MCP_DIR=$APP/mcp-server
ENV_FILE=/etc/launchpad-mcp.env
STATE=/var/lib/launchpad-mcp
UPATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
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
# the path goes into a sed replacement and a systemd unit: no spaces, no | or quotes
[[ "$APP" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "checkout path not usable: $APP" >&2; exit 64; }
[ -d "$MCP_DIR" ] || { echo "$MCP_DIR missing: pull the code first" >&2; exit 64; }
[[ "$PUBLIC_URL" =~ ^https://[^/]+$ ]] || { echo "public-url must be https://host" >&2; exit 64; }
UV="$(find_uv)" || exit 64

log "dependencies ($UV sync --frozen --no-dev in $MCP_DIR, as ubuntu)"
# shellcheck disable=SC2016 # $1/$2 belong to the inner shell
runuser -u ubuntu -- env HOME=/home/ubuntu PATH="$UPATH" \
  bash -c 'cd "$1" && "$2" sync --frozen --no-dev -q' _ "$MCP_DIR" "$UV"

log "system user and directories"
id launchpad-mcp >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin launchpad-mcp
install -d -o launchpad-mcp -g launchpad-mcp -m 0750 "$STATE"
install -d -o root -g launchpad-mcp -m 0750 /etc/launchpad-mcp

[ -f "$ENV_FILE" ] || ( umask 077; : >"$ENV_FILE" )
set_key() {  # add or replace one non-secret key
  local k="$1" v="$2"
  if grep -q "^$k=" "$ENV_FILE"; then sed -i "s|^$k=.*|$k=$v|" "$ENV_FILE"; else echo "$k=$v" >>"$ENV_FILE"; fi
}
set_key LAUNCHPAD_MCP_PUBLIC_URL "$PUBLIC_URL"
set_key LAUNCHPAD_MCP_CONSOLE_URL "$CONSOLE_URL"
# the backend unit binds 127.0.0.1:8000 (docs/agent-runbook-prod.md §3)
set_key LAUNCHPAD_MCP_BACKEND_URL http://127.0.0.1:8000
set_key LAUNCHPAD_MCP_STATE_DIR "$STATE"
set_key LAUNCHPAD_MCP_HOST 127.0.0.1
set_key LAUNCHPAD_MCP_PORT 8100
# Settings of the removed static-bearer / tenant / service-account mode
sed -i -E '/^LAUNCHPAD_MCP_(TOKENS|SERVICE_USER|SERVICE_PASSWORD|TENANTS_FILE|DIRECTORY_FILE|IDP_ID|USER_HEADER|TENANT_HEADER|EMAIL_HEADER)=/d' "$ENV_FILE"
chmod 0600 "$ENV_FILE"

log "systemd units (checkout $APP)"
# rendered every run: a unit from an older install (or another checkout path) converges
UNIT_TMP="$(mktemp)"
sed "s|@APP@|$APP|g" "$MCP_DIR/deploy/launchpad-mcp.service.in" >"$UNIT_TMP"
install -m 0644 "$UNIT_TMP" /etc/systemd/system/launchpad-mcp.service
rm -f "$UNIT_TMP"
install -m 0644 "$MCP_DIR/deploy/launchpad-mcp.logrotate" /etc/logrotate.d/launchpad-mcp
for old in launchpad-mcp-sync.timer launchpad-mcp-sync.service; do
  if [ -f "/etc/systemd/system/$old" ]; then
    systemctl disable --now "$old" || true
    rm -f "/etc/systemd/system/$old"
  fi
done
systemctl daemon-reload
systemctl enable launchpad-mcp

log "nginx locations /mcp and /.well-known/oauth-"
# Both prefixes reach 127.0.0.1:8100: `/mcp` covers /mcp, /mcp/platform, /mcp/adlc,
# /mcp/oauth/* and /mcp/tokens; `/.well-known/oauth-` covers both metadata documents.
# /api/* keeps reaching the backend: nginx's regex `location ~ ^/(api|v1)/` matches
# neither prefix. deploy/verify.sh checks all of it through the public origin.
#
# CloudFront in front (not applied by this script; docs/mcp.md "CloudFront"): requests
# for /mcp* and /.well-known/oauth-* need caching disabled, every viewer header
# forwarded (Authorization included), all HTTP methods and the query string. The
# managed cache policy CachingDisabled (4135ea2d-6df8-44a3-9df3-4b5a84be39ad) with the
# managed origin request policy AllViewer (216adef6-5c7f-47e4-b989-5492eafa07d3) does
# that; a default behaviour that already uses both needs no new behaviour. See
# https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
# https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html
SITE=/etc/nginx/sites-available/launchpad
# shellcheck disable=SC2016 # $host is nginx's variable, not the shell's
# X-Forwarded-For = the address nginx saw (replaced, not appended): the MCP server keys
# its registration rate limit (LAUNCHPAD_MCP_DCR_RATE) on it; without it every caller
# would share the one bucket of nginx's own 127.0.0.1.
PROXY='    proxy_pass http://127.0.0.1:8100;\n    proxy_http_version 1.1;\n    proxy_buffering off;\n    proxy_read_timeout 300s;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Proto https;\n    proxy_set_header X-Forwarded-For $remote_addr;'
xff_set() {  # does the `location $1 {` block set X-Forwarded-For?
  awk -v open="location $1 {" 'index($0, open) { b = 1 } b && /X-Forwarded-For/ { f = 1 }
    b && /^[[:space:]]*}/ { b = 0 } END { exit !f }' "$SITE"
}
NEW_SITE="$(mktemp)"
cp -p "$SITE" "$NEW_SITE"
grep -q 'location /mcp' "$NEW_SITE" || \
  sed -i "/client_max_body_size 64m;/a\\  location /mcp {\n$PROXY\n  }" "$NEW_SITE"
grep -q 'location /.well-known/oauth-' "$NEW_SITE" || \
  sed -i "/client_max_body_size 64m;/a\\  location /.well-known/oauth- {\n$PROXY\n  }" "$NEW_SITE"
# a block from an older install: add the header after its X-Forwarded-Proto line
for loc in /mcp /.well-known/oauth-; do
  SITE="$NEW_SITE" xff_set "$loc" || sed -i "\\#location $loc {#,\\#^[[:space:]]*}#{
/X-Forwarded-Proto https;/a\\    proxy_set_header X-Forwarded-For \$remote_addr;
}" "$NEW_SITE"
done
if ! cmp -s "$NEW_SITE" "$SITE"; then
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
for loc in /mcp /.well-known/oauth-; do
  xff_set "$loc" || echo "warning: location $loc in $SITE sets no X-Forwarded-For; add" \
    "proxy_set_header X-Forwarded-For \$remote_addr; or all callers share one" \
    "registration rate-limit bucket" >&2
done

if grep -q '^LAUNCHPAD_MCP_ASSERTION_KEY_FILE=' "$ENV_FILE"; then
  # the backend already trusts the key: a rebuilt site file must not have lost the strip
  awk -v mode=check -f "$MCP_DIR/deploy/nginx-assertion-strip.awk" "$SITE" || {
    echo "public /api forwards X-Launchpad-Assertion: re-run deploy/assertion-setup.sh" >&2
    exit 65
  }
  systemctl restart launchpad-mcp
  for _ in $(seq 1 20); do curl -fsS http://127.0.0.1:8100/healthz >/dev/null 2>&1 && break; sleep 1; done
  curl -fsS http://127.0.0.1:8100/healthz && echo && log "installed"
else
  log "installed; now run: sudo bash $MCP_DIR/deploy/assertion-setup.sh [<sso-provider-id>]"
fi
