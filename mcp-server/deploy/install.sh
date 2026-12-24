#!/usr/bin/env bash
# Install / upgrade the Launchpad MCP server on the Launchpad host (idempotent).
# Run as root from the checkout:
#   sudo bash mcp-server/deploy/install.sh <console-url> [<console SSO provider id>]
#
# After installation, run `deploy/assertion-setup.sh <sso-provider-id>` to enable
# Ed25519 per-user assertions (the recommended authentication mode).
#
# What this script sets up:
#   * system user `launchpad-mcp` -- the server never runs as `ubuntu` or root;
#   * /etc/launchpad-mcp.env (0600, root): caller bearer token (and optional fallback
#     service-account credentials), generated here and never printed;
#   * /etc/launchpad-mcp/tenants.json: optional tenant_id -> department_id map. Starts
#     empty when enabled, refusing unknown tenants until `python -m launchpad_mcp.tenants`
#     imports a CSV (or unset LAUNCHPAD_MCP_TENANTS_FILE for single-tenant mode);
#   * launchpad-mcp.service (hardened, loopback only, no AWS metadata access) and
#     launchpad-mcp-sync.timer (root, every 5 min: optional membership CSV + directory);
#   * nginx `location /mcp` proxying /mcp/platform, /mcp/adlc, and /mcp to 127.0.0.1:8100.
set -Eeuo pipefail

CONSOLE_URL="${1:?usage: install.sh <console-url> [<sso-provider-id>]}"
IDP_ID="${2:-}"
APP=/home/ubuntu/agentcore_launchpad
MCP_DIR=$APP/mcp-server
ENV_FILE=/etc/launchpad-mcp.env
TENANTS=/etc/launchpad-mcp/tenants.json
STATE=/var/lib/launchpad-mcp
SVC_USER=mcp-svc
UPATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
log() { echo "-- $*"; }

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 64; }
[ -d "$MCP_DIR" ] || { echo "$MCP_DIR missing: pull the code first" >&2; exit 64; }

log "dependencies (uv sync --frozen --no-dev, as ubuntu)"
runuser -u ubuntu -- env HOME=/home/ubuntu PATH="$UPATH" \
  bash -c "cd $MCP_DIR && uv sync --frozen --no-dev -q"

log "system user and directories"
id launchpad-mcp >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin launchpad-mcp
install -d -o launchpad-mcp -g launchpad-mcp -m 0750 "$STATE"
install -d -o root -g launchpad-mcp -m 0750 /etc/launchpad-mcp
[ -f "$TENANTS" ] || { echo '{}' >"$TENANTS"; chown root:launchpad-mcp "$TENANTS"; chmod 0640 "$TENANTS"; }

if [ ! -f "$ENV_FILE" ]; then
  log "secrets + fallback service account $SVC_USER"
  TOKEN="$(openssl rand -hex 32)"
  SVC_PASSWORD="$(openssl rand -base64 33 | tr -d '\n/+=' | cut -c1-40)"
  # shellcheck disable=SC1091
  . /etc/launchpad-auth.env
  JAR="$(mktemp)"; trap 'rm -f "$JAR"' EXIT
  curl -fsS -c "$JAR" -H 'Content-Type: application/json' http://127.0.0.1:8000/api/auth/login \
    -d "$(jq -n --arg u "$LAUNCHPAD_AUTH_USERNAME" --arg p "$LAUNCHPAD_AUTH_PASSWORD" '{username:$u,password:$p}')" >/dev/null
  curl -fsS -b "$JAR" -H 'Content-Type: application/json' http://127.0.0.1:8000/api/users \
    -d "$(jq -n --arg u "$SVC_USER" --arg p "$SVC_PASSWORD" \
      '{username:$u,email:"mcp-svc@launchpad.local",password:$p,role:"member",workspaces:["default"],never_expires:true}')" >/dev/null
  umask 077
  printf 'LAUNCHPAD_MCP_TOKENS=%s\nLAUNCHPAD_MCP_SERVICE_USER=%s\nLAUNCHPAD_MCP_SERVICE_PASSWORD=%s\n' \
    "$TOKEN" "$SVC_USER" "$SVC_PASSWORD" >"$ENV_FILE"
fi
set_key() {  # add or replace one non-secret key
  local k="$1" v="$2"
  if grep -q "^$k=" "$ENV_FILE"; then sed -i "s|^$k=.*|$k=$v|" "$ENV_FILE"; else echo "$k=$v" >>"$ENV_FILE"; fi
}
set_key LAUNCHPAD_MCP_CONSOLE_URL "$CONSOLE_URL"
set_key LAUNCHPAD_MCP_TENANTS_FILE "$TENANTS"
set_key LAUNCHPAD_MCP_STATE_DIR "$STATE"
set_key LAUNCHPAD_MCP_HOST 127.0.0.1
set_key LAUNCHPAD_MCP_PORT 8100
[ -n "$IDP_ID" ] && set_key LAUNCHPAD_MCP_IDP_ID "$IDP_ID"
chmod 0600 "$ENV_FILE"

log "systemd units"
for u in launchpad-mcp.service launchpad-mcp-sync.service launchpad-mcp-sync.timer; do
  install -m 0644 "$MCP_DIR/deploy/$u" "/etc/systemd/system/$u"
done
install -m 0644 "$MCP_DIR/deploy/launchpad-mcp.logrotate" /etc/logrotate.d/launchpad-mcp
systemctl daemon-reload
log "directory sync (first run)"
systemctl start launchpad-mcp-sync.service || echo "sync reported a problem: journalctl -u launchpad-mcp-sync" >&2
systemctl enable --now launchpad-mcp-sync.timer
systemctl enable launchpad-mcp
systemctl restart launchpad-mcp

log "nginx location /mcp"
SITE=/etc/nginx/sites-available/launchpad
if ! grep -q 'location /mcp' "$SITE"; then
  cp -p "$SITE" "$SITE.bak-$(date -u +%Y%m%d%H%M%S)"
  sed -i '/client_max_body_size 64m;/a\  location /mcp {\n    proxy_pass http://127.0.0.1:8100;\n    proxy_http_version 1.1;\n    proxy_buffering off;\n    proxy_read_timeout 300s;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Proto https;\n  }' "$SITE"
  nginx -t && systemctl reload nginx
fi

for _ in $(seq 1 20); do curl -fsS http://127.0.0.1:8100/healthz >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8100/healthz && echo && log "installed"
