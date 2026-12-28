#!/usr/bin/env bash
# Check a Launchpad MCP deployment through its public origin. Read-only, no credentials:
#   bash mcp-server/deploy/verify.sh https://<public-host>
# Prints PASS / FAIL / SKIP per check and exits 1 if any check failed.
#
# Through the origin it checks that the MCP paths reach the MCP server (127.0.0.1:8100),
# that /api still reaches the backend, the sign-in hand-off is on for this origin, and
# that a forged X-Launchpad-Assertion sent to /api is not honoured. A request without
# credentials cannot tell "nginx stripped the header" from "the backend rejected it";
# run the script as root on the Launchpad host to add the check that proves the strip
# (every nginx location serving /api clears the header, read from `nginx -T`).
#
# Side effects: none on the backend. Each 401 from an MCP entry adds one `refused` line
# to the MCP server's audit log (audit.jsonl), which is what it does for any caller.
set -uo pipefail

ORIGIN="${1:?usage: verify.sh https://<public-host>}"
ORIGIN="${ORIGIN%/}"
[[ "$ORIGIN" =~ ^https?://[^/]+$ ]] || { echo "origin must be scheme://host" >&2; exit 64; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILED=0
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILED=1; }
skip() { echo "SKIP  $*"; }

# fetch METHOD PATH [curl args...]: status code on stdout, headers/body under $TMP
fetch() {
  local method="$1" path="$2"; shift 2
  curl -sS -o "$TMP/body" -D "$TMP/headers" -w '%{http_code}' --max-time 20 \
    -X "$method" "$@" "$ORIGIN$path" 2>"$TMP/err" || echo "000"
}
header() { grep -i "^$1:" "$TMP/headers" | tail -1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//'; }
body_has() { grep -qF -- "$1" "$TMP/body"; }

# 1. every MCP entry answers 401 + an RFC 9728 challenge naming its own metadata
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify","version":"0"}}}'
for entry in /mcp/platform /mcp/adlc /mcp; do
  code="$(fetch POST "$entry" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' --data "$INIT")"
  want="resource_metadata=\"$ORIGIN/.well-known/oauth-protected-resource$entry\""
  challenge="$(header WWW-Authenticate)"
  if [ "$code" = 401 ] && [[ "$challenge" == *"$want"* ]]; then
    pass "POST $entry -> 401, WWW-Authenticate: $challenge"
  else
    fail "POST $entry -> $code, WWW-Authenticate: '${challenge}' (want 401 with $want)"
  fi
done

# 2. the Authorization header reaches the MCP server on a GET: a bad token must be
#    named invalid_token (a header dropped on the way reads as "no token" instead)
code="$(fetch GET /mcp/platform -H 'Authorization: Bearer verify-not-a-token')"
challenge="$(header WWW-Authenticate)"
if [ "$code" = 401 ] && [[ "$challenge" == *'error="invalid_token"'* ]]; then
  pass "GET /mcp/platform with a bad bearer -> 401 invalid_token (Authorization forwarded)"
else
  fail "GET /mcp/platform with a bad bearer -> $code, '${challenge}' (Authorization not forwarded?)"
fi

# 3. both metadata documents, served by the MCP server and not cached at the edge
for suffix in "" /mcp/platform /mcp/adlc /mcp; do
  path="/.well-known/oauth-protected-resource$suffix"
  code="$(fetch GET "$path")"
  if [ "$code" = 200 ] && body_has "\"resource\": \"$ORIGIN$suffix\"" \
      && body_has "\"authorization_servers\": [\"$ORIGIN\"]"; then
    pass "GET $path -> 200, resource $ORIGIN$suffix"
  else
    fail "GET $path -> $code (want 200 naming resource $ORIGIN$suffix): $(head -c 200 "$TMP/body")"
  fi
done
code="$(fetch GET /.well-known/oauth-authorization-server)"
if [ "$code" = 200 ] && body_has "\"issuer\": \"$ORIGIN\"" \
    && body_has "\"registration_endpoint\": \"$ORIGIN/mcp/oauth/register\""; then
  pass "GET /.well-known/oauth-authorization-server -> 200, issuer $ORIGIN"
else
  fail "GET /.well-known/oauth-authorization-server -> $code: $(head -c 200 "$TMP/body")"
fi
fetch GET /.well-known/oauth-authorization-server >/dev/null
xcache="$(header X-Cache)"
if [[ "$xcache" == Hit* ]]; then
  fail "second GET of the metadata -> X-Cache: $xcache (the edge caches it: use CachingDisabled)"
else
  pass "second GET of the metadata -> X-Cache: ${xcache:-none} (not served from cache)"
fi

# 4. the OAuth and PAT paths reach the MCP server. GET /mcp/oauth/authorize without a
#    client is refused before anything is stored; PUT is routed nowhere, so only the MCP
#    server answers it with {"error": "not_found"} (nginx's static files never do)
code="$(fetch GET /mcp/oauth/authorize)"
if [ "$code" = 400 ] && body_has "Unknown client_id"; then
  pass "GET /mcp/oauth/authorize -> 400 Unknown client_id (MCP server)"
else
  fail "GET /mcp/oauth/authorize -> $code: $(head -c 200 "$TMP/body")"
fi
for path in /mcp/oauth/register /mcp/oauth/callback /mcp/oauth/token /mcp/oauth/revoke \
    /mcp/tokens; do
  code="$(fetch PUT "$path")"
  if [ "$code" = 404 ] && body_has '"error": "not_found"'; then
    pass "PUT $path -> 404 not_found (MCP server)"
  else
    fail "PUT $path -> $code (want the MCP server's 404 not_found): $(head -c 200 "$TMP/body")"
  fi
done

# 5. /api still reaches the backend, and its sign-in hand-off accepts this origin
code="$(fetch GET /api/health)"
if [ "$code" = 200 ]; then pass "GET /api/health -> 200 (backend)"
else fail "GET /api/health -> $code: $(head -c 200 "$TMP/body")"; fi
RID=verifyverifyverify01
CB="$ORIGIN/mcp/oauth/callback"
code="$(fetch GET /api/auth/mcp-authorize -G --data-urlencode "request_id=$RID" \
  --data-urlencode "redirect_uri=$CB")"
location="$(header Location)"
if [ "$code" = 302 ] && [[ "$location" == */login\?next=* ]]; then
  pass "GET /api/auth/mcp-authorize (signed out) -> 302 to the console login; $CB is allow-listed"
elif [ "$code" = 404 ]; then
  fail "GET /api/auth/mcp-authorize -> 404: hand-off off (backend lacks LAUNCHPAD_MCP_ASSERTION_KEYS or LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS)"
else
  fail "GET /api/auth/mcp-authorize -> $code (400 = $CB not in LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS): $(head -c 200 "$TMP/body")"
fi

# 6. a forged assertion from outside is not honoured
FORGED='eyJhbGciOiJFZERTQSIsImtpZCI6ImZvcmdlZCIsInR5cCI6ImxhdW5jaHBhZC1tY3Arand0In0.eyJ1aWQiOiJmb3JnZWQifQ.Zm9yZ2Vk'
plain="$(fetch GET /api/me/access)"
code="$(fetch GET /api/me/access -H "X-Launchpad-Assertion: $FORGED")"
if [ "$code" = 401 ] && [ "$plain" = 401 ]; then
  pass "GET /api/me/access with a forged X-Launchpad-Assertion -> 401, same as without it"
else
  fail "GET /api/me/access with a forged X-Launchpad-Assertion -> $code (without: $plain; want 401)"
fi

# 7. on the host only: nginx clears the header on every location that serves /api
if [ "$(id -u)" = 0 ] && command -v nginx >/dev/null 2>&1; then
  if nginx -T 2>/dev/null | awk -v mode=check -f "$HERE/nginx-assertion-strip.awk" >"$TMP/strip"; then
    pass "nginx -T: every /api location clears X-Launchpad-Assertion"
  else
    fail "nginx -T: a location serving /api forwards X-Launchpad-Assertion"
  fi
  sed 's/^/      /' "$TMP/strip"
else
  skip "nginx -T strip check (run as root on the Launchpad host to include it)"
fi

[ "$FAILED" = 0 ] && echo "all checks passed" || echo "some checks FAILED"
exit "$FAILED"
