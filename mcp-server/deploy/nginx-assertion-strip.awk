# Every nginx `location` that serves the console API must clear X-Launchpad-Assertion,
# so a client on the internet can never hand the backend an assertion of its own
# (backend services/mcp_assertion.py trusts the header from whoever reaches it).
# A location counts when it proxies (`proxy_pass`) and either its match names `api`
# (`~ ^/(api|v1)/`, `/api/`, ...) or it proxies to the backend's port 8000; a location
# that only returns or serves files forwards no header. POSIX awk (mawk on Ubuntu,
# BWK on macOS).
#
#   awk -v mode=fix   -f nginx-assertion-strip.awk site > site.new   # add what is missing
#   awk -v mode=check -f nginx-assertion-strip.awk site              # exit 1 if any lacks it
#   nginx -T 2>/dev/null | awk -v mode=check -f nginx-assertion-strip.awk
#
# fix inserts `proxy_set_header X-Launchpad-Assertion "";` on the line after the
# location's opening `{`; a location already carrying it is left alone (idempotent).
# shortcut: brace counting ignores `#` comments but not braces inside quoted strings, and
# a nested location's directive also counts for its parent; fine for the generated
# site file, revisit if the site config grows nested or templated locations.

function strip_comment(s) { sub(/#.*/, "", s); return s }
function count(s, ch,    t) { t = s; return gsub(ch, "", t) }

{ line[NR] = $0 }

END {
  flagged = 0; missing = 0; manual = 0
  for (i = 1; i <= NR; i++) {
    code = strip_comment(line[i])
    if (code !~ /^[ \t]*location[ \t]/) continue
    args = code
    sub(/^[ \t]*location[ \t]+/, "", args); sub(/\{.*/, "", args)
    api = (args ~ /(^|[^A-Za-z0-9_])api([^A-Za-z0-9_]|$)/)
    proxied = 0; backend = 0; has = 0; depth = 0; opened = 0
    for (j = i; j <= NR; j++) {
      c = strip_comment(line[j])
      if (c ~ /proxy_pass[ \t]+https?:\/\/(127\.0\.0\.1|localhost|\[::1\]):8000([\/; \t]|$)/)
        backend = 1
      if (c ~ /(^|[ \t;{])proxy_pass[ \t]/) proxied = 1
      if (c ~ /proxy_set_header[ \t]+X-Launchpad-Assertion[ \t]+""[ \t]*;/) has = 1
      o = count(c, "[{]"); depth += o - count(c, "[}]")
      if (o > 0) opened = 1
      if (opened && depth <= 0) break
    }
    if (!proxied || (!api && !backend)) continue
    flagged++
    label = line[i]; sub(/^[ \t]+/, "", label)
    if (has) { status[i] = "ok"; note[i] = label; continue }
    # The new line goes right after `{`: only when `{` is on the location line and
    # the block does not also close there.
    if (count(code, "[{]") > 0 && j > i) { status[i] = "add"; missing++ }
    else { status[i] = "manual"; manual++ }
    note[i] = label
  }

  if (mode == "fix") {
    for (i = 1; i <= NR; i++) {
      print line[i]
      if (status[i] == "add") {
        indent = line[i]; sub(/[^ \t].*$/, "", indent)
        print indent "  proxy_set_header X-Launchpad-Assertion \"\";"
      }
    }
    for (i = 1; i <= NR; i++)
      if (status[i] == "manual")
        printf "nginx-assertion-strip: line %d needs the directive by hand: %s\n", i, note[i] > "/dev/stderr"
    rc = 0; if (manual > 0) rc = 2
    exit rc
  }

  for (i = 1; i <= NR; i++) {
    if (status[i] == "") continue
    printf "%s line %d: %s\n", (status[i] == "ok") ? "STRIPPED" : "MISSING ", i, note[i]
  }
  if (flagged == 0) { print "MISSING  no location serves /api"; exit 1 }
  rc = 0; if (missing + manual > 0) rc = 1
  exit rc
}
