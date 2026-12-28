printf '@@UNBOUND_STATUS|ok|\n'
if command -v unbound-control >/dev/null 2>&1; then
  timeout 8s unbound-control status 2>&1 | head -n 80 | sed 's/^/@@UNBOUND_STATUSLINE|/'
  timeout 12s unbound-control stats_noreset 2>&1 | head -n 512 | sed 's/^/@@UNBOUND_STATSLINE|/'
  timeout 8s unbound-control list_local_data 2>&1 | head -n 256 | sed 's/^/@@UNBOUND_LOCALDATA|/'
else
  printf '@@UNBOUND_STATUS|unsupported|unbound-control was not found\n'
fi
for f in /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf; do
  [ -f "$f" ] || continue
  timeout 3s awk '
    /^[[:space:]]*local-data:[[:space:]]*"/ {
      line=$0; sub(/^[^"]*"/, "", line); sub(/".*$/, "", line);
      print "@@UNBOUND_LOCAL|" line
    }
    /^[[:space:]]*forward-addr:[[:space:]]*/ {
      line=$0; sub(/^[[:space:]]*forward-addr:[[:space:]]*/, "", line); sub(/[[:space:]#].*$/, "", line);
      if (line != "") print "@@UNBOUND_UPSTREAM|" line
    }
  ' "$f" 2>/dev/null | head -n 512
done