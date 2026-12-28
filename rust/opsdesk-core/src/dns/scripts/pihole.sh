printf '@@PIHOLE_STATUS|ok|\n'
if command -v pihole >/dev/null 2>&1; then
  timeout 8s pihole -c -j 2>&1 | head -c 131072 | sed 's/^/@@PIHOLE_JSON|/'
  timeout 5s pihole -v 2>&1 | head -n 20 | sed 's/^/@@PIHOLE_VERSIONLINE|/'
else
  printf '@@PIHOLE_STATUS|unsupported|pihole was not found\n'
fi
if [ -f /etc/pihole/custom.list ]; then
  timeout 3s awk '
    /^[[:space:]]*#/ { next }
    NF >= 2 { for (i=2; i<=NF; i++) { if ($i ~ /^#/) break; print "@@PIHOLE_CUSTOM|" $1 "|" $i } }
  ' /etc/pihole/custom.list 2>/dev/null | head -n 512
fi
for f in /etc/pihole/dnsmasq.d/*.conf; do
  [ -f "$f" ] || continue
  timeout 3s sed -n 's/^[[:space:]]*cname=//p' "$f" 2>/dev/null | head -n 256 | sed 's/^/@@PIHOLE_CNAME|/'
done
if [ -f /etc/pihole/setupVars.conf ]; then
  timeout 3s grep -E '^PIHOLE_DNS_[0-9]+=' /etc/pihole/setupVars.conf 2>/dev/null |
    cut -d= -f2- | head -n 16 | sed 's/^/@@PIHOLE_UPSTREAM|/'
fi
if command -v sqlite3 >/dev/null 2>&1 && [ -r /etc/pihole/pihole-FTL.db ]; then
  timeout 5s sqlite3 -readonly -batch /etc/pihole/pihole-FTL.db "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11) THEN 1 ELSE 0 END),0) FROM queries WHERE timestamp >= CAST(strftime('%s','now','start of day') AS INTEGER);" 2>/dev/null |
    head -n 1 | sed 's/^/@@PIHOLE_DB|/'
fi