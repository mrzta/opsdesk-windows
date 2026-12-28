printf '@@ADGUARD_STATUS|ok|\n'
if command -v curl >/dev/null 2>&1; then
  timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:3000/control/status 2>&1 |
    head -c 65536 | sed 's/^/@@ADGUARD_STATUSJSON|/'
  timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:3000/control/stats 2>&1 |
    head -c 131072 | sed 's/^/@@ADGUARD_STATSJSON|/'
else
  printf '@@ADGUARD_STATUS|unsupported|curl was not found\n'
fi
ADG=''
for f in /opt/AdGuardHome/AdGuardHome.yaml /etc/AdGuardHome.yaml /opt/adguardhome/conf/AdGuardHome.yaml; do
  if [ -f "$f" ]; then ADG=$f; break; fi
done
if [ -n "$ADG" ]; then
  timeout 3s awk '
    function indent(s, i) { i=0; while (i < length(s) && substr(s, i+1, 1) == " ") i++; return i }
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function keyof(s, k) { k=s; sub(/^[[:space:]]+/, "", k); sub(/:.*/, "", k); return k }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
      ind=indent($0); k=keyof($0); val=$0; sub(/^[^:]*:[[:space:]]*/, "", val); sub(/[[:space:]]+#.*$/, "", val)
      if (ind==0) {
        top=k; subkey=""
        if (k=="version") print "@@ADGUARD_VERSION|" trim(val)
        next
      }
      if (top != "dns") next
      if (ind==2 && $0 !~ /^[[:space:]]*-/) { subkey=k; next }
      if (subkey=="upstream_dns" && $0 ~ /^[[:space:]]*-[[:space:]]+/) {
        v=$0; sub(/^[[:space:]]*-[[:space:]]+/, "", v); print "@@ADGUARD_UPSTREAM|" trim(v)
      }
      if (subkey=="rewrites") {
        if ($0 ~ /domain:/) { v=$0; sub(/^.*domain:[[:space:]]*/, "", v); domain=trim(v) }
        if ($0 ~ /answer:/) { v=$0; sub(/^.*answer:[[:space:]]*/, "", v); print "@@ADGUARD_REWRITE|" domain "|" trim(v) }
      }
    }
  ' "$ADG" 2>/dev/null | head -n 512
fi