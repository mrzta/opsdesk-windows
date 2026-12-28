printf '@@COREDNS_STATUS|ok|\n'
if command -v curl >/dev/null 2>&1; then
  timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:9153/metrics 2>&1 |
    head -c 262144 | sed 's/^/@@COREDNS_METRIC|/'
  printf '@@COREDNS_METRICS|done|\n'
else
  printf '@@COREDNS_STATUS|unsupported|curl was not found\n'
fi
if [ -f /etc/coredns/Corefile ]; then
  timeout 3s awk '
    /^[[:space:]]*forward[[:space:]]/ {
      line=$0; sub(/#.*/, "", line); sub(/^[[:space:]]*/, "", line);
      n=split(line, a, /[[:space:]]+/);
      for (i=3; i<=n; i++) { if (a[i] ~ /^\{/) break; print "@@COREDNS_UPSTREAM|" a[i] }
    }
  ' /etc/coredns/Corefile 2>/dev/null | head -n 128
fi
if [ -f /etc/coredns/hosts ]; then
  timeout 3s awk '
    /^[[:space:]]*#/ { next }
    NF >= 2 { ip=$1; for (i=2; i<=NF; i++) { if ($i ~ /^#/) break; print "@@COREDNS_HOSTS|" ip "|" $i } }
  ' /etc/coredns/hosts 2>/dev/null | head -n 512
fi