printf '@@DNSMASQ_STATUS|ok|\n'
if command -v dnsmasq >/dev/null 2>&1; then
  timeout 5s dnsmasq --version 2>&1 | head -n 1 | sed 's/^/@@DNSMASQ_VERSION|/'
  timeout 8s dnsmasq --test --conf-file=/etc/dnsmasq.conf 2>&1 | head -n 40 | sed 's/^/@@DNSMASQ_TEST|/'
else
  printf '@@DNSMASQ_STATUS|unsupported|dnsmasq was not found\n'
fi
for f in /etc/dnsmasq.conf /etc/dnsmasq.d/*.conf; do
  [ -f "$f" ] || continue
  timeout 3s sed -n '/^[[:space:]]*\(server\|address\|host-record\|cname\|local\)[[:space:]]*=/p' "$f" 2>/dev/null |
    head -n 512 | sed 's/^/@@DNSMASQ_CONF|/'
done