printf '@@TECHNITIUM_STATUS|ok|\n'
CFG=''
for f in /etc/dnsconfig/dns.config /opt/technitium/dns/config/dns.config; do
  if [ -f "$f" ]; then CFG=$f; break; fi
done
if [ -n "$CFG" ]; then
  printf '@@TECHNITIUM_CONFIG|present\n'
  timeout 3s sed -n 's:.*<DnsServerVersion>\([^<]*\)<.*:@@TECHNITIUM_VERSION|\1:p; s:.*<Version>\([^<]*\)<.*:@@TECHNITIUM_VERSION|\1:p' "$CFG" 2>/dev/null | head -n 4
  timeout 3s awk '
    /<Forwarders>/ { f=1; next }
    /<\/Forwarders>/ { f=0; next }
    f && /<Address>/ {
      line=$0; sub(/^.*<Address>/, "", line); sub(/<.*$/, "", line); addr=line
    }
    f && /<Protocol>/ {
      line=$0; sub(/^.*<Protocol>/, "", line); sub(/<.*$/, "", line);
      if (addr != "") print "@@TECHNITIUM_UPSTREAM|" addr "|" line
    }
  ' "$CFG" 2>/dev/null | head -n 64
else
  printf '@@TECHNITIUM_STATUS|unsupported|Technitium config was not found\n'
fi
for d in /etc/dnsconfig/zones /opt/technitium/dns/zones; do
  [ -d "$d" ] || continue
  for f in "$d"/*.zone; do
    [ -f "$f" ] || continue
    timeout 3s awk '
      BEGIN { origin="" }
      /^[[:space:]]*[$]/ {
        if (toupper($1)=="$ORIGIN") { origin=$2; sub(/\.$/, "", origin) }
        next
      }
      /^[[:space:]]*[;#]/ { next }
      /^[[:space:]]*$/ { next }
      {
        name=$1; type=""; value=""
        for (i=2; i<=NF; i++) {
          t=toupper($i)
          if (t=="A" || t=="CNAME") { type=t; value=$(i+1); break }
        }
        if (type=="") next
        sub(/;.*$/, "", value)
        if (name=="@") { name=origin }
        else if (name !~ /\.$/) { if (origin=="") next; name=name "." origin }
        sub(/\.$/, "", name)
        if (type=="CNAME" && value !~ /\.$/ && origin != "") { value=value "." origin }
        sub(/\.$/, "", value)
        print "@@TECHNITIUM_ZONE|" name "|" type "|" value
      }
    ' "$f" 2>/dev/null | head -n 512
  done
done