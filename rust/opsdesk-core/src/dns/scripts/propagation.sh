if ! command -v dig >/dev/null 2>&1; then printf '@@DNS|ERROR|dig is not installed on this host\n'; exit 0; fi
ns_list=$(dig +short NS {{name}} 2>/dev/null | sed 's/\.$//')
if [ -z "$ns_list" ]; then printf '@@DNS|ERROR|No authoritative NS records found\n'; exit 0; fi
for ns in $ns_list; do
  ips=$(dig +short A "$ns" 2>/dev/null)
  if [ -z "$ips" ]; then printf '@@DNS|ERROR|Could not resolve NS %s\n' "$ns"; continue; fi
  for ip in $ips; do
    printf '@@DNS|NS|%s|%s\n' "$ns" "$ip"
    dig +short {{type}} {{name}} @"$ip" 2>/dev/null | sed "s/^/@@DNS|ANS|$ns|/"
    printf '@@DNS|END|%s\n' "$ns"
  done
done
case {{type}} in
  A|AAAA)
    if command -v getent >/dev/null 2>&1; then
      getent ahosts {{name}} 2>/dev/null | awk '{print $1}' | sort -u | sed 's/^/@@DNS|SYS|getent|/'
    fi
    if command -v resolvectl >/dev/null 2>&1; then
      resolvectl query {{name}} 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+' | sort -u | sed 's/^/@@DNS|SYS|resolvectl|/'
    fi
    ;;
esac
