emit() {
  k=$1; s=$2; r=$3; n=$4; e=$5; u=$6; c=$7; f=$8; v=$9
  clean() { printf '%s' "$1" | tr '\r\n|' '   ' | cut -c1-200; }
  printf '@@DNSTARGET|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$k" "$s" "$r" "$(clean "$n")" "$(clean "$e")" "$(clean "$u")" "$(clean "$c")" "$(clean "$f")" "$(clean "$v")"
}
related() {
  printf '@@DNSRELATED|%s|%s|%s|%s\n' "$1" "$(printf '%s' "$2" | tr '\r\n|' '   ' | cut -c1-160)" "$(printf '%s' "$3" | tr '\r\n|' '   ' | cut -c1-160)" "$4"
}
bounded() {
  if command -v timeout >/dev/null 2>&1; then timeout 5s "$@" </dev/null; else "$@" </dev/null; fi
}
active() {
  bounded systemctl is-active --quiet "$1" 2>/dev/null
}

if command -v systemctl >/dev/null 2>&1; then
  bounded systemctl list-units --all --type=service --no-legend --plain 2>/dev/null |
  head -n 4096 | awk '{print $1}' |
  while read -r unit; do
    case "$unit" in
      unbound.service|unbound@*.service)
        if active "$unit"; then emit unbound host native "$unit" "local:53" "$unit" "" "/etc/unbound/unbound.conf" "service"; fi;;
      dnsmasq.service)
        if active "$unit"; then emit dnsmasq host native "$unit" "local:53" "$unit" "" "/etc/dnsmasq.conf" "service"; fi;;
      coredns.service)
        if active "$unit"; then emit coredns host native "$unit" "local:53" "$unit" "" "/etc/coredns/Corefile" "service"; fi;;
      technitium-dns-server.service)
        if active "$unit"; then emit technitium host native "$unit" "local:53" "$unit" "" "/etc/dnsconfig/dns.config" "service"; fi;;
      AdGuardHome.service|adguardhome.service)
        if active "$unit"; then emit adguardhome host native "$unit" "local:53" "$unit" "" "/opt/AdGuardHome/AdGuardHome.yaml" "service"; fi;;
      pihole-FTL.service|pihole-ftl.service)
        if active "$unit"; then emit pihole host native "$unit" "local:53" "$unit" "" "/etc/pihole/custom.list" "service"; fi;;
      haproxy.service)
        if active "$unit"; then related haproxy "HAProxy" "$unit" "service"; fi;;
      caddy.service)
        if active "$unit"; then related caddy "Caddy" "$unit" "service"; fi;;
      nginx.service)
        if active "$unit"; then related nginx "nginx" "$unit" "service"; fi;;
      acme.sh.service|acme.sh.timer)
        if active "$unit"; then related acmesh "acme.sh" "$unit" "service"; fi;;
    esac
  done
fi

if [ -f /etc/unbound/unbound.conf ] || [ -d /etc/unbound/unbound.conf.d ]; then
  emit unbound host native unbound "local:53" "" "" "/etc/unbound/unbound.conf" "config"
fi
if [ -f /etc/dnsmasq.conf ]; then
  if bounded grep -Eq '^[[:space:]]*(server|address|host-record|cname|local|interface|listen-address)=' /etc/dnsmasq.conf 2>/dev/null; then
    emit dnsmasq host native dnsmasq "local:53" "" "" "/etc/dnsmasq.conf" "config"
  fi
fi
if [ -d /etc/dnsmasq.d ]; then
  if bounded grep -REqs '^[[:space:]]*(server|address|host-record|cname|local|interface|listen-address)=' /etc/dnsmasq.d 2>/dev/null; then
    emit dnsmasq host native dnsmasq "local:53" "" "" "/etc/dnsmasq.d" "config"
  fi
fi
if [ -f /etc/coredns/Corefile ]; then
  emit coredns host native coredns "local:53" "" "" "/etc/coredns/Corefile" "config"
fi
if [ -f /etc/dnsconfig/dns.config ] || [ -d /etc/dnsconfig/zones ]; then
  emit technitium host native technitium "local:53" "" "" "/etc/dnsconfig/dns.config" "config"
fi
if [ -f /opt/AdGuardHome/AdGuardHome.yaml ] || [ -f /etc/AdGuardHome.yaml ]; then
  emit adguardhome host native adguardhome "local:53" "" "" "/opt/AdGuardHome/AdGuardHome.yaml" "config"
fi
if [ -f /etc/pihole/custom.list ] || [ -f /etc/pihole/pihole.toml ] || [ -f /etc/pihole/setupVars.conf ]; then
  emit pihole host native pihole "local:53" "" "" "/etc/pihole/custom.list" "config"
fi

if command -v ss >/dev/null 2>&1; then
  bounded ss -H -lntp 2>/dev/null | head -n 512 |
  while read -r st rq sq local peer proc; do
    case "$local" in *:53) ;; *) continue;; esac
    addr=${local%:*}
    case "$addr" in
      127.0.0.1|0.0.0.0|'[::1]'|'[::]'|'*') ;;
      *) continue;;
    esac
    p=${proc#*\"}
    p=${p%%\"*}
    case "$p" in
      unbound)
        emit unbound host native unbound "local:53" "" "" "" "listener";;
      dnsmasq)
        pid=$(printf '%s' "$proc" | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p')
        cmdline=''
        if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ]; then
          cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
        fi
        case "$cmdline" in
          '') ;;
          *NetworkManager*|*systemd-resolved*|*'/run/NetworkManager/'*) ;;
          *) emit dnsmasq host native dnsmasq "local:53" "" "" "" "listener";;
        esac;;
      coredns|CoreDNS)
        emit coredns host native coredns "local:53" "" "" "" "listener";;
      AdGuardHome)
        emit adguardhome host native adguardhome "local:53" "" "" "" "listener";;
      pihole-FTL|pihole-ftl)
        emit pihole host native pihole "local:53" "" "" "" "listener";;
    esac
  done
fi

if command -v docker >/dev/null 2>&1; then
  bounded docker ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
  awk -F'|' '
    function kind_of(image, name, low, base, n, parts, i) {
      low=tolower(image); base=low; sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
      if (base=="unbound") return "unbound"
      if (base=="dnsmasq") return "dnsmasq"
      if (base=="coredns") return "coredns"
      if (low ~ /technitium/ || base=="dns-server") return "technitium"
      if (low ~ /adguard/ || base=="adguardhome") return "adguardhome"
      if (low ~ /pihole/) return "pihole"
      n=split(tolower(name), parts, /[^a-z0-9]+/)
      for (i=1; i<=n; i++) {
        if (parts[i]=="unbound") return "unbound"
        if (parts[i]=="dnsmasq") return "dnsmasq"
        if (parts[i]=="coredns") return "coredns"
        if (parts[i]=="technitium") return "technitium"
        if (parts[i]=="adguard" || parts[i]=="adguardhome") return "adguardhome"
        if (parts[i]=="pihole") return "pihole"
      }
      return ""
    }
    { k=kind_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
  ' |
  while IFS='|' read -r kind cid cname image; do
    [ -n "$cid$cname" ] || continue
    emit "$kind" container docker "$cname" "" "" "$cid" "" "container"
  done
fi

if command -v podman >/dev/null 2>&1; then
  bounded podman ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
  awk -F'|' '
    function kind_of(image, name, low, base, n, parts, i) {
      low=tolower(image); base=low; sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
      if (base=="unbound") return "unbound"
      if (base=="dnsmasq") return "dnsmasq"
      if (base=="coredns") return "coredns"
      if (low ~ /technitium/ || base=="dns-server") return "technitium"
      if (low ~ /adguard/ || base=="adguardhome") return "adguardhome"
      if (low ~ /pihole/) return "pihole"
      n=split(tolower(name), parts, /[^a-z0-9]+/)
      for (i=1; i<=n; i++) {
        if (parts[i]=="unbound") return "unbound"
        if (parts[i]=="dnsmasq") return "dnsmasq"
        if (parts[i]=="coredns") return "coredns"
        if (parts[i]=="technitium") return "technitium"
        if (parts[i]=="adguard" || parts[i]=="adguardhome") return "adguardhome"
        if (parts[i]=="pihole") return "pihole"
      }
      return ""
    }
    { k=kind_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
  ' |
  while IFS='|' read -r kind cid cname image; do
    [ -n "$cid$cname" ] || continue
    emit "$kind" container podman "$cname" "" "" "$cid" "" "container"
  done
fi

if command -v acme.sh >/dev/null 2>&1; then
  related acmesh "acme.sh" "" "command"
fi