printf '@@DNSCON|META|{{runtimeName}}|{{container}}|{{name}}|{{type}}\n'
for required in timeout awk head sed; do
  if ! command -v "$required" >/dev/null 2>&1; then
    printf '@@DNSCON|ERROR|%s was not found; probe was not run\n' "$required"
    printf '@@DNSCON|STATUS|incomplete|\n'
    exit 0
  fi
done

if [ ! -e /etc/resolv.conf ]; then
  printf '@@DNSCON|TOOL|resolv|missing|/etc/resolv.conf was not found\n'
elif [ ! -r /etc/resolv.conf ]; then
  printf '@@DNSCON|TOOL|resolv|permission|/etc/resolv.conf is not readable\n'
else
  resolv=$(timeout 3s awk '
    {
      if (emitted >= 64) exit
      sub(/[[:space:]]*[#;].*$/, "", $0)
      sub(/^[[:space:]]+/, "", $0)
      sub(/[[:space:]]+$/, "", $0)
      if ($0 == "") next
      count=split($0, part, /[[:space:]]+/)
      key=tolower(part[1])
      if (key != "nameserver" && key != "search" && key != "options") next
      value=""
      for (i=2; i<=count && i<=34; i++) {
        item=substr(part[i], 1, 160)
        if (item ~ /[|[:cntrl:]]/) continue
        if (key == "nameserver" && item !~ /^[0-9A-Fa-f:.%_-]+$/) continue
        if (key == "search" && item !~ /^[A-Za-z0-9_.-]+$/) continue
        if (key == "options") {
          if (item !~ /^[A-Za-z0-9_:-]+$/) continue
          split(item, optionPart, ":")
          optionName=tolower(optionPart[1])
          if (optionName == "password" || optionName == "passwd" || optionName == "token" || optionName == "secret" || optionName == "authorization" || optionName ~ /^api[_-]?key$/) continue
        }
        value=value (value == "" ? "" : " ") item
      }
      if (value != "") {
        printf "@@DNSCON|RESOLVCONF|%s|%s\n", key, value
        emitted++
      }
    }
  ' /etc/resolv.conf </dev/null 2>/dev/null)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    printf '@@DNSCON|TOOL|resolv|ok|\n'
    printf '%s\n' "$resolv" | head -n 64
  elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    printf '@@DNSCON|TOOL|resolv|timedout|resolv.conf projection timed out\n'
  elif [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
    printf '@@DNSCON|TOOL|resolv|missing|resolv.conf projection is unavailable\n'
  else
    printf '@@DNSCON|TOOL|resolv|failed|resolv.conf projection failed\n'
  fi
fi

query_tool() {
  tool=$1
  tag=$2
  shift 2
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf '@@DNSCON|TOOL|%s|missing|%s was not found\n' "$tool" "$tool"
    return
  fi
  result=$(timeout 6s "$@" </dev/null 2>&1)
  rc=$?
  case "$rc" in
    0) printf '@@DNSCON|TOOL|%s|ok|\n' "$tool" ;;
    124|137) printf '@@DNSCON|TOOL|%s|timedout|%s timed out\n' "$tool" "$tool" ;;
    126|127) printf '@@DNSCON|TOOL|%s|missing|%s is unavailable\n' "$tool" "$tool" ;;
    *) printf '@@DNSCON|TOOL|%s|failed|%s exited with status %s\n' "$tool" "$tool" "$rc" ;;
  esac
  printf '%s\n' "$result" | head -n 64 | sed "s/^/@@DNSCON|$tag|/"
}

query_tool getent GETENT getent ahosts {{quotedName}}
query_tool resolvectl RESOLVECTL resolvectl query {{quotedName}}
printf '@@DNSCON|STATUS|done|\n'