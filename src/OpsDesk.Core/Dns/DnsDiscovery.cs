using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>
/// Bounded, read-only discovery of local DNS resolvers and cheap related services.
/// </summary>
/// <remarks>
/// The script emits <c>@@DNSTARGET|kind|source|runtime|name|endpoint|service|container|config|evidence</c>
/// and <c>@@DNSRELATED|kind|name|unit|evidence</c>. IDs are derived here from stable source metadata;
/// a host-supplied id is never trusted.
/// </remarks>
public static class DnsDiscovery
{
    private const string Script = """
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
        """;

    public static string Command(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(DnsResolverText.Lf(Script), elevation);

    public static DnsDiscoveryResult Parse(string? output)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(output)) return DnsDiscoveryResult.Empty;
            string text = output.Length <= DnsResolverText.MaxOutputChars ? output : output[..DnsResolverText.MaxOutputChars];
            var targets = new Dictionary<string, TargetGroup>(StringComparer.OrdinalIgnoreCase);
            var related = new Dictionary<string, RelatedGroup>(StringComparer.OrdinalIgnoreCase);

            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim('\r', ' ', '\t');
                if (line.StartsWith("@@DNSTARGET|", StringComparison.Ordinal))
                {
                    TargetRow? row = ParseTargetRow(line);
                    if (row is null) continue;
                    string key = row.Source == DnsResolverSourceKind.Container
                        ? $"{row.Kind}|container|{row.Runtime}|{row.Name.ToLowerInvariant()}"
                        : $"{row.Kind}|host";
                    if (targets.TryGetValue(key, out TargetGroup? group)) group.Add(row);
                    else targets[key] = new TargetGroup(row);
                }
                else if (line.StartsWith("@@DNSRELATED|", StringComparison.Ordinal))
                {
                    RelatedRow? row = ParseRelatedRow(line);
                    if (row is null) continue;
                    string key = $"{row.Kind}|{row.Name}".ToLowerInvariant();
                    if (!related.ContainsKey(key)) related[key] = new RelatedGroup(row);
                }
            }

            var finalTargets = new List<DnsResolverTarget>();
            foreach (TargetGroup group in targets.Values)
            {
                DnsResolverTarget? target = group.Build();
                if (target is not null) finalTargets.Add(target);
            }
            var finalRelated = related.Values.Select(g => g.Build()).Where(r => r is not null).Cast<DnsRelatedService>().ToList();

            return new DnsDiscoveryResult(
                finalTargets.OrderBy(t => t.Kind).ThenBy(t => t.Source).ThenBy(t => t.Runtime)
                    .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ThenBy(t => t.Id, StringComparer.Ordinal)
                    .ToArray(),
                finalRelated.OrderBy(r => r.Kind).ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(r => r.Id, StringComparer.Ordinal).ToArray());
        }
        catch
        {
            return DnsDiscoveryResult.Empty;
        }
    }

    private static TargetRow? ParseTargetRow(string line)
    {
        string[] fields = line.Split('|');
        if (fields.Length < 10) return null;
        DnsResolverKind? kind = ParseKind(fields[1]);
        DnsResolverSourceKind? source = ParseSource(fields[2]);
        DnsResolverRuntime? runtime = ParseRuntime(fields[3]);
        string name = DnsResolverText.Redact(DnsResolverText.Truncate(fields[4], 160));
        string? endpoint = SafeEndpoint(fields[5]);
        string? service = SafeUnit(fields[6]);
        string? container = SafeContainer(fields[7]);
        string? config = SafeConfig(fields[8]);
        DnsResolverEvidence evidence = ParseEvidence(fields[9]);
        if (kind is null || source is null || runtime is null || evidence == DnsResolverEvidence.Unknown) return null;
        if (fields[5].Trim().Length > 0 && endpoint is null) return null;
        if (fields[6].Trim().Length > 0 && service is null) return null;
        if (fields[7].Trim().Length > 0 && container is null) return null;
        if (fields[8].Trim().Length > 0 && config is null) return null;

        if (source == DnsResolverSourceKind.Container)
        {
            if (runtime is not (DnsResolverRuntime.Docker or DnsResolverRuntime.Podman)) return null;
            if (container is null && fields[7].Trim().Length == 0) container = SafeContainer(name);
            if (container is null || SafeContainer(name) is null) return null;
            if (evidence != DnsResolverEvidence.Container) return null;
            return new TargetRow(kind.Value, source.Value, runtime.Value, name, null, null, container, null, evidence);
        }

        if (runtime != DnsResolverRuntime.Native || container is not null) return null;
        if (kind == DnsResolverKind.Dnsmasq)
        {
            if (name.Length > 0 && IsDnsmasqDecoy(name)) return null;
            if (evidence == DnsResolverEvidence.Listener && IsResolverStubEndpoint(endpoint)) return null;
        }
        return new TargetRow(kind.Value, source.Value, runtime.Value, name, endpoint, service, null, config, evidence);
    }

    private static RelatedRow? ParseRelatedRow(string line)
    {
        string[] fields = line.Split('|');
        if (fields.Length < 5) return null;
        DnsRelatedServiceKind? kind = ParseRelatedKind(fields[1]);
        if (kind is null) return null;
        string name = DnsResolverText.Redact(DnsResolverText.Truncate(fields[2], 160));
        if (name.Length == 0) name = RelatedName(kind.Value);
        string? unit = SafeRelatedUnit(fields[3]);
        if (fields[3].Trim().Length > 0 && unit is null) return null;
        return new RelatedRow(kind.Value, name, unit, DnsResolverText.Redact(DnsResolverText.Truncate(fields[4], 40)));
    }

    private static DnsResolverKind? ParseKind(string value) => value.Trim().ToLowerInvariant() switch
    {
        "unbound" => DnsResolverKind.Unbound,
        "dnsmasq" => DnsResolverKind.Dnsmasq,
        "coredns" => DnsResolverKind.CoreDns,
        "technitium" => DnsResolverKind.Technitium,
        "adguardhome" or "adguard" => DnsResolverKind.AdGuardHome,
        "pihole" or "pi-hole" => DnsResolverKind.PiHole,
        _ => null
    };

    private static DnsRelatedServiceKind? ParseRelatedKind(string value) => value.Trim().ToLowerInvariant() switch
    {
        "haproxy" => DnsRelatedServiceKind.Haproxy,
        "acmesh" or "acme.sh" => DnsRelatedServiceKind.AcmeSh,
        "caddy" => DnsRelatedServiceKind.Caddy,
        "nginx" => DnsRelatedServiceKind.Nginx,
        _ => null
    };

    private static DnsResolverSourceKind? ParseSource(string value) => value.Trim().ToLowerInvariant() switch
    {
        "host" => DnsResolverSourceKind.Host,
        "container" => DnsResolverSourceKind.Container,
        _ => null
    };

    private static DnsResolverRuntime? ParseRuntime(string value) => value.Trim().ToLowerInvariant() switch
    {
        "native" => DnsResolverRuntime.Native,
        "docker" => DnsResolverRuntime.Docker,
        "podman" => DnsResolverRuntime.Podman,
        _ => null
    };

    private static DnsResolverEvidence ParseEvidence(string value) => value.Trim().ToLowerInvariant() switch
    {
        "service" => DnsResolverEvidence.Service,
        "config" => DnsResolverEvidence.Config,
        "listener" => DnsResolverEvidence.Listener,
        "container" => DnsResolverEvidence.Container,
        _ => DnsResolverEvidence.Unknown
    };

    private static string? SafeUnit(string? value)
    {
        try
        {
            return string.IsNullOrWhiteSpace(value) ? null : DnsResolverTargets.ValidateServiceUnit(value);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string? SafeRelatedUnit(string? value)
    {
        string unit = (value ?? "").Trim();
        if (unit.Length is < 3 or > 128 || unit[0] == '-'
            || (!unit.EndsWith(".service", StringComparison.Ordinal) && !unit.EndsWith(".timer", StringComparison.Ordinal)))
            return null;
        return unit.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '@' or '-') ? unit : null;
    }

    private static string? SafeContainer(string? value)
    {
        try
        {
            return string.IsNullOrWhiteSpace(value) ? null : DnsResolverTargets.ValidateContainer(value);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string? SafeConfig(string? value)
    {
        try
        {
            return string.IsNullOrWhiteSpace(value) ? null : DnsResolverTargets.ValidateConfigPath(value);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string? SafeEndpoint(string? value)
    {
        try
        {
            return string.IsNullOrWhiteSpace(value) ? null : DnsResolverTargets.ValidateEndpoint(value);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static bool IsDnsmasqDecoy(string name)
    {
        string lower = name.ToLowerInvariant();
        return lower.Contains("networkmanager", StringComparison.Ordinal)
            || lower.Contains("systemd-resolve", StringComparison.Ordinal)
            || lower.Contains("systemd-resolved", StringComparison.Ordinal);
    }

    private static bool IsResolverStubEndpoint(string? endpoint)
    {
        if (string.IsNullOrEmpty(endpoint)) return false;
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0) return false;
        string host = endpoint[..colon].Trim('[', ']');
        return host is "127.0.0.53" or "127.0.0.54";
    }

    private static string RelatedName(DnsRelatedServiceKind kind) => kind switch
    {
        DnsRelatedServiceKind.Haproxy => "HAProxy",
        DnsRelatedServiceKind.AcmeSh => "acme.sh",
        DnsRelatedServiceKind.Caddy => "Caddy",
        DnsRelatedServiceKind.Nginx => "nginx",
        _ => ""
    };

    private sealed class TargetGroup
    {
        private DnsResolverKind _kind;
        private DnsResolverSourceKind _source;
        private DnsResolverRuntime _runtime;
        private string _name = "";
        private string? _endpoint;
        private string? _service;
        private string? _container;
        private string? _config;
        private readonly HashSet<DnsResolverEvidence> _evidence = [];

        internal TargetGroup(TargetRow row)
        {
            _kind = row.Kind;
            _source = row.Source;
            _runtime = row.Runtime;
            Add(row);
        }

        internal void Add(TargetRow row)
        {
            if (row.Name.Length > 0 && _name.Length == 0) _name = row.Name;
            _endpoint ??= row.Endpoint;
            _service ??= row.ServiceUnit;
            _container ??= row.Container;
            _config ??= row.ConfigPath;
            _evidence.Add(row.Evidence);
        }

        internal DnsResolverTarget? Build()
        {
            if (_source == DnsResolverSourceKind.Container)
            {
                if (_container is null || _name.Length == 0 || !_evidence.Contains(DnsResolverEvidence.Container)) return null;
                string discriminator = $"{_runtime}|{_name.ToLowerInvariant()}";
                return new DnsResolverTarget(
                    DnsResolverIds.TargetId(_kind, _source, discriminator), _kind, _name, _source, _runtime,
                    ContainerId: _container, Endpoint: _endpoint);
            }

            if (!_evidence.Contains(DnsResolverEvidence.Service)
                && !_evidence.Contains(DnsResolverEvidence.Config)
                && !_evidence.Contains(DnsResolverEvidence.Listener)) return null;

            if (_kind == DnsResolverKind.Dnsmasq)
            {
                bool service = _evidence.Contains(DnsResolverEvidence.Service);
                bool listener = _evidence.Contains(DnsResolverEvidence.Listener);
                bool config = _evidence.Contains(DnsResolverEvidence.Config);
                if (!service && !(listener && config))
                    return null;
                if (_config is not null && DnsResolverTargets.IsNetworkManagerPath(_config)) return null;
                if (IsDnsmasqDecoy(_name)) return null;
            }

            string displayName = _service ?? (_name.Length > 0 ? _name : DnsResolverIds.KindSlug(_kind));
            string hostKey = $"{_kind}|host";
            return new DnsResolverTarget(
                DnsResolverIds.TargetId(_kind, _source, hostKey), _kind, displayName, _source, _runtime,
                ServiceUnit: _service, Endpoint: _endpoint ?? "local:53", ConfigPath: _config);
        }
    }

    private sealed class RelatedGroup
    {
        private readonly DnsRelatedServiceKind _kind;
        private readonly string _name;
        private readonly string? _unit;
        private string _evidence;

        internal RelatedGroup(RelatedRow row)
        {
            _kind = row.Kind;
            _name = row.Name;
            _unit = row.ServiceUnit;
            _evidence = row.Evidence;
        }

        internal DnsRelatedService? Build()
        {
            if (_name.Length == 0) return null;
            return new DnsRelatedService(
                DnsResolverIds.RelatedId(_kind, _name.ToLowerInvariant()), _kind, _name, _unit, _evidence);
        }
    }

    private enum DnsResolverEvidence
    {
        Unknown,
        Service,
        Config,
        Listener,
        Container
    }

    private sealed record TargetRow(
        DnsResolverKind Kind,
        DnsResolverSourceKind Source,
        DnsResolverRuntime Runtime,
        string Name,
        string? Endpoint,
        string? ServiceUnit,
        string? Container,
        string? ConfigPath,
        DnsResolverEvidence Evidence);

    private sealed record RelatedRow(DnsRelatedServiceKind Kind, string Name, string? ServiceUnit, string Evidence);
}
