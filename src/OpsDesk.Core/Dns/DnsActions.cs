using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

public enum DnsActionKind
{
    Validate,
    Reload,
    FlushCache
}

public enum DnsActionService
{
    Unbound,
    Dnsmasq,
    CoreDns,
    AdGuardHome,
    PiHole,
    Technitium,
    Caddy,
    Haproxy,
    Nginx,
    AcmeSh
}

/// <summary>A guarded, reviewable command plan. Nothing in this object has been executed.</summary>
public sealed record DnsActionPlan(
    DnsActionKind Action,
    DnsActionService Service,
    string Command,
    bool RequiresConfirmation,
    string Summary,
    IReadOnlyList<string> Steps,
    string? UnsupportedReason = null)
{
    public bool Supported => Command.Length > 0;
}

/// <summary>
/// Builds small, fixed DNS validation/reload/cache-flush plans. Callers must display the plan and
/// obtain explicit confirmation for mutating actions; no arbitrary shell text is accepted.
/// </summary>
public static class DnsActions
{
    private static readonly Dictionary<DnsActionService, string> Units = new()
    {
        [DnsActionService.Unbound] = "unbound.service",
        [DnsActionService.Dnsmasq] = "dnsmasq.service",
        [DnsActionService.CoreDns] = "coredns.service",
        [DnsActionService.AdGuardHome] = "AdGuardHome.service",
        [DnsActionService.PiHole] = "pihole-FTL.service",
        [DnsActionService.Technitium] = "technitium-dns-server.service",
        [DnsActionService.Caddy] = "caddy.service",
        [DnsActionService.Haproxy] = "haproxy.service",
        [DnsActionService.Nginx] = "nginx.service",
        [DnsActionService.AcmeSh] = "acme.sh.timer"
    };

    private static readonly Dictionary<DnsActionService, string> Configs = new()
    {
        [DnsActionService.Unbound] = "/etc/unbound/unbound.conf",
        [DnsActionService.Dnsmasq] = "/etc/dnsmasq.conf",
        [DnsActionService.CoreDns] = "/etc/coredns/Corefile",
        [DnsActionService.Caddy] = "/etc/caddy/Caddyfile",
        [DnsActionService.Haproxy] = "/etc/haproxy/haproxy.cfg",
        [DnsActionService.Nginx] = "/etc/nginx/nginx.conf"
    };

    public static DnsActionPlan Validate(
        DnsActionService service,
        string? container = null,
        DnsResolverRuntime runtime = DnsResolverRuntime.Native,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Plan(DnsActionKind.Validate, service, container, runtime, elevation: elevation);

    public static DnsActionPlan Reload(
        DnsActionService service,
        string? container = null,
        DnsResolverRuntime runtime = DnsResolverRuntime.Native,
        string? unit = null,
        string? configPath = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Plan(DnsActionKind.Reload, service, container, runtime, unit, configPath, elevation);

    public static DnsActionPlan FlushCache(
        DnsActionService service,
        string? container = null,
        DnsResolverRuntime runtime = DnsResolverRuntime.Native,
        string? unit = null,
        string? configPath = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Plan(DnsActionKind.FlushCache, service, container, runtime, unit, configPath, elevation);

    public static DnsActionPlan Plan(
        DnsActionKind action,
        DnsActionService service,
        string? container = null,
        DnsResolverRuntime runtime = DnsResolverRuntime.Native,
        string? unit = null,
        string? configPath = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (!Enum.IsDefined(action)) throw new ArgumentException("Unknown DNS action.", nameof(action));
        if (!Enum.IsDefined(service)) throw new ArgumentException("Unknown DNS action service.", nameof(service));
        if (!Enum.IsDefined(elevation)) throw new ArgumentException("Unknown privilege escalation mode.", nameof(elevation));

        string? safeContainer = null;
        if (container is not null)
        {
            safeContainer = DnsResolverTargets.ValidateContainer(container);
            if (runtime is not (DnsResolverRuntime.Docker or DnsResolverRuntime.Podman))
                throw new ArgumentException("Container actions require Docker or Podman.", nameof(runtime));
        }
        else if (runtime != DnsResolverRuntime.Native)
        {
            throw new ArgumentException("Docker or Podman runtime requires a container.", nameof(runtime));
        }

        _ = ResolveUnit(service, unit, safeContainer);
        _ = ResolveConfig(service, configPath);
        return Build(action, service, safeContainer, runtime, elevation);
    }

    /// <summary>Builds an action for a discovered resolver, ignoring its host-supplied unit and config path.</summary>
    public static DnsActionPlan ForResolver(
        DnsActionKind action,
        DnsResolverTarget target,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        DnsResolverTargets.Validate(target);
        DnsActionService service = target.Kind switch
        {
            DnsResolverKind.Unbound => DnsActionService.Unbound,
            DnsResolverKind.Dnsmasq => DnsActionService.Dnsmasq,
            DnsResolverKind.CoreDns => DnsActionService.CoreDns,
            DnsResolverKind.AdGuardHome => DnsActionService.AdGuardHome,
            DnsResolverKind.PiHole => DnsActionService.PiHole,
            DnsResolverKind.Technitium => DnsActionService.Technitium,
            _ => throw new ArgumentException("Unsupported resolver kind.", nameof(target))
        };
        string? container = target.Source == DnsResolverSourceKind.Container
            ? target.ContainerId ?? target.Name
            : null;
        return Plan(action, service, container, target.Runtime, elevation: elevation);
    }

    /// <summary>Builds validation/reload actions for cheap related services found by discovery.</summary>
    public static DnsActionPlan ForRelatedService(
        DnsActionKind action,
        DnsRelatedService related,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(related);
        DnsActionService service = related.Kind switch
        {
            DnsRelatedServiceKind.Caddy => DnsActionService.Caddy,
            DnsRelatedServiceKind.Haproxy => DnsActionService.Haproxy,
            DnsRelatedServiceKind.Nginx => DnsActionService.Nginx,
            DnsRelatedServiceKind.AcmeSh => DnsActionService.AcmeSh,
            _ => throw new ArgumentException("This related service has no guarded DNS action.", nameof(related))
        };
        return Plan(action, service, elevation: elevation);
    }

    public static string UnitFor(DnsActionService service)
    {
        if (!Enum.IsDefined(service)) throw new ArgumentException("Unknown DNS action service.", nameof(service));
        return Units[service];
    }

    public static string? ConfigPathFor(DnsActionService service)
    {
        if (!Enum.IsDefined(service)) throw new ArgumentException("Unknown DNS action service.", nameof(service));
        return Configs.TryGetValue(service, out string? path) ? path : null;
    }

    private static DnsActionPlan Build(
        DnsActionKind action,
        DnsActionService service,
        string? container,
        DnsResolverRuntime runtime,
        PrivilegeEscalationMode elevation)
    {
        return action switch
        {
            DnsActionKind.Validate => BuildValidate(service, container, runtime, elevation),
            DnsActionKind.Reload => BuildReload(service, container, runtime, elevation),
            DnsActionKind.FlushCache => BuildFlush(service, container, runtime, elevation),
            _ => Unsupported(action, service, "Unknown DNS action.")
        };
    }

    private static DnsActionPlan BuildValidate(DnsActionService service, string? container, DnsResolverRuntime runtime,
        PrivilegeEscalationMode elevation)
    {
        string? body = service switch
        {
            DnsActionService.Unbound => "unbound-checkconf /etc/unbound/unbound.conf\n",
            DnsActionService.Dnsmasq => "dnsmasq --test --conf-file=/etc/dnsmasq.conf\n",
            DnsActionService.Caddy => "caddy validate --config /etc/caddy/Caddyfile\n",
            DnsActionService.Haproxy => "haproxy -c -f /etc/haproxy/haproxy.cfg\n",
            DnsActionService.Nginx => "nginx -t -c /etc/nginx/nginx.conf\n",
            _ => null
        };
        if (body is null)
            return Unsupported(DnsActionKind.Validate, service, "This resolver has no read-only syntax-check command.");
        return Supported(DnsActionKind.Validate, service, container, runtime, body,
            "Validate " + Name(service) + " configuration (read-only).",
            ["Run the fixed syntax validation."],
            requiresConfirmation: false, elevation: elevation);
    }

    private static DnsActionPlan BuildReload(DnsActionService service, string? container, DnsResolverRuntime runtime,
        PrivilegeEscalationMode elevation)
    {
        if (container is not null)
        {
            string? containerBody = service switch
            {
                DnsActionService.Unbound => "set -e\nunbound-control reload\n",
                DnsActionService.Caddy => "set -e\ncaddy validate --config /etc/caddy/Caddyfile\ncaddy reload --config /etc/caddy/Caddyfile\n",
                DnsActionService.Nginx => "set -e\nnginx -t -c /etc/nginx/nginx.conf\nnginx -s reload\n",
                _ => null
            };
            if (containerBody is null)
                return Unsupported(DnsActionKind.Reload, service, "In-container reload is not supported for this resolver.");
            return Supported(DnsActionKind.Reload, service, container, runtime, containerBody,
                "Validate and reload " + Name(service) + " in its container.",
                ["Validate inside the container.", "Reload the process without touching host systemd."],
                requiresConfirmation: true, elevation: elevation);
        }

        string? body = service switch
        {
            DnsActionService.Unbound =>
                "set -e\nunbound-checkconf /etc/unbound/unbound.conf\nif command -v unbound-control >/dev/null 2>&1; then\n  unbound-control reload\nelse\n  systemctl reload unbound.service\nfi\n",
            DnsActionService.Dnsmasq =>
                "set -e\ndnsmasq --test --conf-file=/etc/dnsmasq.conf\nsystemctl reload dnsmasq.service\n",
            DnsActionService.CoreDns =>
                "set -e\nsystemctl restart coredns.service\n",
            DnsActionService.AdGuardHome =>
                "set -e\nsystemctl restart AdGuardHome.service\n",
            DnsActionService.PiHole =>
                "set -e\nif command -v pihole >/dev/null 2>&1; then\n  pihole restartdns\nelse\n  systemctl restart pihole-FTL.service\nfi\n",
            DnsActionService.Technitium =>
                "set -e\nsystemctl restart technitium-dns-server.service\n",
            DnsActionService.Caddy =>
                "set -e\ncaddy validate --config /etc/caddy/Caddyfile\nsystemctl reload caddy.service\n",
            DnsActionService.Haproxy =>
                "set -e\nhaproxy -c -f /etc/haproxy/haproxy.cfg\nsystemctl reload haproxy.service\n",
            DnsActionService.Nginx =>
                "set -e\nnginx -t -c /etc/nginx/nginx.conf\nsystemctl reload nginx.service\n",
            _ => null
        };
        if (body is null) return Unsupported(DnsActionKind.Reload, service, "No guarded reload command is available.");
        IReadOnlyList<string> steps = HasValidation(service)
            ? ["Validate configuration.", "Reload " + Name(service) + " through its service manager."]
            : ["Restart " + Name(service) + " through its service manager."];
        return Supported(DnsActionKind.Reload, service, container, runtime, body,
            "Validate (where supported) and reload " + Name(service) + ".",
            steps,
            requiresConfirmation: true, elevation: elevation);
    }

    private static DnsActionPlan BuildFlush(DnsActionService service, string? container, DnsResolverRuntime runtime,
        PrivilegeEscalationMode elevation)
    {
        string? body = service switch
        {
            DnsActionService.Unbound => "set -e\nunbound-control flush_zone .\n",
            DnsActionService.Dnsmasq when container is null =>
                "set -e\ndnsmasq --test --conf-file=/etc/dnsmasq.conf\nsystemctl reload dnsmasq.service\n",
            DnsActionService.AdGuardHome when container is null =>
                "set -e\nsystemctl restart AdGuardHome.service\n",
            DnsActionService.PiHole when container is null =>
                "set -e\nif command -v pihole >/dev/null 2>&1; then\n  pihole restartdns\nelse\n  systemctl restart pihole-FTL.service\nfi\n",
            _ => null
        };
        if (body is null)
            return Unsupported(DnsActionKind.FlushCache, service, "This resolver has no safe cache-flush command.");
        IReadOnlyList<string> steps = service == DnsActionService.Unbound
            ? ["Flush the Unbound recursive cache."]
            : ["Validate configuration.", "Reload or restart the resolver to clear its cache."];
        return Supported(DnsActionKind.FlushCache, service, container, runtime, body,
            "Flush " + Name(service) + " cache.",
            steps,
            requiresConfirmation: true, elevation: elevation);
    }

    private static bool HasValidation(DnsActionService service) => service is
        DnsActionService.Unbound or DnsActionService.Dnsmasq or DnsActionService.Caddy
        or DnsActionService.Haproxy or DnsActionService.Nginx;

    private static DnsActionPlan Supported(
        DnsActionKind action,
        DnsActionService service,
        string? container,
        DnsResolverRuntime runtime,
        string body,
        string summary,
        IReadOnlyList<string> steps,
        bool requiresConfirmation,
        PrivilegeEscalationMode elevation)
    {
        string command = DnsResolverText.Lf(body);
        if (container is not null)
        {
            string inner = $"{DnsResolverTargets.RuntimeName(runtime)} exec {DnsResolverText.Q(container)} sh -c {DnsResolverText.Q(command)} </dev/null";
            command = DnsResolverText.Lf(inner);
        }
        command = PrivilegeElevation.Wrap(command, elevation);
        return new DnsActionPlan(action, service, command, requiresConfirmation, summary, steps);
    }

    private static DnsActionPlan Unsupported(DnsActionKind action, DnsActionService service, string reason) =>
        new(action, service, "", false, "No command is available for " + Name(service) + ".", [], reason);

    private static string ResolveUnit(DnsActionService service, string? unit, string? container)
    {
        string canonical = Units[service];
        if (unit is null) return canonical;
        if (container is not null)
            throw new ArgumentException("Container actions do not accept a systemd unit.", nameof(unit));
        string safe = DnsResolverTargets.ValidateServiceUnit(unit);
        if (!string.Equals(safe, canonical, StringComparison.Ordinal))
            throw new ArgumentException("Service unit is not the canonical unit for this resolver.", nameof(unit));
        return safe;
    }

    private static string? ResolveConfig(DnsActionService service, string? configPath)
    {
        if (configPath is null) return ConfigPathFor(service);
        string safe = DnsResolverTargets.ValidateConfigPath(configPath);
        if (!Configs.TryGetValue(service, out string? canonical))
            throw new ArgumentException("This service does not accept a configuration path.", nameof(configPath));
        if (!string.Equals(safe, canonical, StringComparison.Ordinal))
            throw new ArgumentException("Configuration path is not the canonical path for this resolver.", nameof(configPath));
        return safe;
    }

    private static string Name(DnsActionService service) => service switch
    {
        DnsActionService.Unbound => "Unbound",
        DnsActionService.Dnsmasq => "dnsmasq",
        DnsActionService.CoreDns => "CoreDNS",
        DnsActionService.AdGuardHome => "AdGuard Home",
        DnsActionService.PiHole => "Pi-hole",
        DnsActionService.Technitium => "Technitium DNS Server",
        DnsActionService.Caddy => "Caddy",
        DnsActionService.Haproxy => "HAProxy",
        DnsActionService.Nginx => "nginx",
        DnsActionService.AcmeSh => "acme.sh",
        _ => "resolver"
    };
}
