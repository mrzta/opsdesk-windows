using System.Text.Json.Nodes;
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
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Call("action", new()
        {
            ["action"] = action.ToString(),
            ["service"] = service.ToString(),
            ["container"] = container,
            ["runtime"] = runtime.ToString(),
            ["unit"] = unit,
            ["configPath"] = configPath,
            ["elevation"] = (int)elevation
        });

    /// <summary>Builds an action for a discovered resolver, ignoring its host-supplied unit and config path.</summary>
    public static DnsActionPlan ForResolver(
        DnsActionKind action,
        DnsResolverTarget target,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        return Call("actionForResolver", new()
        {
            ["action"] = action.ToString(),
            ["target"] = DnsResolverTargets.Node(target),
            ["elevation"] = (int)elevation
        });
    }

    private static DnsActionPlan Call(string operation, JsonObject args) =>
        DnsCore.Call(operation, args, DnsCoreJson.Default.DnsActionPlan)!;
}
