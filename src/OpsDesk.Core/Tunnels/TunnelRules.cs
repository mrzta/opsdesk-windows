using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Tunnels;

/// <summary>Pure, testable rules for tunnel validation, backoff, URLs and conflict detection.</summary>
public static class TunnelRules
{
    public const int MaxConsecutiveFailures = 20;

    private static readonly TimeSpan[] BackoffSteps =
    [
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(4),
        TimeSpan.FromSeconds(8),
        TimeSpan.FromSeconds(15),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(60)
    ];

    private static bool TryNative(Func<bool> native, bool fallback)
    {
        try { return native(); }
        catch (DllNotFoundException) { return fallback; }
        catch (EntryPointNotFoundException) { return fallback; }
    }

    /// <summary>Delay before retry number <paramref name="failedAttempts"/> (1-based count of failures so far); capped at 60s.</summary>
    public static TimeSpan BackoffDelay(int failedAttempts)
    {
        try { return RustCore.TunnelBackoff(failedAttempts); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        int idx = Math.Clamp(failedAttempts - 1, 0, BackoffSteps.Length - 1);
        return BackoffSteps[idx];
    }

    public static bool ShouldGiveUp(int failedAttempts)
    {
        try { return RustCore.TunnelShouldGiveUp(failedAttempts); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        return failedAttempts >= MaxConsecutiveFailures;
    }

    public static bool IsValidPort(int port, bool allowZero = false) =>
        TryNative(() => RustCore.TunnelIsValidPort(port, allowZero),
            port >= (allowZero ? 0 : 1) && port <= 65535);

    /// <summary>Host names / IP literals only: no whitespace, quotes, shell or URL metacharacters.</summary>
    public static bool IsValidHostToken(string? value, bool allowWildcard = false)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string v = value.Trim();
        try { return RustCore.TunnelIsValidHost(v, allowWildcard); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        if (v.Length > 253) return false;
        if (allowWildcard && v == "*") return true;
        foreach (char c in v)
        {
            bool ok = char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or ':' or '[' or ']';
            if (!ok) return false;
        }
        return true;
    }

    public static string NormalizeBind(string? bind)
    {
        try { return RustCore.TunnelNormalizeBind(bind); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        string b = string.IsNullOrWhiteSpace(bind) ? "127.0.0.1" : bind.Trim();
        if (b.StartsWith('[') && b.EndsWith(']') && b.Length > 2) b = b[1..^1];
        if (b.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return "127.0.0.1";
        if (b == "*") return "0.0.0.0";
        return b.ToLowerInvariant();
    }

    public static bool IsWildcardBind(string? bind) => NormalizeBind(bind) is "0.0.0.0" or "::";

    public static bool IsLoopbackBind(string? bind)
    {
        string b = NormalizeBind(bind);
        try { return RustCore.TunnelIsLoopback(b); }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        return IPAddress.TryParse(b, out IPAddress? ip) && IPAddress.IsLoopback(ip);
    }

    /// <summary>Warning text when the bind address is reachable beyond loopback; null when safe.</summary>
    public static string? BindWarning(TunnelConfig cfg)
    {
        try
        {
            string? warning = RustCore.TunnelBindWarning((int)cfg.Direction, cfg.BindAddress ?? string.Empty, cfg.NonLoopbackAcknowledged);
            return warning;
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        if (IsLoopbackBind(cfg.BindAddress)) return null;
        string bind = NormalizeBind(cfg.BindAddress);
        return cfg.Direction == TunnelDirection.Remote
            ? $"Binding the remote listener to {bind} may expose this forward to other machines on the server's network (requires GatewayPorts on the server)."
            : $"Binding to {bind} exposes this forward to other machines on your network. Anyone who can reach this PC could use it.";
    }

    public static string? Validate(TunnelConfig cfg)
    {
        try
        {
            return RustCore.TunnelValidate(
                cfg.Name, cfg.HostId, (int)cfg.Direction, cfg.BindAddress,
                cfg.LocalPort, cfg.RemoteHost, cfg.RemotePort,
                cfg.LaunchUrlScheme, cfg.LaunchPath);
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        if (string.IsNullOrWhiteSpace(cfg.Name))
            return "Tunnel name is required.";
        if (cfg.HostId == Guid.Empty)
            return "Select a target host for this tunnel.";

        string bindRaw = string.IsNullOrWhiteSpace(cfg.BindAddress) ? "127.0.0.1" : cfg.BindAddress;
        if (!IsValidHostToken(bindRaw, allowWildcard: true))
            return "Bind address must be an IP address or host name (no spaces or special characters).";

        if (cfg.Direction == TunnelDirection.Dynamic)
        {
            if (!IsValidPort(cfg.LocalPort, allowZero: true))
                return "SOCKS5 port must be between 0 (auto) and 65535.";
        }
        else
        {
            string remoteRaw = string.IsNullOrWhiteSpace(cfg.RemoteHost) ? "127.0.0.1" : cfg.RemoteHost;
            if (!IsValidHostToken(remoteRaw))
                return "Target host must be an IP address or host name (no spaces or special characters).";

            if (!IsValidPort(cfg.RemotePort))
                return "Remote port must be between 1 and 65535.";

            if (cfg.Direction == TunnelDirection.Local)
            {
                if (!IsValidPort(cfg.LocalPort, allowZero: true))
                    return "Local port must be between 0 (auto) and 65535.";
            }
            else if (!IsValidPort(cfg.LocalPort))
            {
                return "Destination port must be between 1 and 65535.";
            }
        }

        string scheme = (cfg.LaunchUrlScheme ?? string.Empty).Trim().ToLowerInvariant();
        if (scheme is not ("" or "http" or "https"))
            return "Launch URL scheme must be empty, http, or https.";

        if ((cfg.LaunchPath ?? string.Empty).Any(char.IsControl))
            return "Launch path contains invalid characters.";

        return null;
    }

    /// <summary>Non-loopback binds must be explicitly acknowledged before a tunnel may start.</summary>
    public static string? CheckBindAcknowledged(TunnelConfig cfg) =>
        BindWarning(cfg) is not null && !cfg.NonLoopbackAcknowledged
            ? "This tunnel binds beyond loopback. Edit it and confirm the exposure warning before starting."
            : null;

    public static string? BuildBrowserUrl(TunnelConfig cfg, int boundPort)
    {
        try
        {
            return RustCore.TunnelBuildBrowserUrl(
                (int)cfg.Direction, cfg.BindAddress, boundPort, cfg.LaunchUrlScheme, cfg.LaunchPath);
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        if (cfg.Direction != TunnelDirection.Local || boundPort <= 0)
            return null;

        string scheme = (cfg.LaunchUrlScheme ?? string.Empty).Trim().ToLowerInvariant();
        if (scheme is not ("http" or "https"))
            return null;

        string bind = NormalizeBind(cfg.BindAddress);
        string hostForUrl = bind is "0.0.0.0" or "::" ? "127.0.0.1" : bind;
        if (hostForUrl.Contains(':'))
            hostForUrl = $"[{hostForUrl}]";

        string path = string.IsNullOrWhiteSpace(cfg.LaunchPath) ? "/" : cfg.LaunchPath.Trim();
        if (!path.StartsWith('/')) path = "/" + path;

        return $"{scheme}://{hostForUrl}:{boundPort}{path}";
    }

    public static string? BuildSocksProxyUrl(TunnelConfig cfg, int boundPort)
    {
        try
        {
            return RustCore.TunnelBuildSocksUrl((int)cfg.Direction, cfg.BindAddress, boundPort);
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        if (cfg.Direction != TunnelDirection.Dynamic || boundPort <= 0)
            return null;
        string bind = NormalizeBind(cfg.BindAddress);
        string host = bind is "0.0.0.0" or "::" ? "127.0.0.1" : bind;
        if (host.Contains(':')) host = $"[{host}]";
        return $"socks5://{host}:{boundPort}";
    }

    private static bool BindsOverlap(string? a, string? b)
    {
        string na = NormalizeBind(a), nb = NormalizeBind(b);
        return na == nb || IsWildcardBind(na) || IsWildcardBind(nb);
    }

    /// <summary>Finds another tunnel that would listen on the same port/address. Local/SOCKS listeners share this PC; remote listeners are per host.</summary>
    public static TunnelConfig? FindConflict(TunnelConfig candidate, IEnumerable<TunnelConfig> others)
    {
        TunnelConfig[] othersArray = others as TunnelConfig[] ?? others.ToArray();
        try
        {
            string candidateJson = JsonSerializer.Serialize(candidate, TunnelJsonContext.Default.TunnelConfig);
            string othersJson = JsonSerializer.Serialize(othersArray, TunnelJsonContext.Default.TunnelConfigArray);
            string conflict = RustCore.TunnelFindConflict(candidateJson, othersJson);
            if (!string.IsNullOrEmpty(conflict))
            {
                if (Guid.TryParse(conflict, out Guid conflictId))
                    return othersArray.FirstOrDefault(t => t.Id == conflictId);
                return othersArray.FirstOrDefault(t => t.Name.Equals(conflict, StringComparison.OrdinalIgnoreCase));
            }
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        foreach (TunnelConfig other in othersArray)
        {
            if (other.Id == candidate.Id) continue;

            bool candLocal = candidate.Direction != TunnelDirection.Remote;
            bool otherLocal = other.Direction != TunnelDirection.Remote;
            if (candLocal != otherLocal) continue;

            int candPort = candLocal ? candidate.LocalPort : candidate.RemotePort;
            int otherPort = otherLocal ? other.LocalPort : other.RemotePort;
            if (candPort <= 0 || candPort != otherPort) continue;
            if (!candLocal && candidate.HostId != other.HostId) continue;
            if (!BindsOverlap(candidate.BindAddress, other.BindAddress)) continue;

            return other;
        }
        return null;
    }

    public static string ConflictMessage(TunnelConfig candidate, TunnelConfig conflict)
    {
        int port = candidate.Direction == TunnelDirection.Remote ? candidate.RemotePort : candidate.LocalPort;
        return $"Port {port} is already used by tunnel '{conflict.Name}'. Pick a different port or use 0 for automatic.";
    }

    /// <summary>True when nothing on this PC is listening on the endpoint (port 0 is always free).</summary>
    public static bool IsLocalPortFree(string? bind, int port)
    {
        if (port <= 0) return true;
        try
        {
            string b = NormalizeBind(bind);
            IPAddress ip = IPAddress.TryParse(b, out IPAddress? parsed) ? parsed : IPAddress.Loopback;
            var listener = new TcpListener(ip, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}
