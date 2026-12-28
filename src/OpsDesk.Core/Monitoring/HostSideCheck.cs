using System.Globalization;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Monitoring;

/// <summary>
/// The "also check from host" half of a dual-vantage monitor: a read-only shell snippet run over SSH on the linked host,
/// with a fallback chain per type, printing one tagged line that <see cref="Parse"/> reads.
/// HTTP: curl → wget --spider. TCP: nc -z → bash /dev/tcp. DNS: dig +short → getent hosts.
/// </summary>
public static partial class HostSideCheck
{
    public const string Tag = "@@HC";

    /// <summary>The human-readable command shown in the config summary and tooltips (the primary tool of the chain).</summary>
    public static string Describe(MonitorDefinition d)
    {
        int t = Timeout(d);
        return d.Kind switch
        {
            MonitorKind.Http or MonitorKind.Keyword => $"curl -sS -o /dev/null -w '%{{http_code}} %{{time_total}}' --max-time {t} {MonitorDefinition.SafeTarget(d.Target)}  (fallback: wget --spider)",
            MonitorKind.Tcp => $"nc -z -w {t} 127.0.0.1 {d.Port}  (fallback: bash /dev/tcp)",
            MonitorKind.Dns => $"dig +short {d.Target}  (fallback: getent hosts)",
            _ => "No host-side check for this type"
        };
    }

    private static int Timeout(MonitorDefinition d) => Math.Clamp(d.TimeoutSeconds, 1, 60);

    /// <summary>Shell script for the host, or null when the type has no host-side equivalent or the target is unsafe.</summary>
    public static string? Command(MonitorDefinition d)
    {
        int t = Timeout(d);
        switch (d.Kind)
        {
            case MonitorKind.Http or MonitorKind.Keyword:
                if (!Uri.TryCreate(d.Target, UriKind.Absolute, out Uri? u) || u.Scheme is not ("http" or "https")) return null;
                return NativeInterop.RustCore.HostSideCommand((int)d.Kind,u.AbsoluteUri,d.Port,t,d.FollowRedirects,d.Method.Equals("HEAD",StringComparison.OrdinalIgnoreCase));
            case MonitorKind.Tcp:
                if (d.Port is < 1 or > 65535) return null;
                return NativeInterop.RustCore.HostSideCommand((int)d.Kind,d.Target,d.Port,t,d.FollowRedirects,false);
            case MonitorKind.Dns:
                if (!SafeName().IsMatch(d.Target)) return null;
                return NativeInterop.RustCore.HostSideCommand((int)d.Kind,d.Target,d.Port,t,d.FollowRedirects,false);
            default:
                return null;
        }
    }

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9._-]{0,252})$")]
    private static partial Regex SafeName();

    [GeneratedRegex(@"(\w+)=(.*?)(?=\s\w+=|$)")]
    private static partial Regex Pair();

    /// <summary>Reads the tagged line. A missing line (SSH failed) yields a skipped result: host unreachable, not service down.</summary>
    public static CheckResult Parse(MonitorDefinition d, string? stdout, DateTimeOffset at, bool sshFailed = false)
    {
        string json=NativeInterop.RustCore.HostSideParse((int)d.Kind,d.ExpectedStatus,d.DnsExpected,stdout,sshFailed,at.UtcTicks)??"{}";
        using System.Text.Json.JsonDocument doc=System.Text.Json.JsonDocument.Parse(json);var root=doc.RootElement;
        int? status=root.TryGetProperty("http_status",out System.Text.Json.JsonElement hs)&&hs.ValueKind!=System.Text.Json.JsonValueKind.Null?hs.GetInt32():null;
        string? detail=root.TryGetProperty("detail",out System.Text.Json.JsonElement dt)&&dt.ValueKind!=System.Text.Json.JsonValueKind.Null?dt.GetString():null;
        return new CheckResult(at,root.GetProperty("success").GetBoolean(),root.GetProperty("latency_ms").GetInt32(),root.GetProperty("message").GetString()??"",Vantage:CheckVantage.Host,HttpStatus:status,Skipped:root.TryGetProperty("skipped",out System.Text.Json.JsonElement sk)&&sk.GetBoolean(),Detail:detail);
    }

    private static string Short(string s) => s.Length <= 120 ? s : s[..120] + "…";

    private static int SecondsToMs(string? v)
    {
        if (string.IsNullOrEmpty(v)) return 0;
        if (v.EndsWith("e-3", StringComparison.Ordinal) && long.TryParse(v[..^3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ms)) return (int)Math.Min(ms, int.MaxValue);
        return double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out double secs) ? (int)Math.Round(secs * 1000) : 0;
    }
}
