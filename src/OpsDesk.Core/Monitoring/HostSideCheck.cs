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
                string url = RemoteActionCommands.ShellQuote(u.AbsoluteUri);
                string follow = d.FollowRedirects ? "-L " : "";
                string head = d.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) ? "-I " : "";
                return
                    "if command -v curl >/dev/null 2>&1; then " +
                    $"o=$(curl -sS {follow}{head}-o /dev/null -w '%{{http_code}} %{{time_total}}' --max-time {t} {url} 2>&1); rc=$?; " +
                    $"if [ $rc -eq 0 ]; then set -- $o; printf '{Tag} tool=curl code=%s secs=%s\\n' \"$1\" \"$2\"; " +
                    $"else printf '{Tag} tool=curl fail=%s\\n' \"$(printf '%s' \"$o\" | tr '\\n' ' ' | cut -c1-160)\"; fi; " +
                    "elif command -v wget >/dev/null 2>&1; then " +
                    $"s=$(date +%s%N); if wget -q --spider -T {t} {url} 2>/dev/null; then e=$(date +%s%N); printf '{Tag} tool=wget code=200 secs=%s\\n' \"$(( (e - s) / 1000000 ))e-3\"; " +
                    $"else printf '{Tag} tool=wget fail=%s\\n' 'request failed'; fi; " +
                    $"else printf '{Tag} tool=none fail=%s\\n' 'neither curl nor wget is installed'; fi";
            case MonitorKind.Tcp:
                if (d.Port is < 1 or > 65535) return null;
                return
                    "s=$(date +%s%N); " +
                    "if command -v nc >/dev/null 2>&1; then " +
                    $"if nc -z -w {t} 127.0.0.1 {d.Port} 2>/dev/null; then e=$(date +%s%N); printf '{Tag} tool=nc ok=1 ms=%s\\n' $(( (e - s) / 1000000 )); else printf '{Tag} tool=nc fail=%s\\n' 'port closed'; fi; " +
                    $"else if timeout {t} bash -c 'exec 3<>/dev/tcp/127.0.0.1/{d.Port}' 2>/dev/null; then e=$(date +%s%N); printf '{Tag} tool=bash ok=1 ms=%s\\n' $(( (e - s) / 1000000 )); else printf '{Tag} tool=bash fail=%s\\n' 'port closed'; fi; fi";
            case MonitorKind.Dns:
                if (!SafeName().IsMatch(d.Target)) return null;
                string name = RemoteActionCommands.ShellQuote(d.Target);
                return
                    "if command -v dig >/dev/null 2>&1; then " +
                    $"a=$(dig +short +time={t} +tries=1 {name} 2>/dev/null | tr '\\n' ' '); printf '{Tag} tool=dig answers=%s\\n' \"$a\"; " +
                    $"else a=$(getent hosts {name} 2>/dev/null | awk '{{print $1}}' | tr '\\n' ' '); printf '{Tag} tool=getent answers=%s\\n' \"$a\"; fi";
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
        string? line = stdout?.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith(Tag, StringComparison.Ordinal));
        if (sshFailed || line is null)
            return new CheckResult(at, false, 0, "Host unreachable: host check skipped", Vantage: CheckVantage.Host, Skipped: true);

        var kv = Pair().Matches(line[Tag.Length..].Trim()).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.Trim());
        string tool = kv.GetValueOrDefault("tool", "?");
        if (kv.TryGetValue("fail", out string? fail))
            return new CheckResult(at, false, 0, $"{Short(fail)} (from host, {tool})", Vantage: CheckVantage.Host, Detail: tool);

        switch (d.Kind)
        {
            case MonitorKind.Http or MonitorKind.Keyword:
            {
                int code = int.TryParse(kv.GetValueOrDefault("code"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int c) ? c : 0;
                int ms = SecondsToMs(kv.GetValueOrDefault("secs"));
                bool ok = d.ExpectedStatus > 0 ? code == d.ExpectedStatus : code is >= 200 and < 400;
                return new CheckResult(at, ok, ms, ok ? $"HTTP {code} from host" : code == 0 ? "No response from host" : $"HTTP {code} from host",
                    Vantage: CheckVantage.Host, HttpStatus: code == 0 ? null : code, Detail: tool);
            }
            case MonitorKind.Tcp:
            {
                int ms = int.TryParse(kv.GetValueOrDefault("ms"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int m) ? m : 0;
                return new CheckResult(at, kv.GetValueOrDefault("ok") == "1", ms, "Port open on host", Vantage: CheckVantage.Host, Detail: tool);
            }
            case MonitorKind.Dns:
            {
                string[] answers = kv.GetValueOrDefault("answers", "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (answers.Length == 0) return new CheckResult(at, false, 0, "Name did not resolve on host", Vantage: CheckVantage.Host, Detail: tool);
                bool match = string.IsNullOrWhiteSpace(d.DnsExpected) || answers.Any(a => a.TrimEnd('.').Equals(d.DnsExpected.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase));
                return new CheckResult(at, match, 0, match ? $"Resolves to {answers[0].TrimEnd('.')} on host" : $"Host resolves to {answers[0].TrimEnd('.')}, expected {d.DnsExpected}",
                    Vantage: CheckVantage.Host, Detail: tool);
            }
            default:
                return new CheckResult(at, false, 0, "No host-side check for this type", Vantage: CheckVantage.Host, Skipped: true);
        }
    }

    private static string Short(string s) => s.Length <= 120 ? s : s[..120] + "…";

    private static int SecondsToMs(string? v)
    {
        if (string.IsNullOrEmpty(v)) return 0;
        if (v.EndsWith("e-3", StringComparison.Ordinal) && long.TryParse(v[..^3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ms)) return (int)Math.Min(ms, int.MaxValue);
        return double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out double secs) ? (int)Math.Round(secs * 1000) : 0;
    }
}
