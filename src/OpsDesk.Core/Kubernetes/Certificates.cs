using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>Expiry urgency for a control-plane certificate.</summary>
public enum CertificateUrgency
{
    Unknown,
    Healthy,
    Warning,
    Critical,
    Expired
}

/// <summary>One kubeadm or k3s/OpenSSL certificate expiration row.</summary>
public sealed record K8sCertificateExpiration(
    string Name,
    DateTimeOffset? Expires,
    TimeSpan? Remaining,
    string ResidualText,
    CertificateUrgency Urgency,
    bool ExternallyManaged = false,
    bool Missing = false,
    string CaName = "",
    long? ResidualTimeSeconds = null);

/// <summary>Probe outcome, including an explicitly missing kubeadm or openssl executable.</summary>
public sealed record K8sCertificateProbe(
    string Tool,
    bool? Available,
    string? Message,
    IReadOnlyList<K8sCertificateExpiration> Certificates);

/// <summary>Read-only control-plane certificate probes. These builders never execute commands themselves.</summary>
public static partial class Kubectl
{
    private const string KubeadmCertificateScript = """
        if command -v kubeadm >/dev/null 2>&1; then
          if json=$(kubeadm certs check-expiration -o json 2>&1) && [ -n "$json" ]; then
            printf '%s\n' "$json"
          else
            kubeadm certs check-expiration 2>&1
          fi
        else
          printf '%s\n' 'kubeadm is not installed on this host'
        fi
        """;

    private const string K3sCertificateScript = """
        if ! command -v openssl >/dev/null 2>&1; then
          printf '%s\n' 'openssl is not installed on this host'
        elif [ ! -d '/var/lib/rancher/k3s/server/tls' ]; then
          printf '%s\n' 'k3s TLS certificate directory was not found'
        else
          found=0
          for cert in '/var/lib/rancher/k3s/server/tls/'*.crt '/var/lib/rancher/k3s/server/tls/etcd/'*.crt; do
            [ -r "$cert" ] || continue
            enddate=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null)
            [ -n "$enddate" ] || continue
            name=${cert#/var/lib/rancher/k3s/server/tls/}
            printf '%s\t%s\n' "$name" "$enddate"
            found=1
          done
          [ "$found" -eq 1 ] || printf '%s\n' 'no readable k3s TLS certificates were found'
        fi
        """;

    /// <summary>Runs kubeadm JSON expiry output with a text fallback, or emits a missing-tool message.</summary>
    public static string KubeadmCertificateExpirations(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(KubeadmCertificateScript, elevation);

    /// <summary>Alias for the kubeadm control-plane certificate check.</summary>
    public static string ControlPlaneCertificates(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        KubeadmCertificateExpirations(elevation);

    /// <summary>Best-effort read-only OpenSSL expiry probe for k3s server and etcd certificates.</summary>
    public static string K3sCertificateExpirations(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(K3sCertificateScript, elevation);
}

/// <summary>Tolerant parsers for kubeadm JSON/text and k3s/OpenSSL certificate expiration output.</summary>
public static class CertificateExpirationParser
{
    public static readonly TimeSpan WarningThreshold = TimeSpan.FromDays(90);
    public static readonly TimeSpan CriticalThreshold = TimeSpan.FromDays(30);

    private static readonly Regex KubeadmDateRegex = new(
        @"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},\s+\d{4}\s+\d{2}:\d{2}\s+(?:UTC|GMT)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex ResidualRegex = new(
        @"\b(?:expired|[0-9]+(?:\.[0-9]+)?(?:ns|us|ms|s|m|h|d|w|y))\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Parses kubeadm JSON, falling back to the text table, and computes urgency.</summary>
    public static IReadOnlyList<K8sCertificateExpiration> ParseKubeadm(string? output, DateTimeOffset? now = null) =>
        ParseProbe(output, "kubeadm", now).Certificates;

    /// <summary>Parses tab-separated k3s certificate names and OpenSSL <c>notAfter</c> values.</summary>
    public static IReadOnlyList<K8sCertificateExpiration> ParseOpenSsl(string? output, DateTimeOffset? now = null) =>
        ParseProbe(output, "openssl", now).Certificates;

    /// <summary>Parses a probe while preserving missing-tool and no-certificate outcomes.</summary>
    public static K8sCertificateProbe ParseProbe(string? output, string tool = "kubeadm", DateTimeOffset? now = null)
    {
        DateTimeOffset clock = now ?? DateTimeOffset.UtcNow;
        var certificates = new List<K8sCertificateExpiration>();
        bool? available = null;
        string? message = null;

        if (tool.Equals("kubeadm", StringComparison.OrdinalIgnoreCase)
            && TryParseKubeadmJson(output, clock, out IReadOnlyList<K8sCertificateExpiration> jsonRows))
        {
            certificates.AddRange(jsonRows);
            available = true;
        }
        else
        {
            foreach (string raw in CertificateOutputLines(output))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                if (line.StartsWith("CERTIFICATE", StringComparison.OrdinalIgnoreCase) && line.Contains("EXPIRES", StringComparison.OrdinalIgnoreCase))
                {
                    available = true;
                    continue;
                }

                bool parsed = false;
                if (tool.Equals("openssl", StringComparison.OrdinalIgnoreCase))
                {
                    if (TryParseOpenSslRow(line, clock, out K8sCertificateExpiration row))
                    {
                        certificates.Add(row);
                        available = true;
                        parsed = true;
                    }
                }
                else if (TryParseKubeadmRow(line, clock, out K8sCertificateExpiration row))
                {
                    certificates.Add(row);
                    available = true;
                    parsed = true;
                }

                if (!parsed && message is null && !line.StartsWith("Warning:", StringComparison.OrdinalIgnoreCase))
                    message = line;
            }
        }

        if (IsMissingTool(output, tool))
        {
            available = false;
            message = MissingToolMessage(output, tool);
        }
        else if (available is null && ContainsMessage(output, "k3s TLS certificate directory was not found"))
        {
            available = true;
            message = "k3s TLS certificate directory was not found";
        }
        else if (available is null && ContainsMessage(output, "no readable k3s TLS certificates were found"))
        {
            available = true;
            message = "no readable k3s TLS certificates were found";
        }

        certificates = certificates
            .OrderBy(c => c.Remaining.HasValue ? 0 : 1)
            .ThenBy(c => c.Remaining)
            .ThenBy(c => c.Name, StringComparer.Ordinal)
            .ToList();
        return new K8sCertificateProbe(tool, available, message, certificates);
    }

    private static bool TryParseKubeadmJson(
        string? output,
        DateTimeOffset now,
        out IReadOnlyList<K8sCertificateExpiration> rows)
    {
        rows = [];
        string? remaining = output;
        while (!string.IsNullOrWhiteSpace(remaining))
        {
            string? candidate = K8sJson.TrimJson(remaining);
            if (candidate is null) return false;
            int index = remaining.IndexOf(candidate, StringComparison.Ordinal);
            if (index < 0) return false;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(candidate);
                JsonElement root = doc.RootElement;
                JsonElement certificates = default;
                JsonElement authorities = default;
                bool hasCertificates = root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty("certificates", out certificates)
                    && certificates.ValueKind == JsonValueKind.Array;
                bool hasAuthorities = root.ValueKind == JsonValueKind.Object
                    && root.TryGetProperty("certificateAuthorities", out authorities)
                    && authorities.ValueKind == JsonValueKind.Array;
                if (hasCertificates || hasAuthorities)
                {
                    var parsed = new List<K8sCertificateExpiration>();
                    if (hasCertificates) ParseKubeadmJsonRows(certificates, now, parsed);
                    if (hasAuthorities) ParseKubeadmJsonRows(authorities, now, parsed);
                    rows = parsed;
                    return true;
                }
            }
            catch (JsonException)
            {
                return false;
            }
            remaining = remaining[(index + candidate.Length)..];
        }
        return false;
    }

    private static void ParseKubeadmJsonRows(JsonElement rows, DateTimeOffset now, List<K8sCertificateExpiration> parsed)
    {
        foreach (JsonElement item in rows.EnumerateArray())
        {
            string name = K8sJson.Str(item, "name");
            if (name.Length == 0 || !IsCertificateName(name)) continue;
            bool missing = K8sJson.Bool(item, "missing");
            DateTimeOffset? expires = missing ? null : K8sJson.TryTime(K8sJson.Str(item, "expirationDate"));
            long? residualSeconds = JsonResidualSeconds(item);
            parsed.Add(BuildRow(
                name,
                expires,
                residualSeconds.HasValue ? TimeSpanSeconds(residualSeconds.Value) : null,
                now,
                K8sJson.Bool(item, "externallyManaged"),
                missing,
                K8sJson.Str(item, "caName"),
                residualSeconds));
        }
    }

    private static long? JsonResidualSeconds(JsonElement item)
    {
        JsonElement value = K8sJson.Value(item, "residualTime");
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long number)) return number;
        if (value.ValueKind == JsonValueKind.String
            && long.TryParse(value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)) return parsed;
        return null;
    }

    private static bool TryParseKubeadmRow(string line, DateTimeOffset now, out K8sCertificateExpiration row)
    {
        row = null!;
        string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length == 0 || !IsCertificateName(fields[0])) return false;
        string name = fields[0];
        if (fields.Skip(1).Any(f => f.Equals("MISSING", StringComparison.OrdinalIgnoreCase)))
        {
            row = BuildRow(name, null, null, now, externallyManaged: false, missing: true);
            return true;
        }

        Match match = KubeadmDateRegex.Match(line);
        if (!match.Success) return false;
        DateTimeOffset? expires = ParseKubeadmDate(match.Value);
        string[] tail = line[(match.Index + match.Length)..]
            .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        string residual = "";
        long? residualSeconds = null;
        if (tail.Length > 0 && ResidualRegex.IsMatch(tail[0]))
        {
            residual = tail[0];
            residualSeconds = ParseResidualSeconds(residual);
            tail = tail[1..];
        }

        bool externallyManaged = tail.Length > 0 && tail[^1].Equals("yes", StringComparison.OrdinalIgnoreCase);
        if (tail.Length > 0 && tail[^1] is "yes" or "no") tail = tail[..^1];
        string caName = string.Join(' ', tail);
        row = BuildRow(name, expires, null, now, externallyManaged, false, caName, residualSeconds);
        return true;
    }

    private static bool TryParseOpenSslRow(string line, DateTimeOffset now, out K8sCertificateExpiration row)
    {
        row = null!;
        int marker = line.IndexOf("notAfter=", StringComparison.Ordinal);
        if (marker <= 0) return false;
        string name = line[..marker].Trim().TrimEnd('\t');
        if (!IsCertificateName(name)) return false;
        string value = NormalizeSpaces(line[(marker + "notAfter=".Length)..]);
        DateTimeOffset? expires = DateTimeOffset.TryParseExact(
            value,
            ["MMM d HH:mm:ss yyyy 'GMT'", "MMM dd HH:mm:ss yyyy 'GMT'"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset parsed) ? parsed : null;
        row = BuildRow(name, expires, null, now);
        return true;
    }

    private static K8sCertificateExpiration BuildRow(
        string name,
        DateTimeOffset? expires,
        TimeSpan? residual,
        DateTimeOffset now,
        bool externallyManaged = false,
        bool missing = false,
        string caName = "",
        long? residualSeconds = null)
    {
        TimeSpan? remaining = missing
            ? null
            : residual ?? (expires.HasValue ? expires.Value - now : null);
        CertificateUrgency urgency = CertificateUrgency.Unknown;
        if (remaining.HasValue && !missing)
        {
            urgency = remaining.Value <= TimeSpan.Zero ? CertificateUrgency.Expired
                : remaining.Value <= CriticalThreshold ? CertificateUrgency.Critical
                : remaining.Value <= WarningThreshold ? CertificateUrgency.Warning
                : CertificateUrgency.Healthy;
        }
        string residualText = missing ? "missing" : FormatResidual(remaining);
        return new K8sCertificateExpiration(name, expires, remaining, residualText, urgency,
            externallyManaged, missing, caName, residualSeconds);
    }

    private static TimeSpan? TimeSpanSeconds(long seconds)
    {
        try
        {
            return TimeSpan.FromSeconds(seconds);
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    private static long? ParseResidualSeconds(string value)
    {
        Match match = ResidualRegex.Match(value);
        if (!match.Success) return null;
        string text = match.Value;
        if (text.Equals("expired", StringComparison.OrdinalIgnoreCase)) return 0;
        char unit = text[^1];
        string number = text[..^1];
        if (!double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out double amount)) return null;
        double seconds = unit switch
        {
            'y' => amount * 365 * 24 * 60 * 60,
            'w' => amount * 7 * 24 * 60 * 60,
            'd' => amount * 24 * 60 * 60,
            'h' => amount * 60 * 60,
            'm' => amount * 60,
            's' => amount,
            _ => 0
        };
        if (seconds <= 0 || seconds > long.MaxValue) return 0;
        return (long)seconds;
    }

    private static string FormatResidual(TimeSpan? remaining)
    {
        if (!remaining.HasValue) return "unknown";
        if (remaining.Value <= TimeSpan.Zero) return "expired";
        if (remaining.Value.TotalDays >= 1) return $"{(long)remaining.Value.TotalDays}d";
        if (remaining.Value.TotalHours >= 1) return $"{(long)remaining.Value.TotalHours}h";
        if (remaining.Value.TotalMinutes >= 1) return $"{(long)remaining.Value.TotalMinutes}m";
        return $"{(long)remaining.Value.TotalSeconds}s";
    }

    private static DateTimeOffset? ParseKubeadmDate(string value)
    {
        string normalized = NormalizeSpaces(value);
        return DateTimeOffset.TryParseExact(
            normalized,
            ["MMM d, yyyy HH:mm 'UTC'", "MMM dd, yyyy HH:mm 'UTC'", "MMM d, yyyy HH:mm 'GMT'", "MMM dd, yyyy HH:mm 'GMT'"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset parsed) ? parsed : null;
    }

    private static bool IsMissingTool(string? output, string tool)
    {
        if (string.IsNullOrWhiteSpace(output) || string.IsNullOrWhiteSpace(tool)) return false;
        foreach (string line in CertificateOutputLines(output))
        {
            if (!line.Contains(tool, StringComparison.OrdinalIgnoreCase)) continue;
            if (line.Contains("not installed", StringComparison.OrdinalIgnoreCase)
                || line.Contains("command not found", StringComparison.OrdinalIgnoreCase)
                || line.Contains("no such file", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string? MissingToolMessage(string? output, string tool)
    {
        foreach (string line in CertificateOutputLines(output))
        {
            if (line.Contains(tool, StringComparison.OrdinalIgnoreCase)
                && (line.Contains("not installed", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("command not found", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("no such file", StringComparison.OrdinalIgnoreCase)))
                return line.Trim();
        }
        return tool + " is not installed on this host";
    }

    private static bool ContainsMessage(string? output, string message) =>
        !string.IsNullOrWhiteSpace(output) && output.Contains(message, StringComparison.OrdinalIgnoreCase);

    private static bool IsCertificateName(string value)
    {
        if (value.Length == 0 || value.StartsWith('-')) return false;
        foreach (string part in value.Split('/'))
        {
            if (part.Length == 0 || part.StartsWith('-')) return false;
            if (!part.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) return false;
        }
        return true;
    }

    private static string NormalizeSpaces(string value) =>
        string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static IEnumerable<string> CertificateOutputLines(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        string text = output.Length > 4_000_000 ? output[..4_000_000] : output;
        return text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n')
            .Take(20_000);
    }
}

public static partial class K8sParser
{
    /// <summary>Parses kubeadm JSON expiry output with text-table fallback.</summary>
    public static IReadOnlyList<K8sCertificateExpiration> ParseCertificateExpirations(string? output, DateTimeOffset? now = null) =>
        CertificateExpirationParser.ParseKubeadm(output, now);

    /// <summary>Parses a certificate probe and preserves missing-tool status.</summary>
    public static K8sCertificateProbe ParseCertificateProbe(string? output, string tool = "kubeadm", DateTimeOffset? now = null) =>
        CertificateExpirationParser.ParseProbe(output, tool, now);
}
