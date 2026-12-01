using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Dns;

/// <summary>Secret-free latest posture summary for one domain.</summary>
public sealed record DnsPostureSummary(
    string Domain,
    DateTimeOffset CheckedAt,
    int Score,
    int PassCount,
    int WarnCount,
    int FailCount,
    int UnknownCount,
    bool? CaaPresent,
    string? Dnssec,
    string? DmarcPolicy,
    bool? SpfPresent,
    bool? DkimFound,
    bool? MtaStsPresent,
    bool? TlsRptPresent);

/// <summary>Bounded point used for score/posture trends. No DNS evidence or raw answers are retained.</summary>
public sealed record DnsPostureTrendPoint(
    string Domain,
    DateTimeOffset CheckedAt,
    int Score,
    int FailCount,
    int WarnCount,
    int UnknownCount);

public sealed class DnsPostureSettings
{
    public List<DnsPostureSummary> Latest { get; set; } = [];
    public List<DnsPostureTrendPoint> History { get; set; } = [];
}

/// <summary>Builds the safe projection persisted by the posture store.</summary>
public static class DnsPostureSummaryBuilder
{
    public static DnsPostureSummary FromAudit(DnsDomainAudit audit)
    {
        ArgumentNullException.ThrowIfNull(audit);
        DnsCheckResult? caa = audit.Checks.FirstOrDefault(c => string.Equals(c.Check, DnsCheckNames.Caa, StringComparison.OrdinalIgnoreCase));
        DnsCheckResult? dnssec = audit.Checks.FirstOrDefault(c => string.Equals(c.Check, DnsCheckNames.Dnssec, StringComparison.OrdinalIgnoreCase));
        DnsEmailPosture? email = audit.EmailPosture;
        return new DnsPostureSummary(
            DomainExpiryDomain(audit.Domain),
            audit.CheckedAt,
            audit.Score,
            audit.PassCount,
            audit.WarnCount,
            audit.FailCount,
            audit.UnknownCount,
            caa is null ? null : caa.Status is DnsCheckStatus.Pass or DnsCheckStatus.Warn,
            dnssec is null ? null : $"{dnssec.Status}: {dnssec.Observed}",
            email?.DmarcPolicy,
            email?.SpfPresent,
            email?.DkimKeyFound,
            email?.MtaStsPresent,
            email?.TlsRptPresent);
    }

    private static string DomainExpiryDomain(string domain) => domain.Trim().TrimEnd('.').ToLowerInvariant();
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(DnsPostureSettings))]
internal sealed partial class DnsPostureJsonContext : JsonSerializerContext;

/// <summary>Atomic latest-summary and bounded-history store for read-only DNS posture.</summary>
public sealed class DnsPostureStore
{
    public const int DefaultHistoryDays = 30;
    public const int MaxHistoryPointsPerDomain = 720;

    private readonly string _path;
    private readonly object _gate = new();

    public DnsPostureStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("dns-posture.json");

    public DnsPostureSettings Load()
    {
        lock (_gate)
        {
            try
            {
                if (File.Exists(_path))
                {
                    DnsPostureSettings? settings = JsonSerializer.Deserialize(
                        AtomicFile.ReadAllText(_path), DnsPostureJsonContext.Default.DnsPostureSettings);
                    if (settings is not null)
                    {
                        settings.Latest ??= [];
                        settings.History ??= [];
                        return settings;
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException)
            {
                OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            return new DnsPostureSettings();
        }
    }

    public void Record(DnsPostureSummary summary, DateTimeOffset? now = null, int historyDays = DefaultHistoryDays)
    {
        ArgumentNullException.ThrowIfNull(summary);
        int days = Math.Clamp(historyDays, 1, 365);
        DateTimeOffset cutoff = (now ?? DateTimeOffset.UtcNow).ToUniversalTime().AddDays(-days);
        lock (_gate)
        {
            DnsPostureSettings settings = Load();
            string domain = summary.Domain.Trim().TrimEnd('.').ToLowerInvariant();
            settings.Latest.RemoveAll(s => string.Equals(s.Domain, domain, StringComparison.OrdinalIgnoreCase));
            settings.Latest.Add(summary with { Domain = domain });
            settings.History.RemoveAll(h => string.Equals(h.Domain, domain, StringComparison.OrdinalIgnoreCase) && h.CheckedAt < cutoff);
            settings.History.Add(new DnsPostureTrendPoint(
                domain, summary.CheckedAt, summary.Score, summary.FailCount, summary.WarnCount, summary.UnknownCount));
            foreach (string other in settings.History.Select(h => h.Domain).Distinct(StringComparer.OrdinalIgnoreCase).ToArray())
            {
                List<DnsPostureTrendPoint> retained = settings.History
                    .Where(h => string.Equals(h.Domain, other, StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(h => h.CheckedAt)
                    .Take(MaxHistoryPointsPerDomain)
                    .ToList();
                settings.History.RemoveAll(h => string.Equals(h.Domain, other, StringComparison.OrdinalIgnoreCase));
                settings.History.AddRange(retained);
            }
            Save(settings);
        }
    }

    public IReadOnlyList<DnsPostureTrendPoint> HistoryFor(string domain, DateTimeOffset? now = null, int days = DefaultHistoryDays)
    {
        DateTimeOffset cutoff = (now ?? DateTimeOffset.UtcNow).AddDays(-Math.Clamp(days, 1, 365));
        return Load().History
            .Where(h => string.Equals(h.Domain, domain.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase) && h.CheckedAt >= cutoff)
            .OrderBy(h => h.CheckedAt)
            .ToList();
    }

    public void Save(DnsPostureSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        lock (_gate)
        {
            string? directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, DnsPostureJsonContext.Default.DnsPostureSettings), encrypt: false);
        }
    }
}
