using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Security;

/// <summary>Compact, persisted result of the latest security scan of a host. Findings are titles only, no facts or addresses.</summary>
public sealed record SecuritySummary(
    Guid HostId,
    int Score,
    string Grade,
    int Issues,
    int HighIssues,
    DateTimeOffset ScannedAt,
    List<string> TopFindings,
    List<SummaryFinding>? Findings = null);

/// <summary>Id, severity and title of an actionable finding, enough to drive attention and "accept risk" without the full report.</summary>
public sealed record SummaryFinding(string Id, FindingSeverity Severity, string Title);

[JsonSerializable(typeof(List<SecuritySummary>))]
internal sealed partial class SecuritySummaryJsonContext : JsonSerializerContext;

/// <summary>
/// Shared view of the latest security scan per host so the Overview, Security page and AI Ops agree.
/// Full reports stay in memory; summaries persist to <c>security-summary.json</c> across restarts.
/// </summary>
public sealed class SecurityPostureStore
{
    private readonly string _path;
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, SecuritySummary> _summaries = [];
    private readonly Dictionary<Guid, SecurityReport> _reports = [];

    public event Action? Changed;

    public SecurityPostureStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("security-summary.json");
        try
        {
            if (File.Exists(_path))
                foreach (SecuritySummary s in JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), SecuritySummaryJsonContext.Default.ListSecuritySummary) ?? [])
                    _summaries[s.HostId] = s;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
    }

    public static SecuritySummary Summarize(Guid hostId, SecurityReport r)
    {
        List<SecurityFinding> actionable = r.Findings.Where(f => f.Penalty > 0).ToList();
        if (RustCore.TrySummarizeSecurity(
            JsonSerializer.Serialize(new
            {
                hostId = hostId.ToString("D"),
                score = r.Score,
                grade = r.Grade,
                scannedAt = r.ScannedAt.ToString("O"),
                findings = actionable.Select(f => new
                {
                    id = f.Id,
                    severity = (int)f.Severity,
                    title = f.Title,
                    penalty = f.Penalty
                }).ToArray()
            }), out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                JsonElement root = document.RootElement;
                var top = new List<string>();
                if (root.TryGetProperty("topFindings", out JsonElement topJson) && topJson.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement item in topJson.EnumerateArray())
                        top.Add(item.GetString() ?? string.Empty);
                var findings = new List<SummaryFinding>();
                if (root.TryGetProperty("findings", out JsonElement findingsJson) && findingsJson.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement item in findingsJson.EnumerateArray())
                        findings.Add(new SummaryFinding(
                            item.TryGetProperty("id", out JsonElement id) ? id.GetString() ?? string.Empty : string.Empty,
                            item.TryGetProperty("severity", out JsonElement severity) && severity.TryGetInt32(out int s) ? (FindingSeverity)s : FindingSeverity.Info,
                            item.TryGetProperty("title", out JsonElement title) ? title.GetString() ?? string.Empty : string.Empty));
                int issues = root.TryGetProperty("issues", out JsonElement issuesJson) && issuesJson.TryGetInt32(out int issuesCount) ? issuesCount : 0;
                int high = root.TryGetProperty("highIssues", out JsonElement highJson) && highJson.TryGetInt32(out int highCount) ? highCount : 0;
                int score = root.TryGetProperty("score", out JsonElement scoreJson) && scoreJson.TryGetInt32(out int scoreValue) ? scoreValue : r.Score;
                string grade = root.TryGetProperty("grade", out JsonElement gradeJson) ? gradeJson.GetString() ?? r.Grade : r.Grade;
                return new SecuritySummary(hostId, score, grade, issues, high, r.ScannedAt, top, findings);
            }
            catch (JsonException) { }
        }

        return new SecuritySummary(
            hostId, r.Score, r.Grade, actionable.Count,
            actionable.Count(f => f.Severity >= FindingSeverity.High),
            r.ScannedAt,
            actionable.Take(3).Select(f => f.Title).ToList(),
            actionable.Select(f => new SummaryFinding(f.Id, f.Severity, f.Title)).ToList());
    }

    public void Update(Guid hostId, SecurityReport report)
    {
        lock (_gate)
        {
            _reports[hostId] = report;
            const int MaxReports = 10;
            while (_reports.Count > MaxReports)
            {
                Guid oldest = _reports.OrderBy(kv => kv.Value.ScannedAt).First().Key;
                _reports.Remove(oldest);
            }
            _summaries[hostId] = Summarize(hostId, report);
            Save();
        }
        Changed?.Invoke();
    }

    public SecurityReport? GetReport(Guid hostId)
    {
        lock (_gate) return _reports.GetValueOrDefault(hostId);
    }

    public SecuritySummary? GetSummary(Guid hostId)
    {
        lock (_gate) return _summaries.GetValueOrDefault(hostId);
    }

    public void Remove(Guid hostId)
    {
        bool removed;
        lock (_gate)
        {
            _reports.Remove(hostId);
            removed = _summaries.Remove(hostId);
            if (removed) Save();
        }
        if (removed) Changed?.Invoke();
    }

    /// <summary>Worst finding first: the Overview sorts hosts by this.</summary>
    public IReadOnlyList<SecuritySummary> All()
    {
        lock (_gate) return _summaries.Values.OrderBy(s => s.Score).ToList();
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize([.. _summaries.Values], SecuritySummaryJsonContext.Default.ListSecuritySummary));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
