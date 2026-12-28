using System.Text.Json.Nodes;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>
/// The headline concept of the Data &amp; Backups page: a per-item A–F grade that answers "is my data safe?"
/// It combines freshness, 3-2-1 coverage, integrity checks, restore verification and retention.
/// </summary>
public static class DataSafety
{
    /// <summary>Grades one protected item from the facts the caller supplies.</summary>
    public static SafetyAssessment Assess(ProtectedItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        JsonObject args = new() { ["item"] = CoreReply.Node(item, BackupCoreJson.Default.ProtectedItem), ["now"] = BackupCore.Time(now) };
        return BackupCore.Get("assess", args, BackupCoreJson.Default.SafetyAssessment);
    }

    public static SafetySummary Summarize(IEnumerable<ProtectedItem> items, DateTimeOffset now)
    {
        JsonNode?[] all = items.Select(item => CoreReply.Node(item, BackupCoreJson.Default.ProtectedItem)).ToArray();
        return BackupCore.Get("summarize", new() { ["items"] = new JsonArray(all), ["now"] = BackupCore.Time(now) },
            BackupCoreJson.Default.SafetySummary);
    }
}

public sealed record SafetySummary(
    int Volumes,
    int Databases,
    int Protected,
    int AtRisk,
    DateTimeOffset? LastSnapshotUtc)
{
    public int Total => Volumes + Databases;
    public string Headline => $"{Volumes} volume{(Volumes == 1 ? "" : "s")} · {Databases} database{(Databases == 1 ? "" : "s")} · {Protected} protected · {AtRisk} at risk";
}

/// <summary>3-2-1 evaluation for one set: at least 2 repositories, 1 off-site and 1 independent of the source host.</summary>
public sealed record ThreeTwoOne(int Repositories, bool HasOffsite, bool Independent, bool Compliant, IReadOnlyList<string> Reasons)
{
    public string Label => Compliant ? "3-2-1" : $"3-2-1: {string.Join(", ", Reasons)}";
}
