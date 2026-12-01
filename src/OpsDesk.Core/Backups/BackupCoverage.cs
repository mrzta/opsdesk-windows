using System.Text.Json;

namespace OpsDesk.Core.Backups;

/// <summary>Status file written by a host-scheduled set at the end of each run.</summary>
public sealed record BackupRunStatus(
    string Set,
    DateTimeOffset? StartedUtc,
    DateTimeOffset? FinishedUtc,
    string Result,
    IReadOnlyList<BackupRepositoryStatus> Repositories)
{
    public bool Success => string.Equals(Result, "success", StringComparison.OrdinalIgnoreCase);
    public bool Partial => string.Equals(Result, "partial", StringComparison.OrdinalIgnoreCase);
    public TimeSpan? Duration => StartedUtc is { } s && FinishedUtc is { } f ? f - s : null;
}

public sealed record BackupRepositoryStatus(string Name, bool Ok);

public static class BackupStatusParser
{
    /// <summary>Parses the last complete JSON object in the status file, tolerating a partial write.</summary>
    public static BackupRunStatus? Parse(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        foreach (string line in output.Split('\n').Reverse())
        {
            string trimmed = line.Trim();
            if (!trimmed.StartsWith('{') || !trimmed.EndsWith('}')) continue;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(trimmed);
                JsonElement root = doc.RootElement;
                string set = String(root, "set");
                if (set.Length == 0) continue;
                List<BackupRepositoryStatus> repos = [];
                if (root.TryGetProperty("repositories", out JsonElement list) && list.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement e in list.EnumerateArray())
                        repos.Add(new(String(e, "name"), e.TryGetProperty("ok", out JsonElement ok) && ok.ValueKind is JsonValueKind.True));
                }

                return new(set, Unix(root, "started"), Unix(root, "finished"), String(root, "result") is { Length: > 0 } r ? r : "failed", repos);
            }
            catch (JsonException)
            {
                // The next line might still be complete.
            }
        }

        return null;
    }

    private static string String(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static DateTimeOffset? Unix(JsonElement e, string name)
    {
        if (!e.TryGetProperty(name, out JsonElement v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt64(out long seconds) || seconds <= 0)
            return null;
        try { return DateTimeOffset.FromUnixTimeSeconds(seconds); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}

/// <summary>A database, volume, path or config file discovered on a host.</summary>
public sealed record DetectedBackupItem(
    string HostId,
    string HostName,
    string Name,
    BackupSourceKind Kind,
    long? SizeBytes,
    string Container = "",
    string Database = "",
    string Path = "",
    string Volume = "",
    bool Cache = false,
    bool LegacyPlaintext = false);

/// <summary>Matches detected items to backup sets and produces the Overview rows and grade facts.</summary>
public static class BackupCoverage
{
    public static IReadOnlyList<ProtectedItem> Build(
        IEnumerable<BackupSet> sets,
        IEnumerable<DetectedBackupItem> detected,
        Func<Guid, DateTimeOffset?>? lastSnapshot = null,
        DateTimeOffset? now = null)
    {
        DateTimeOffset clock = now ?? DateTimeOffset.UtcNow;
        List<BackupSet> all = sets.ToList();
        var result = new List<ProtectedItem>();
        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (DetectedBackupItem item in detected)
        {
            BackupSet? set = all.FirstOrDefault(s => s.HostId.ToString() == item.HostId && s.Sources.Any(src => Matches(src, item)));
            BackupSource? source = set?.Sources.FirstOrDefault(src => Matches(src, item));
            if (set is null || source is null)
            {
                result.Add(new(item.HostId, item.HostName, item.Name, item.Kind, item.SizeBytes,
                    null, null, 0, false, false, null, null, null, null, null, false, false, item.LegacyPlaintext, true));
                continue;
            }

            covered.Add(CoverageKey(item.HostId, item.Name));
            result.Add(ForSet(set, source, lastSnapshot?.Invoke(set.Id) ?? set.LastRunOk switch
            {
                true => set.LastRunUtc,
                _ => set.LastRunUtc
            }, clock));
        }

        // Sources that exist only inside a set still belong on the overview.
        foreach (BackupSet set in all)
        {
            foreach (BackupSource source in set.Sources.Where(s => s.Enabled))
            {
                string key = CoverageKey(set.HostId.ToString(), source.DisplayName);
                if (covered.Contains(key)) continue;
                result.Add(ForSet(set, source, lastSnapshot?.Invoke(set.Id), clock));
            }
        }

        return result;
    }

    private static string CoverageKey(string hostId, string name) => hostId + "|" + name;

    private static bool Matches(BackupSource source, DetectedBackupItem item)
    {
        if (source.Kind != item.Kind) return false;
        if (source.Name.Length > 0 && item.Name.Length > 0
            && !string.Equals(source.Name, item.Name, StringComparison.OrdinalIgnoreCase)) return false;
        return source.Kind switch
        {
            BackupSourceKind.Volume => source.Volume.Length > 0 && string.Equals(source.Volume, item.Volume, StringComparison.Ordinal),
            BackupSourceKind.Path => source.Path.Length > 0 && string.Equals(source.Path, item.Path, StringComparison.Ordinal),
            BackupSourceKind.Sqlite => source.Path.Length > 0 && string.Equals(source.Path, item.Path, StringComparison.Ordinal),
            BackupSourceKind.HostConfig => true,
            _ => source.Database.Length == 0 || item.Database.Length == 0 || string.Equals(source.Database, item.Database, StringComparison.OrdinalIgnoreCase)
        };
    }

    private static ProtectedItem ForSet(BackupSet set, BackupSource source, DateTimeOffset? lastSnapshot, DateTimeOffset now)
    {
        ThreeTwoOne t = ThreeTwoOneEvaluator.Evaluate(set);
        return new(set.HostId.ToString(), set.HostName, source.DisplayName, source.Kind, source.SizeBytes,
            set.Id.ToString(), set.Name,
            set.Repositories.Count, set.HasOffsite, t.Independent,
            lastSnapshot, BackupSets.ScheduleEvery(set),
            set.Repositories.Max(r => r.LastCheckUtc),
            set.Repositories.Any(r => r.LastCheckOk == false) ? false : set.Repositories.All(r => r.LastCheckOk == true) ? true : null,
            set.LastRestoreVerifiedUtc ?? set.Repositories.Max(r => r.LastRestoreVerifiedUtc),
            RetentionApplied: set.LastRunOk == true,
            Encrypted: set.Engine is BackupEngine.Restic or BackupEngine.Borg,
            LegacyPlaintext: false,
            DetectedOver24h: true);
    }
}
