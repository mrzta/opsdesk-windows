namespace OpsDesk.Core.Backups;

/// <summary>
/// The headline concept of the Data &amp; Backups page: a per-item A–F grade that answers "is my data safe?"
/// It combines freshness, 3-2-1 coverage, integrity checks, restore verification and retention.
/// </summary>
public static class DataSafety
{
    public static readonly TimeSpan RestoreVerifiedWindow = TimeSpan.FromDays(30);
    public static readonly TimeSpan CheckFreshness = TimeSpan.FromDays(8);
    public static readonly TimeSpan SnapshotWarningFactor = TimeSpan.FromDays(2);

    /// <summary>Grades one protected item. Pure: the caller supplies all facts.</summary>
    public static SafetyAssessment Assess(ProtectedItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        List<string> issues = [];

        if (item.SetId is null || item.SetName is null)
            return new(SafetyGrade.F, "Not backed up", ["No backup set covers this item."]);

        SafetyGrade grade = SafetyGrade.A;
        string reason = "Two repositories including off-site";

        if (!item.Encrypted)
        {
            grade = SafetyGrade.F;
            reason = "Not encrypted";
            issues.Add("The backup is not encrypted.");
        }

        if (item.LegacyPlaintext)
        {
            grade = SafetyGrade.F;
            reason = "Plain-text dump only";
            issues.Add("Only a legacy unencrypted dump covers this item.");
        }

        if (item.RepositoryCount == 0)
            return new(SafetyGrade.F, "No repository", ["The backup set has no repository."]);

        if (item.LastSnapshotUtc is null)
        {
            grade = SafetyGrade.F;
            reason = "No snapshot yet";
            issues.Add("The set has never completed a snapshot.");
        }
        else
        {
            TimeSpan age = now - item.LastSnapshotUtc.Value;
            if (age < TimeSpan.Zero) age = TimeSpan.Zero;
            TimeSpan every = item.ScheduleEvery ?? TimeSpan.FromDays(1);
            if (age > every * 7)
            {
                grade = SafetyGrade.F;
                reason = "No recent snapshot";
                issues.Add($"The last snapshot is {FormatAge(age)} old.");
            }
            else if (age > every * 2)
            {
                grade = Cap(grade, SafetyGrade.D);
                reason = "Snapshot is stale";
                issues.Add($"The last snapshot is {FormatAge(age)} old; the schedule is {FormatAge(every)}.");
            }
        }

        if (item.RepositoryCount == 1)
        {
            grade = Cap(grade, item.HasOffsite ? SafetyGrade.B : SafetyGrade.C);
            reason = item.HasOffsite ? "Off-site only" : "Local repository only";
            issues.Add(item.HasOffsite
                ? "There is no local copy for fast restores."
                : "The only repository is on the same host as the data.");
        }
        else if (!item.HasOffsite)
        {
            grade = Cap(grade, SafetyGrade.C);
            reason = "No off-site copy";
            issues.Add("All repositories are on the protected host or its network.");
        }
        else if (!item.RepositoriesIndependent)
        {
            grade = Cap(grade, SafetyGrade.B);
            reason = "Off-site independence unverified";
            issues.Add("Repositories are configured off-site, but they may share the same disk, host or provider.");
        }

        if (!item.RetentionApplied)
        {
            grade = Cap(grade, SafetyGrade.C);
            if (grade == SafetyGrade.C) reason = "Retention not applied";
            issues.Add("No forget/prune policy has run yet.");
        }

        if (item.LastCheckOk == false)
        {
            grade = SafetyGrade.F;
            reason = "Repository check failed";
            issues.Add("The last integrity check failed.");
        }
        else if (item.LastCheckUtc is null || now - item.LastCheckUtc.Value > CheckFreshness)
        {
            grade = Cap(grade, SafetyGrade.B);
            if (grade == SafetyGrade.B) reason = "Repository not checked recently";
            issues.Add("No successful integrity check in the last 8 days.");
        }

        if (item.LastRestoreVerifiedUtc is null || now - item.LastRestoreVerifiedUtc.Value > RestoreVerifiedWindow)
        {
            grade = Cap(grade, SafetyGrade.B);
            if (grade == SafetyGrade.B) reason = "Restore not verified";
            issues.Add("No successful test restore in the last 30 days.");
        }

        if (grade == SafetyGrade.A && issues.Count == 0)
            return new(SafetyGrade.A, "2 repos incl. off-site, checked and restore verified", issues);

        return new(grade, reason, issues);
    }

    private static SafetyGrade Cap(SafetyGrade grade, SafetyGrade cap) => grade < cap ? cap : grade;

    public static string FormatAge(TimeSpan age)
    {
        if (age < TimeSpan.FromMinutes(1)) return "just now";
        if (age < TimeSpan.FromHours(1)) return $"{(int)age.TotalMinutes} min";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours} h";
        if (age < TimeSpan.FromDays(90)) return $"{(int)age.TotalDays} d";
        return $"{(int)(age.TotalDays / 30)} mo";
    }

    public static bool IsAtRisk(SafetyAssessment assessment) => assessment.Grade is SafetyGrade.D or SafetyGrade.F;

    public static SafetySummary Summarize(IEnumerable<ProtectedItem> items, DateTimeOffset now)
    {
        List<ProtectedItem> list = items.ToList();
        int volumes = list.Count(i => i.Kind == BackupSourceKind.Volume);
        int databases = list.Count(i => i.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql
            or BackupSourceKind.Mongo or BackupSourceKind.Sqlite);
        // Caches are off by default: an unprotected Redis cache is not counted as data at risk.
        List<ProtectedItem> counted = list.Where(i => i.Kind != BackupSourceKind.Redis).ToList();
        int atRisk = counted.Count(i => IsAtRisk(Assess(i, now)));
        int protectedCount = counted.Count - atRisk;
        DateTimeOffset? last = list.Where(i => i.LastSnapshotUtc is not null).Select(i => i.LastSnapshotUtc).Max();
        return new(volumes, databases, protectedCount, atRisk, last);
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

public static class ThreeTwoOneEvaluator
{
    public static ThreeTwoOne Evaluate(BackupSet set)
    {
        List<string> reasons = [];
        int count = set.Repositories.Count;
        bool offsite = set.HasOffsite;
        bool independent = set.Repositories.Any(r => r.Offsite || (r.StorageHostId.Length > 0 && r.StorageHostId != set.HostId.ToString()));
        if (count < 2) reasons.Add("one repository");
        if (!offsite) reasons.Add("no off-site copy");
        if (!independent) reasons.Add("repositories are not independent of the host");
        return new(count, offsite, independent, reasons.Count == 0, reasons);
    }
}
