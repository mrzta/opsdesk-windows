using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Backups;

/// <summary>Maps backup-set facts onto the existing notification pipeline. Never includes repository URLs with credentials.</summary>
public static class BackupAttention
{
    public static IReadOnlyList<NoticeIssue> Collect(
        IEnumerable<BackupSet> sets,
        Func<Guid, BackupRunRecord?>? latestRun = null,
        DateTimeOffset? now = null)
    {
        DateTimeOffset clock = now ?? DateTimeOffset.UtcNow;
        List<NoticeIssue> issues = [];
        foreach (BackupSet set in sets)
        {
            string group = "backup-" + set.Id.ToString("N")[..12];
            string subject = $"{set.Name} · {set.HostName}";
            NoticeTarget target = NoticeTarget.Page("backups");
            DateTimeOffset since = set.LastRunUtc ?? set.CreatedUtc;

            if (set.LastRunOk == false)
            {
                string id = $"backup-failed:{set.Id:N}";
                issues.Add(new(id, NoticeKind.BackupFailed, NoticeSeverity.Critical, group, subject,
                    set.LastRunSummary.Length > 0 ? set.LastRunSummary : "The last backup run failed", target, since, null, false, set.HostId));
                continue;
            }

            if (set.LastRunUtc is null || clock - set.LastRunUtc.Value > TimeSpan.FromDays(2))
            {
                string id = $"backup-stale:{set.Id:N}";
                string age = set.LastRunUtc is { } last ? DataSafety.FormatAge(clock - last) : "never";
                issues.Add(new(id, NoticeKind.BackupStale, NoticeSeverity.Warning, group, subject,
                    $"No successful snapshot in {age}", target, since, null, false, set.HostId));
            }

            BackupRepository? failedRepo = set.Repositories.FirstOrDefault(r => r.LastCheckOk == false || r.Reachable == false);
            if (failedRepo is not null)
            {
                string id = $"backup-repo:{set.Id:N}:{failedRepo.Id:N}";
                string reason = failedRepo.LastCheckOk == false ? "Repository check failed" : "Repository is unreachable";
                issues.Add(new(id, NoticeKind.BackupFailed, NoticeSeverity.Critical, group, subject, reason, target, since, null, false, set.HostId));
            }

            BackupRunRecord? run = latestRun?.Invoke(set.Id);
            if (run is { Kind: "test-restore", Success: false })
            {
                string id = $"backup-restore:{set.Id:N}";
                issues.Add(new(id, NoticeKind.BackupRestoreFailed, NoticeSeverity.Critical, group, subject,
                    "The last test restore failed", target, run.StartedUtc, null, false, set.HostId));
            }
        }

        return issues;
    }
}
