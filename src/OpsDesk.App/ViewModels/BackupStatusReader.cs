using OpsDesk.App.Views;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Backups;

namespace OpsDesk.App.ViewModels;

/// <summary>Reads how the scheduled runs went from the status files on a host, and stores what is new.</summary>
internal static class BackupStatusReader
{
    public static async Task UpdateAsync(HostCardViewModel host)
    {
        List<BackupSet> sets = App.BackupSets.List().Where(s => s.HostId == host.Id && s.Sources.Count > 0).ToList();
        if (sets.Count == 0) return;
        CommandExecutionResult result = await PageKit.Quiet(host, BackupStatusParser.Command(sets.Select(s => s.Name), host.Config.ElevationMode));
        foreach (BackupRunStatus status in BackupStatusParser.ParseAll(result.StdOut))
        {
            if (sets.Find(s => s.Name == status.Set) is not { } set) continue;
            DateTimeOffset? finished = status.FinishedUtc ?? status.StartedUtc;
            if (finished is null || finished <= set.LastRunUtc) continue;
            set.LastRunUtc = finished;
            set.LastRunOk = status.Success;
            set.LastRunSummary = status.Success ? "Success" : status.Partial ? "Only partly done" : "Failed";
            // The server checks the repositories itself; the status file has them in the order of the set.
            foreach ((BackupRepositoryStatus found, BackupRepository repo) in status.Repositories.Zip(set.Repositories))
            {
                if (found.Checked is not { } passed || found.Name != repo.DisplayName) continue;
                repo.LastCheckUtc = finished;
                repo.LastCheckOk = passed;
            }
            App.BackupSets.Upsert(set);
            App.BackupSets.RecordRun(new()
            {
                SetId = set.Id,
                SetName = set.Name,
                HostId = set.HostId.ToString(),
                HostName = set.HostName,
                StartedUtc = status.StartedUtc ?? finished.Value,
                FinishedUtc = status.FinishedUtc,
                Success = status.Success,
                RepositoriesOk = status.Repositories.Count(r => r.Ok),
                RepositoriesFailed = status.Repositories.Count(r => !r.Ok),
                Summary = set.LastRunSummary
            });
        }
    }
}
