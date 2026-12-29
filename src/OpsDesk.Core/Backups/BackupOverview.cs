using System.Text.Json.Nodes;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>The filters above the overview. A row lists the ones it matches.</summary>
public enum BackupFilter { NotBackedUp, Failed, OffsiteMissing, RestoreUnverified }

public sealed record BackupFilterCount(BackupFilter Id, string Label, int Count, Tone Tone);

/// <param name="Index">Position of the item in the list the overview was made from.</param>
public sealed record BackupRow(
    int Index, string HostName, string Category, string Grade, string Status, string Details, Tone Tone,
    IReadOnlyList<BackupFilter> Filters, IReadOnlyList<string> Issues);

/// <summary>Everything the overview shows, in display order. The wording, order and counts come from the Rust core.</summary>
public sealed record BackupOverview(string Headline, IReadOnlyList<BackupFilterCount> Filters, IReadOnlyList<BackupRow> Rows)
{
    public static BackupOverview Create(IEnumerable<ProtectedItem> items, IEnumerable<BackupSet> sets, DateTimeOffset now, bool reading = false)
    {
        JsonNode?[] all = items.Select(item => CoreReply.Node(item, BackupCoreJson.Default.ProtectedItem)).ToArray();
        return BackupCore.Get("overview", new()
        {
            ["items"] = new JsonArray(all),
            ["sets"] = new JsonArray(sets.Select(BackupCore.Node).ToArray()),
            ["now"] = BackupCore.Time(now),
            ["reading"] = reading
        }, BackupCoreJson.Default.BackupOverview);
    }
}

public sealed record BackupRepositoryCard(string Name, string Address, string State, Tone Tone, string Details);

/// <summary>What a set's card says. Repositories are in the set's order.</summary>
public sealed record BackupSetCard(string Status, Tone Tone, string Details, string Retention, IReadOnlyList<BackupRepositoryCard> Repositories)
{
    public static BackupSetCard Create(BackupSet set, BackupRunRecord? latestRun, DateTimeOffset now) =>
        BackupCore.Get("setCard", new()
        {
            ["set"] = BackupCore.Node(set),
            ["run"] = latestRun is null ? null : CoreReply.Node(latestRun, BackupCoreJson.Default.BackupRunRecord),
            ["now"] = BackupCore.Time(now)
        }, BackupCoreJson.Default.BackupSetCard);
}

/// <summary>Read-only monitoring of a repository that another tool writes to.</summary>
public sealed record BackupAdoption(string Name, BackupEngine Engine, BackupRepositoryKind Kind, string Location, string RepositoryName)
{
    public static BackupSet CreateSet(BackupConfigInfo config, Guid hostId, string hostName)
    {
        BackupAdoption found = BackupCore.Get("adoption", new() { ["config"] = CoreReply.Node(config, BackupCoreJson.Default.BackupConfigInfo) },
            BackupCoreJson.Default.BackupAdoption);
        return new()
        {
            Name = found.Name,
            HostId = hostId,
            HostName = hostName,
            Engine = found.Engine,
            RunLocation = BackupRunLocation.OpsDesk,
            Repositories = [new() { Name = found.RepositoryName, Engine = found.Engine, Kind = found.Kind, Location = found.Location, Adopted = true }]
        };
    }
}
