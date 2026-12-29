using System.Text.Json.Nodes;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>Secrets supplied at install/run time. They are never stored in a <see cref="BackupSet"/> or written to logs.</summary>
public sealed record RepositoryCredentials(string Password, string AccessKey = "", string SecretKey = "");

/// <summary>Commands for restic and borg backup sets, built by the Rust core. No command contains a readable secret.</summary>
public static class BackupSetCommands
{

    /// <summary>The version of the scripts that this version of OpsDesk installs.</summary>
    public static int ScriptRevision { get; } = int.Parse(BackupCore.Text("scriptRevision", []), System.Globalization.CultureInfo.InvariantCulture);

    private static JsonObject For(BackupSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        return new() { ["set"] = BackupCore.Node(set) };
    }

    private static JsonObject For(BackupSet set, BackupRepository repo)
    {
        JsonObject args = For(set);
        args["repo"] = BackupCore.Node(repo);
        return args;
    }

    private static string Command(string command, JsonObject args, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        args["command"] = command;
        args["elevation"] = (int)elevation;
        return BackupCore.Text("setCommand", args);
    }

    public static string EnvPath(BackupSet set, BackupRepository repo) => BackupCore.Text("setEnvPath", For(set, repo));

    public static string RepositoryUrl(BackupRepository repo) => BackupCore.Text("setUrl", new() { ["repo"] = BackupCore.Node(repo) });

    /// <summary>Non-blocking design warnings: one repository, no off-site copy, same-host repository, no restore verification.</summary>
    public static IReadOnlyList<string> Warnings(BackupSet set) => BackupCore.Lines("setWarnings", For(set));

    /// <summary>Commands that write one logical stream to stdout. The order is the order in the snapshot.</summary>
    public static IReadOnlyList<DumpPipeline> DumpPipelines(BackupSource source, BackupSet set)
    {
        JsonObject args = For(set);
        args["source"] = BackupCore.Node(source);
        return BackupCore.Get("dumps", args, BackupCoreJson.Default.IReadOnlyListDumpPipeline);
    }

    /// <summary>What the borg archives of a source start with; the time follows.</summary>
    public static string ArchivePrefix(BackupSet set, BackupSource source)
    {
        JsonObject args = For(set);
        args["source"] = BackupCore.Node(source);
        return BackupCore.Text("archivePrefix", args);
    }

    /// <summary>True when this source is streamed through stdin rather than backed up as a path.</summary>
    public static bool IsStreamed(BackupSource source) => BackupCore.Flag("isStreamed", new() { ["source"] = BackupCore.Node(source) });

    public static string BuildBackupScript(BackupSet set) => BackupCore.Text("setScript", For(set));
    public static string BuildServiceUnit(BackupSet set) => BackupCore.Text("setService", For(set));
    public static string BuildTimerUnit(BackupSet set) => BackupCore.Text("setTimer", For(set));

    public static string BuildEnvFile(BackupSet set, BackupRepository repo, RepositoryCredentials credentials)
    {
        JsonObject args = For(set, repo);
        args["credentials"] = CoreReply.Node(credentials, BackupCoreJson.Default.RepositoryCredentials);
        return BackupCore.Text("setEnvFile", args);
    }

    /// <summary>Secret-free install preview for the confirmation screen.</summary>
    public static string BuildPreview(BackupSet set) => BackupCore.Text("setPreview", For(set));

    /// <summary>Installer. Secrets are passed separately and written as root-only files; they never enter OpsDesk logs.</summary>
    /// <param name="preserveExistingCredentials">Keeps the files of every repository that gets no new credentials.</param>
    public static string BuildInstallScript(
        BackupSet set,
        IReadOnlyDictionary<Guid, RepositoryCredentials>? credentials = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None,
        bool installTool = false,
        bool preserveExistingCredentials = false)
    {
        var secrets = new JsonObject();
        foreach ((Guid id, RepositoryCredentials secret) in credentials ?? new Dictionary<Guid, RepositoryCredentials>())
            secrets[id.ToString()] = CoreReply.Node(secret, BackupCoreJson.Default.RepositoryCredentials);
        JsonObject args = For(set);
        args["credentials"] = secrets;
        args["installTool"] = installTool;
        args["preserve"] = preserveExistingCredentials;
        return BackupCore.Text("setInstall", args);
    }

    /// <summary>Dry run for the set editor: shows what would be included without writing a snapshot.</summary>
    public static string BuildDryRunScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        BackupCore.Text("setDryRun", For(set));

    public static string BuildRemoveScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Command("remove", For(set), elevation);

    public static string RunNowScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Command("run", For(set), elevation);

    public static string BuildSnapshotsScript(BackupSet set, BackupRepository repo) => Command("snapshots", For(set, repo));

    public static string BuildCheckScript(BackupSet set, BackupRepository repo, bool full = false)
    {
        JsonObject args = For(set, repo);
        args["full"] = full;
        return Command("check", args);
    }

    public static string BuildUnlockScript(BackupSet set, BackupRepository repo, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Command("unlock", For(set, repo), elevation);

    public static string BuildForgetScript(BackupSet set, BackupRepository repo, string snapshotId, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        JsonObject args = For(set, repo);
        args["snapshotId"] = snapshotId;
        return Command("forget", args, elevation);
    }

    public static string BuildDiffScript(BackupSet set, BackupRepository repo, string fromId, string toId)
    {
        JsonObject args = For(set, repo);
        args["fromId"] = fromId;
        args["toId"] = toId;
        return Command("diff", args);
    }

    public static string BuildListScript(BackupSet set, BackupRepository repo, string snapshotId, string path = "/")
    {
        JsonObject args = For(set, repo);
        args["snapshotId"] = snapshotId;
        args["path"] = path;
        return Command("list", args);
    }
}

/// <summary>A streamed source dumped to stdout: file name inside the snapshot and the producing command.</summary>
public sealed record DumpPipeline(string FileName, string Command, string Description);

/// <summary>A parsed snapshot from either engine.</summary>
public sealed record BackupSnapshot(
    string Id,
    DateTimeOffset Time,
    string Host,
    IReadOnlyList<string> Tags,
    long? SizeBytes = null,
    long? FilesNew = null,
    long? FilesChanged = null,
    long? DataAdded = null,
    IReadOnlyList<string>? Paths = null)
{
    /// <summary>restic ids are shortened like restic does. A borg archive has a name, and its start is the same for all.</summary>
    public string ShortId => Id.Length > 8 && Id.All(char.IsAsciiHexDigit) ? Id[..8] : Id;

    /// <summary>True when this snapshot holds the data of <paramref name="source"/>.</summary>
    public bool Holds(BackupSource source, BackupSet set)
    {
        // <set>-<source>-20261201T023000Z
        if (set.Engine == BackupEngine.Borg) return BackupSetCommands.ArchivePrefix(set, source) is var prefix && Id.StartsWith(prefix, StringComparison.Ordinal) && Id.Length == prefix.Length + 16;
        if (Paths is not { Count: > 0 } paths) return false;
        if (BackupSetCommands.IsStreamed(source)) return BackupSetCommands.DumpPipelines(source, set).Any(dump => paths.Contains("/" + dump.FileName));
        return source.Kind == BackupSourceKind.Volume ? paths.Any(path => path.Contains($"/{source.Volume}/", StringComparison.Ordinal)) : paths.Contains(source.Path);
    }
}
