using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

/// <summary>3-2-1 posture badge computed from purely local facts (no IO).</summary>
public sealed record PostureBadge(string Label, int Score);

/// <summary>Single-file browse and targeted restore for an installed restic plan.</summary>
public static class BackupRestoreCommands
{
    private static readonly Regex PlanRx = new("^[a-z0-9][a-z0-9-]{0,31}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex SnapRx = new("^[a-z0-9]{1,64}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    public static string ValidatePlanName(string value)
    {
        string name = (value ?? "").Trim();
        if (!PlanRx.IsMatch(name))
            throw new ArgumentException("Plan name must be 1-32 chars: lowercase letters, digits and dashes.", nameof(value));
        return name;
    }

    public static string ValidateSnapshotId(string value)
    {
        string id = (value ?? "").Trim();
        if (!SnapRx.IsMatch(id))
            throw new ArgumentException("Snapshot id must match ^[a-z0-9]+$ (restic ids and 'latest' qualify).", nameof(value));
        return id;
    }

    public static string ValidateAbsolutePath(string value, string label)
    {
        string path = (value ?? "").Trim();
        if (path.Length == 0)
            throw new ArgumentException($"{label} cannot be empty.", nameof(value));
        if (path.Any(char.IsControl))
            throw new ArgumentException($"{label} contains invalid control characters.", nameof(value));
        if (path.StartsWith('-'))
            throw new ArgumentException($"{label} cannot start with '-'.", nameof(value));
        if (!path.StartsWith('/'))
            throw new ArgumentException($"{label} must be an absolute path.", nameof(value));
        if (HasTraversal(path))
            throw new ArgumentException($"{label} cannot contain '..' path segments.", nameof(value));
        return path;
    }

    // Checks '..' segments across both separators, including (repeatedly) percent-encoded forms like %2e%2e and %2f.
    private static bool HasTraversal(string path)
    {
        string current = path;
        for (int i = 0; i < 4; i++)
        {
            foreach (string segment in current.Replace('\\', '/').Split('/'))
                if (segment.Trim() == "..") return true;
            string decoded;
            try { decoded = Uri.UnescapeDataString(current); }
            catch (UriFormatException) { return false; }
            if (decoded == current) return false;
            current = decoded;
        }

        return true;
    }

    private static string ParentDir(string absolute)
    {
        int i = absolute.LastIndexOf('/');
        return i <= 0 ? "/" : absolute[..i];
    }

    private static string EnvFor(string plan) =>
        $"set -a; . {ResticBackupBuilder.ConfigRoot}/{plan}/repo.env; set +a; export HOME=/root; ";

    /// <summary>Lists <paramref name="path"/> inside the latest snapshot (restic accepts 'latest' as the id).</summary>
    public static string SnapshotLs(string planName, string path = "/", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        ListFiles(planName, "latest", path, elevation);

    /// <summary>Browses a snapshot file tree: <c>restic ls {snap} --json {path}</c>.</summary>
    public static string ListFiles(string planName, string snapshotId, string path, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string plan = ValidatePlanName(planName);
        string snap = ValidateSnapshotId(snapshotId);
        string p = ValidateAbsolutePath(path, "Path");
        return PrivilegeElevation.Wrap($"{EnvFor(plan)}restic ls {Q(snap)} --json {Q(p)} 2>&1", elevation);
    }

    /// <summary>
    /// Streams one file out of a snapshot into <paramref name="destPath"/> via
    /// <c>restic dump {snap} {remote} &gt; {dest}</c>. The destination must differ
    /// from the source: restores land in a temp dir and never overwrite the source.
    /// </summary>
    /// <remarks>
    /// stdout IS the file content, so the dump itself carries no <c>2&gt;&amp;1</c>:
    /// errors stay on stderr where the connector reports them instead of corrupting the file.
    /// </remarks>
    public static string RestoreFile(string planName, string snapshotId, string remotePath, string destPath, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string plan = ValidatePlanName(planName);
        string snap = ValidateSnapshotId(snapshotId);
        string remote = ValidateAbsolutePath(remotePath, "Remote path");
        string dest = ValidateAbsolutePath(destPath, "Destination path");
        if (string.Equals(remote, dest, StringComparison.Ordinal))
            throw new ArgumentException("Destination must differ from the source path (restores go to a temp dir, never overwrite the source).", nameof(destPath));
        return PrivilegeElevation.Wrap(
            $"umask 077; {EnvFor(plan)}mkdir -p -- {Q(ParentDir(dest))} && restic dump {Q(snap)} {Q(remote)} > {Q(dest)} && printf '%s\\n' {Q("Restored to " + dest)}",
            elevation);
    }

    /// <summary>
    /// Pure 3-2-1 posture badge. Fresh means a successful backup within 36h (matches the stale-timer alert);
    /// older than 7 days (or never) is At Risk.
    /// </summary>
    public static PostureBadge BackupPosture(bool hasLocal, bool hasOffsite, TimeSpan? lastSuccessAge)
    {
        int targets = (hasLocal ? 1 : 0) + (hasOffsite ? 1 : 0);
        if (targets == 0) return new PostureBadge("At Risk", 0);
        if (lastSuccessAge is null) return new PostureBadge("At Risk", 10);
        TimeSpan age = lastSuccessAge.Value < TimeSpan.Zero ? TimeSpan.Zero : lastSuccessAge.Value;
        if (age <= TimeSpan.FromHours(36))
            return targets == 2 ? new PostureBadge("3-2-1 Ready", 100)
                : hasOffsite ? new PostureBadge("Partial", 70) : new PostureBadge("Partial", 60);
        if (age <= TimeSpan.FromDays(7))
            return targets == 2 ? new PostureBadge("Partial", 60) : new PostureBadge("Partial", 40);
        return targets == 2 ? new PostureBadge("At Risk", 20) : new PostureBadge("At Risk", 10);
    }
}
