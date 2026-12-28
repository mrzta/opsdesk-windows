using OpsDesk.Core.Certificates;

namespace OpsDesk.Core.Monitoring;

/// <summary>A managed host as the migration and host linking see it.</summary>
public sealed record MonitorHostRef(Guid Id, string Name, string Hostname, int SshPort);

public sealed record MigrationPlan(
    IReadOnlyList<MonitorDefinition> CertificateMoves,
    IReadOnlyList<MonitorDefinition> SshRemovals,
    IReadOnlyList<(MonitorDefinition Monitor, Guid HostId)> Links)
{
    public bool IsEmpty => CertificateMoves.Count == 0 && SshRemovals.Count == 0 && Links.Count == 0;

    public string Summary()
    {
        var parts = new List<string>();
        if (CertificateMoves.Count > 0) parts.Add($"{CertificateMoves.Count} certificate monitor{(CertificateMoves.Count == 1 ? "" : "s")} moved to Certs & DNS");
        if (SshRemovals.Count > 0) parts.Add($"{SshRemovals.Count} SSH monitor{(SshRemovals.Count == 1 ? "" : "s")} covered by Fleet");
        if (Links.Count > 0) parts.Add($"{Links.Count} monitor{(Links.Count == 1 ? "" : "s")} linked to {(Links.Select(l => l.HostId).Distinct().Count() == 1 ? "a host" : "hosts")}");
        return parts.Count == 0 ? "Nothing to tidy up" : "Tidied up: " + string.Join(", ", parts) + ".";
    }
}

/// <summary>
/// One-time, reversible tidy-up: certificate monitors become Certs &amp; DNS targets, TCP monitors on a Fleet host's SSH endpoint are
/// removed (Fleet already watches reachability), and monitors whose address matches a host get linked to it. Everything is
/// backed up first; <see cref="Undo"/> restores the backup.
/// </summary>
public static class MonitorMigration
{
    public const int CurrentVersion = 1;

    public static string HostOf(MonitorDefinition d) =>
        Uri.TryCreate(d.Target, UriKind.Absolute, out Uri? u) ? u.Host : d.Target.Trim();

    public static Guid? MatchHost(MonitorDefinition d, IReadOnlyList<MonitorHostRef> hosts)
    {
        string h = HostOf(d);
        if (h.Length == 0) return null;
        return hosts.FirstOrDefault(x => string.Equals(x.Hostname.Trim(), h, StringComparison.OrdinalIgnoreCase))?.Id;
    }

    public static MigrationPlan Plan(MonitorSettings settings, IReadOnlyList<MonitorHostRef> hosts)
    {
        var certs = settings.Monitors.Where(m => m.Kind == MonitorKind.Certificate).ToList();
        var ssh = settings.Monitors.Where(m => m.Kind == MonitorKind.Tcp && hosts.Any(h =>
            string.Equals(h.Hostname.Trim(), m.Target.Trim(), StringComparison.OrdinalIgnoreCase) && h.SshPort == m.Port)).ToList();
        var links = settings.Monitors
            .Except(certs).Except(ssh)
            .Where(m => m.HostId is null)
            .Select(m => (Monitor: m, Host: MatchHost(m, hosts)))
            .Where(x => x.Host is not null)
            .Select(x => (x.Monitor, x.Host!.Value))
            .ToList();
        return new MigrationPlan(certs, ssh, links);
    }

    /// <summary>Applies a plan in memory. Certificate targets are added to <paramref name="certs"/> unless already watched.</summary>
    public static void Apply(MonitorSettings settings, CertSettings certs, MigrationPlan plan)
    {
        foreach (MonitorDefinition m in plan.CertificateMoves)
        {
            string host = HostOf(m);
            int port = m.Port == 0 ? 443 : m.Port;
            if (host.Length > 0 && !certs.Targets.Any(t => t.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && t.Port == port))
                certs.Targets.Add(new CertTarget { Host = host, Port = port });
            settings.Monitors.Remove(m);
        }
        foreach (MonitorDefinition m in plan.SshRemovals) settings.Monitors.Remove(m);
        foreach ((MonitorDefinition m, Guid host) in plan.Links) m.HostId = host;
        settings.MigrationVersion = CurrentVersion;
    }

    /// <summary>Copies monitors.json, certs.json and the monitor history into a timestamped folder. Returns its path.</summary>
    public static string Backup(string dataRoot, DateTimeOffset now)
    {
        string dir = Path.Combine(dataRoot, "backups", $"monitors-{now:yyyyMMdd-HHmmss}");
        Directory.CreateDirectory(dir);
        foreach (string file in new[] { "monitors.json", "certs.json", "monitor-incidents.json", "monitor-gaps.jsonl" })
        {
            string src = Path.Combine(dataRoot, file);
            if (File.Exists(src)) File.Copy(src, Path.Combine(dir, file), overwrite: true);
        }
        string history = Path.Combine(dataRoot, "monitor-history");
        if (Directory.Exists(history))
        {
            string target = Path.Combine(dir, "monitor-history");
            Directory.CreateDirectory(target);
            foreach (string f in Directory.EnumerateFiles(history)) File.Copy(f, Path.Combine(target, Path.GetFileName(f)), overwrite: true);
        }
        return dir;
    }

    /// <summary>Restores the files a <see cref="Backup"/> wrote. History files are restored without deleting newer ones.</summary>
    public static void Undo(string dataRoot, string backupDir)
    {
        if (!Directory.Exists(backupDir)) throw new DirectoryNotFoundException("The tidy-up backup no longer exists.");
        foreach (string file in new[] { "monitors.json", "certs.json" })
        {
            string src = Path.Combine(backupDir, file);
            string dst = Path.Combine(dataRoot, file);
            // Raw byte copy: these files may be encrypted at rest (DataVault), so they must not be re-encoded.
            if (File.Exists(src)) File.Copy(src, dst, overwrite: true);
        }
        string history = Path.Combine(backupDir, "monitor-history");
        if (Directory.Exists(history))
        {
            string target = Path.Combine(dataRoot, "monitor-history");
            Directory.CreateDirectory(target);
            foreach (string f in Directory.EnumerateFiles(history))
            {
                string dst = Path.Combine(target, Path.GetFileName(f));
                if (!File.Exists(dst)) File.Copy(f, dst);
            }
        }
    }
}
