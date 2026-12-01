using System.Globalization;
using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

public sealed record BackupToolInfo(string Name, string Version, string Path)
{
    public bool Installed => Path.Length > 0 && !string.Equals(Path, "missing", StringComparison.OrdinalIgnoreCase);
}

public sealed record BackupConfigInfo(string Kind, string Path, string Repository)
{
    public bool IsAdoptable => Repository.Length > 0;
}

public sealed record DetectedVolumeInfo(string Name, long Bytes, string Mountpoint);

public sealed record DetectedPathInfo(string Path);

public sealed record LegacyDumpInfo(string Path, long Bytes, DateTimeOffset ModifiedUtc)
{
    public string Kind => Path.Contains("postgres", StringComparison.OrdinalIgnoreCase) ? "PostgreSQL"
        : Path.Contains("maria", StringComparison.OrdinalIgnoreCase) || Path.Contains("mysql", StringComparison.OrdinalIgnoreCase) ? "MySQL/MariaDB"
        : Path.Contains("mongo", StringComparison.OrdinalIgnoreCase) ? "MongoDB"
        : Path.Contains("redis", StringComparison.OrdinalIgnoreCase) ? "Redis"
        : "Database dump";
}

/// <summary>Read-only inventory of backup tooling, configs, repositories and legacy dumps on one host.</summary>
public sealed class BackupInventory
{
    public IReadOnlyList<BackupToolInfo> Tools { get; init; } = [];
    public IReadOnlyList<BackupConfigInfo> Configs { get; init; } = [];
    public IReadOnlyList<string> Repositories { get; init; } = [];
    public IReadOnlyList<LegacyDumpInfo> LegacyDumps { get; init; } = [];
    public IReadOnlyList<DetectedVolumeInfo> Volumes { get; init; } = [];
    public IReadOnlyList<DetectedPathInfo> Paths { get; init; } = [];
    public IReadOnlyList<BackupTimerInfo> Timers { get; init; } = [];
    public string ResticVersion { get; init; } = "";
    public DateTimeOffset ProbedUtc { get; init; } = DateTimeOffset.UtcNow;

    public bool HasRestic => Tools.Any(t => t.Name == "restic" && t.Installed);
    public bool HasBorg => Tools.Any(t => t.Name == "borg" && t.Installed);
    public bool HasBorgmatic => Tools.Any(t => t.Name == "borgmatic" && t.Installed) || Configs.Any(c => c.Kind == "borgmatic");
    public bool HasResticProfile => Tools.Any(t => t.Name == "resticprofile" && t.Installed) || Configs.Any(c => c.Kind == "resticprofile");
    public BackupEngine? PreferredEngine => HasRestic ? BackupEngine.Restic : HasBorg ? BackupEngine.Borg : null;

    public static string Command(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Script + "\n" + ResticBackupBuilder.TimerInventory, elevation);

    /// <summary>Read-only. Config files are grepped for repository lines only; passphrases and keys are never read.</summary>
    public const string Script = """
        tool(){ p=$(command -v "$1" 2>/dev/null || true); if [ -n "$p" ]; then v=$("$1" version 2>/dev/null | head -1 | tr '|' '/'); printf '@@TOOL|%s|%s|%s\n' "$1" "$v" "$p"; else printf '@@TOOL|%s|missing|\n' "$1"; fi; }
        tool restic
        tool borg
        tool kopia
        tool rclone
        tool borgmatic
        tool resticprofile
        tool autorestic
        tool proxmox-backup-client
        for f in /etc/borgmatic/config.yaml /etc/borgmatic/config.yml /etc/borgmatic.d/*.yaml /etc/borgmatic.d/*.yml /root/.config/borgmatic/config.yaml /root/.config/borgmatic.d/*.yaml; do
          [ -f "$f" ] || continue
          repo=$(grep -E '^[[:space:]]*(repository|repo):' "$f" 2>/dev/null | head -1 | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
          printf '@@CONFIG|borgmatic|%s|%s\n' "$f" "$repo"
        done
        for f in /etc/resticprofile/profiles.toml /root/.config/resticprofile/profiles.toml /root/.resticprofile/profiles.toml; do
          [ -f "$f" ] || continue
          grep -E '^[[:space:]]*(repository|repo)[[:space:]]*=' "$f" 2>/dev/null | head -5 | while IFS= read -r line; do
            repo=$(printf '%s' "$line" | sed -E 's/^[^=]+=[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
            printf '@@CONFIG|resticprofile|%s|%s\n' "$f" "$repo"
          done
        done
        for f in /etc/autorestic/autorestic.yml /root/.autorestic.yml /root/.config/autorestic/autorestic.yml; do
          [ -f "$f" ] || continue
          grep -E '^[[:space:]]*(repository|from|to):' "$f" 2>/dev/null | head -8 | while IFS= read -r line; do
            repo=$(printf '%s' "$line" | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
            printf '@@CONFIG|autorestic|%s|%s\n' "$f" "$repo"
          done
        done
        for f in /etc/systemd/system/*.service /etc/systemd/system/*/*.service; do
          [ -f "$f" ] || continue
          grep -qEi '(restic|borg|kopia)' "$f" 2>/dev/null || continue
          script=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$f" 2>/dev/null | head -1)
          case "$script" in /*) ;; *) continue;; esac
          [ -r "$script" ] || continue
          grep -hE 'RESTIC_REPOSITORY=|BORG_REPO=|( -r |--repo[= ])' "$script" 2>/dev/null | head -3 | while IFS= read -r line; do
            value=$(printf '%s' "$line" | sed -E 's/^.*(RESTIC_REPOSITORY|BORG_REPO)=//; s/^.*( -r |--repo[= ])//; s/[;[:space:]].*$//' | tr -d '"' | cut -c1-300 | tr '|' '/')
            [ -n "$value" ] || continue
            printf '@@CONFIG|restic-unit|%s|%s\n' "$script" "$value"
          done
        done
        crontab -l 2>/dev/null | grep -Ei '(^|[^a-z])(restic|borg|kopia)[[:space:]]' | head -20 | sed 's/|/\//g' | while IFS= read -r line; do printf '@@CRON|%s\n' "$line"; done
        for f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
          [ -f "$f" ] || continue
          grep -Ei '(^|[^a-z])(restic|borg|kopia)[[:space:]]' "$f" 2>/dev/null | head -5 | sed 's/|/\//g' | while IFS= read -r line; do printf '@@CRON|%s|%s\n' "$f" "$line"; done
        done
        find /var/backups/opsdesk/databases -maxdepth 2 -type f -printf '@@LEGACY|%p|%s|%T@\n' 2>/dev/null | head -200
        if command -v docker >/dev/null 2>&1; then
          docker volume ls -q 2>/dev/null | head -64 | while IFS= read -r v; do
            [ -n "$v" ] || continue
            mp=$(docker volume inspect -f '{{.Mountpoint}}' "$v" 2>/dev/null || true)
            sz=$(du -sb "$mp" 2>/dev/null | cut -f1 || true)
            printf '@@VOLUME|%s|%s|%s\n' "$v" "${sz:-0}" "$mp"
          done
          docker ps --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | grep '^/' | sort -u | head -32 | while IFS= read -r p; do printf '@@PATH|%s\n' "$p"; done
        fi
        """;

    public static BackupInventory Parse(string? output, DateTimeOffset? now = null)
    {
        output ??= "";
        List<BackupToolInfo> tools = [];
        List<BackupConfigInfo> configs = [];
        List<string> repositories = [];
        List<LegacyDumpInfo> legacy = [];
        List<DetectedVolumeInfo> volumes = [];
        List<DetectedPathInfo> paths = [];
        List<BackupTimerInfo> timers = [];
        string resticVersion = "";

        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.StartsWith("@@TOOL|", StringComparison.Ordinal))
            {
                string[] f = line.Split('|', 4);
                if (f.Length < 4) continue;
                tools.Add(new(f[1], f[2], f[3]));
                if (f[1] == "restic" && f[2].Length > 0) resticVersion = f[2];
            }
            else if (line.StartsWith("@@CONFIG|", StringComparison.Ordinal))
            {
                string[] f = line.Split('|', 4);
                if (f.Length < 4) continue;
                configs.Add(new(f[1], f[2], f[3].Trim()));
                if (f[3].Trim().Length > 0 && !repositories.Contains(f[3].Trim(), StringComparer.Ordinal))
                    repositories.Add(f[3].Trim());
            }
            else if (line.StartsWith("@@LEGACY|", StringComparison.Ordinal))
            {
                string[] f = line.Split('|', 4);
                if (f.Length < 4) continue;
                long.TryParse(f[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long size);
                double.TryParse(f[3], NumberStyles.Float, CultureInfo.InvariantCulture, out double unix);
                if (unix <= 0) continue;
                if (DateTimeOffset.FromUnixTimeSeconds((long)unix) is { } modified)
                    legacy.Add(new(f[1], size, modified));
            }
            else if (line.StartsWith("@@VOLUME|", StringComparison.Ordinal))
            {
                string[] f = line.Split('|', 4);
                if (f.Length < 4 || f[1].Length == 0) continue;
                long.TryParse(f[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long size);
                volumes.Add(new(f[1], Math.Max(0, size), f[3]));
            }
            else if (line.StartsWith("@@PATH|", StringComparison.Ordinal))
            {
                string path = line["@@PATH|".Length..].Trim();
                if (path.StartsWith('/') && !path.Any(char.IsControl)) paths.Add(new(path));
            }
        }

        (IReadOnlyList<BackupTimerInfo> parsedTimers, _) = BackupParser.ParseInventory(output);
        timers.AddRange(parsedTimers);

        return new()
        {
            Tools = tools,
            Configs = configs.DistinctBy(c => c.Kind + "|" + c.Path + "|" + c.Repository, StringComparer.Ordinal).ToList(),
            Repositories = repositories,
            LegacyDumps = legacy.OrderByDescending(l => l.ModifiedUtc).ToList(),
            Volumes = volumes.DistinctBy(v => v.Name, StringComparer.Ordinal).ToList(),
            Paths = paths.DistinctBy(p => p.Path, StringComparer.Ordinal).ToList(),
            Timers = timers,
            ResticVersion = resticVersion,
            ProbedUtc = now ?? DateTimeOffset.UtcNow
        };
    }

    /// <summary>Human-readable discovery summary for the page subtitle / report.</summary>
    public string Summary()
    {
        var sb = new StringBuilder();
        sb.Append(HasRestic ? "restic " + StripVersion(ResticVersion) : "restic missing");
        if (HasBorg) sb.Append(" · borg");
        if (HasBorgmatic) sb.Append(" · borgmatic");
        if (HasResticProfile) sb.Append(" · resticprofile");
        if (LegacyDumps.Count > 0) sb.Append($" · {LegacyDumps.Count} legacy dump(s)");
        if (Timers.Count > 0) sb.Append($" · {Timers.Count} timer(s)");
        return sb.ToString();
    }

    private static string StripVersion(string version)
    {
        const string prefix = "restic ";
        return version.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? version[prefix.Length..] : version;
    }
}

/// <summary>Formats restic/borg snapshot listings as an indented path tree for the browse dialog.</summary>
public static class BackupTreeFormatter
{
    public static IReadOnlyList<string> Format(BackupEngine engine, string? output)
    {
        if (engine == BackupEngine.Restic)
        {
            SnapshotTreeResult tree = SnapshotTree.Parse(output);
            return tree.Nodes
                .GroupBy(n => Normalize(n.Path))
                .Select(g => g.First())
                .OrderBy(n => n.Path, StringComparer.Ordinal)
                .Select(n => Indent(Normalize(n.Path)) + (n.IsFile ? $"  ({OpsDesk.Core.Models.DiskMetric.FormatBytes(n.Size)})" : "/"))
                .ToList();
        }

        List<string> lines = [];
        foreach (string raw in (output ?? "").Split('\n'))
        {
            string line = raw.Trim();
            if (!line.StartsWith('{')) continue;
            try
            {
                using System.Text.Json.JsonDocument doc = System.Text.Json.JsonDocument.Parse(line);
                var e = doc.RootElement;
                string path = e.TryGetProperty("path", out var p) && p.ValueKind == System.Text.Json.JsonValueKind.String ? p.GetString() ?? "" : "";
                if (path.Length == 0) continue;
                long size = e.TryGetProperty("size", out var s) && s.ValueKind == System.Text.Json.JsonValueKind.Number && s.TryGetInt64(out long value) ? value : 0;
                string type = e.TryGetProperty("type", out var t) && t.ValueKind == System.Text.Json.JsonValueKind.String ? t.GetString() ?? "" : "";
                lines.Add(Indent(path) + (type == "d" || path.EndsWith('/') ? "/" : $"  ({OpsDesk.Core.Models.DiskMetric.FormatBytes(size)})"));
            }
            catch (System.Text.Json.JsonException) { }
        }
        return lines.OrderBy(l => l, StringComparer.Ordinal).ToList();
    }

    private static string Normalize(string path) => path.Replace('\\', '/').TrimStart('/');

    private static string Indent(string path)
    {
        int depth = path.Count(c => c == '/');
        return new string(' ', Math.Min(depth, 12) * 2) + path[(path.LastIndexOf('/') + 1)..];
    }
}

public static class BackupSnapshotParser
{
    public static IReadOnlyList<BackupSnapshot> Parse(BackupEngine engine, string? output)
    {
        output ??= "";
        if (engine == BackupEngine.Restic)
        {
            IReadOnlyList<ResticSnapshot> restic = BackupParser.ParseSnapshots(output);
            return restic.Select(s => new BackupSnapshot(s.Id, s.Time, s.Host, s.Tags)).ToList();
        }

        return ParseBorg(output);
    }

    private static IReadOnlyList<BackupSnapshot> ParseBorg(string output)
    {
        List<BackupSnapshot> result = [];
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.Trim();
            if (!line.StartsWith('{')) continue;
            try
            {
                using System.Text.Json.JsonDocument doc = System.Text.Json.JsonDocument.Parse(line);
                var e = doc.RootElement;
                string name = e.TryGetProperty("archive", out var a) && a.ValueKind == System.Text.Json.JsonValueKind.String ? a.GetString() ?? "" : "";
                if (name.Length == 0 && e.TryGetProperty("name", out var n) && n.ValueKind == System.Text.Json.JsonValueKind.String) name = n.GetString() ?? "";
                DateTimeOffset time = e.TryGetProperty("time", out var t) && t.ValueKind == System.Text.Json.JsonValueKind.String && t.TryGetDateTimeOffset(out DateTimeOffset dt) ? dt : default;
                if (name.Length == 0) continue;
                result.Add(new BackupSnapshot(name, time, "", []));
            }
            catch (System.Text.Json.JsonException)
            {
                // borg prints warnings on stdout; ignore them.
            }
        }

        return result.OrderByDescending(s => s.Time).ToList();
    }
}
