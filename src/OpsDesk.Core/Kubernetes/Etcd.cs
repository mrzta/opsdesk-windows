using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>One row from <c>k3s etcd-snapshot ls</c>.</summary>
public sealed record EtcdSnapshot(string Name, string Location, long Size, DateTimeOffset? Created, string Status)
{
    private static readonly Regex SafeName = new("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\\z", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public string SizeText => Size > 0 ? K8sQuantity.FormatBytes(Size) : "0 B";
    public bool IsReady => string.Equals(Status, "ready", StringComparison.OrdinalIgnoreCase);

    internal static bool IsSafeName(string? value) =>
        value is { Length: > 0 and <= 64 } && !value.Contains("..", StringComparison.Ordinal) && SafeName.IsMatch(value);

    /// <summary>Validates a snapshot base name, never a path.</summary>
    public static string ValidateName(string? value)
    {
        if (!IsSafeName(value))
            throw new ArgumentException("Snapshot name must be a safe basename segment of at most 64 characters (letters, digits, '-', '_' or '.').", nameof(value));
        return value!;
    }
}

public static partial class Kubectl
{
    /// <summary>Lists snapshots visible to this k3s server node.</summary>
    public static string EtcdSnapshots(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        K3sCommand("E etcd-snapshot ls -o json 2>&1 || E etcd-snapshot ls", elevation);

    /// <summary>Validates a snapshot base name for use by the save builder.</summary>
    public static string ValidateSnapshotName(string? value) => EtcdSnapshot.ValidateName(value);

    /// <summary>Builds an on-demand snapshot save command; the caller must confirm before executing it.</summary>
    public static string SaveEtcdSnapshot(string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string safe = ValidateSnapshotName(name);
        return K3sCommand($"E etcd-snapshot save --name {RemoteActionCommands.ShellQuote(safe)}", elevation);
    }

    /// <summary>Builds a separate on-demand prune command with an explicit retention; the caller must confirm before executing it.</summary>
    public static string PruneEtcdSnapshots(int retention, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (retention is < 1 or > 10000)
            throw new ArgumentOutOfRangeException(nameof(retention), "Snapshot retention must be 1-10000.");
        string count = retention.ToString(CultureInfo.InvariantCulture);
        return K3sCommand($"E etcd-snapshot prune --name 'on-demand' --etcd-snapshot-retention {count}", elevation);
    }

    private static string K3sCommand(string command, PrivilegeEscalationMode elevation)
    {
        string resolver = "E(){ if command -v k3s >/dev/null 2>&1; then $SUDO k3s \"$@\"; else echo \"k3s is not installed on this host\" >&2; return 127; fi; }\n";
        return Ktl(elevation) + resolver + command + " 2>&1";
    }
}

public static partial class K8sParser
{
    private static readonly Regex SnapshotSizeCreated = new("^([0-9][0-9,]*)\\s+(.+)$", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Parses structured <c>k3s etcd-snapshot ls -o json</c> output with a legacy table fallback.</summary>
    public static IReadOnlyList<EtcdSnapshot> ParseEtcdSnapshots(string? output)
    {
        var snapshots = new List<EtcdSnapshot>();
        if (string.IsNullOrWhiteSpace(output)) return snapshots;

        string? json = K8sJson.TrimJson(output);
        if (json is not null)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                if (IsSnapshotJsonRoot(doc.RootElement))
                {
                    foreach (JsonElement e in K8sJson.Items(doc.RootElement))
                    {
                        JsonElement spec = K8sJson.Obj(e, "spec");
                        JsonElement status = K8sJson.Obj(e, "status");
                        string name = K8sJson.Str(spec, "snapshotName");
                        if (!EtcdSnapshot.IsSafeName(name)) continue;

                        string created = K8sJson.Str(status, "creationTime");
                        if (created.Length == 0) created = K8sJson.Str(K8sJson.Obj(status, "error"), "time");
                        if (created.Length == 0) created = K8sJson.Str(K8sJson.Obj(e, "metadata"), "creationTimestamp");
                        snapshots.Add(new EtcdSnapshot(name, K8sJson.Str(spec, "location"),
                            SnapshotSize(K8sJson.Str(status, "size")), K8sJson.TryTime(created), SnapshotJsonStatus(status)));
                    }
                    return SortSnapshots(snapshots);
                }
            }
            catch (JsonException)
            {
                // Fall through to the legacy table parser.
            }
        }

        int nameIndex = -1, locationIndex = -1, sizeIndex = -1, createdIndex = -1, statusIndex = -1;
        bool hasStatusColumn = false;
        foreach (string raw in SnapshotLines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            string[] cells = SnapshotCells(line);
            if (cells.Length == 0) continue;

            int candidateName = SnapshotHeaderIndex(cells, "name");
            int candidateCreated = SnapshotHeaderIndex(cells, "created", "creationtime", "creationtimestamp");
            if (candidateName == 0 && candidateCreated > 0)
            {
                nameIndex = candidateName;
                createdIndex = candidateCreated;
                locationIndex = SnapshotHeaderIndex(cells, "location");
                sizeIndex = SnapshotHeaderIndex(cells, "size");
                statusIndex = SnapshotHeaderIndex(cells, "status");
                hasStatusColumn = statusIndex >= 0;
                continue;
            }

            if (nameIndex < 0 || createdIndex < 0) continue;
            int lastIndex = Math.Max(Math.Max(nameIndex, createdIndex), Math.Max(Math.Max(locationIndex, sizeIndex), statusIndex));
            if (cells.Length <= lastIndex && sizeIndex >= 0 && createdIndex == sizeIndex + 1 && cells.Length == lastIndex)
            {
                Match merged = SnapshotSizeCreated.Match(cells[sizeIndex]);
                if (merged.Success)
                    cells = cells.Take(sizeIndex).Concat([merged.Groups[1].Value, merged.Groups[2].Value]).Concat(cells.Skip(sizeIndex + 1)).ToArray();
            }
            if (cells.Length <= lastIndex) continue;
            string name = cells[nameIndex];
            if (!EtcdSnapshot.IsSafeName(name)) continue;
            DateTimeOffset? created = K8sJson.TryTime(cells[createdIndex]);
            if (created is null) continue;

            string location = locationIndex >= 0 ? cells[locationIndex] : "";
            long size = sizeIndex >= 0 ? SnapshotSize(cells[sizeIndex]) : 0;
            string status = hasStatusColumn ? cells[statusIndex] : "ready";
            snapshots.Add(new EtcdSnapshot(name, location, size, created, status));
        }

        return SortSnapshots(snapshots);
    }

    private static bool IsSnapshotJsonRoot(JsonElement root) =>
        root.ValueKind == JsonValueKind.Array || K8sJson.Value(root, "items").ValueKind == JsonValueKind.Array;

    private static string SnapshotJsonStatus(JsonElement status)
    {
        string ready = K8sJson.Str(status, "readyToUse");
        if (ready.Equals("true", StringComparison.OrdinalIgnoreCase)) return "ready";
        if (ready.Equals("false", StringComparison.OrdinalIgnoreCase)) return "failed";
        return K8sJson.Obj(status, "error").ValueKind == JsonValueKind.Object ? "failed" : "ready";
    }

    private static IReadOnlyList<EtcdSnapshot> SortSnapshots(List<EtcdSnapshot> snapshots) =>
        snapshots.OrderByDescending(s => s.Created)
            .ThenBy(s => s.Name, StringComparer.Ordinal)
            .ThenBy(s => s.Location, StringComparer.Ordinal)
            .ToList();

    private static IEnumerable<string> SnapshotLines(string output)
    {
        string bounded = output.Length > 4_000_000 ? output[..4_000_000] : output;
        foreach (string line in bounded.Split('\n').Take(20_000))
            yield return line.TrimEnd('\r');
    }

    private static string[] SnapshotCells(string line)
    {
        if (line.StartsWith('+') && line.All(c => c is '+' or '-' or '=')) return [];
        if (line.Contains('|'))
            return line.Split('|').Select(c => c.Trim()).Where(c => c.Length > 0).ToArray();

        string[] wide = Regex.Split(line, "\\s{2,}|\\t+");
        return (wide.Length == 1 ? Regex.Split(line, "\\s+") : wide)
            .Select(c => c.Trim()).Where(c => c.Length > 0).ToArray();
    }

    private static int SnapshotHeaderIndex(IReadOnlyList<string> cells, params string[] names)
    {
        for (int i = 0; i < cells.Count; i++)
        {
            string normalized = cells[i].Replace(" ", "", StringComparison.Ordinal);
            if (names.Any(name => normalized.Equals(name, StringComparison.OrdinalIgnoreCase)))
                return i;
        }
        return -1;
    }

    private static long SnapshotSize(string value)
    {
        if (long.TryParse(value, NumberStyles.AllowThousands, CultureInfo.InvariantCulture, out long size) && size >= 0)
            return size;
        return K8sQuantity.TryParse(value, out double bytes) && bytes >= 0 && bytes < 9_223_372_036_854_775_808d
            ? (long)bytes
            : 0;
    }
}
