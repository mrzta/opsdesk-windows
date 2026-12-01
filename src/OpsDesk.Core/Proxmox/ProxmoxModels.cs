using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Proxmox;

public sealed record PveGuest(
    int Vmid, string Name, string Node, string Type, string Status,
    double CpuPercent, int MaxCpu, long Mem, long MaxMem, long Disk, long MaxDisk, long Uptime, bool IsTemplate)
{
    public bool IsRunning => Status == "running";
    public bool IsLxc => Type == "lxc";
    public string Kind => IsLxc ? "LXC" : "VM";
    public double MemPercent => MaxMem > 0 ? Mem * 100.0 / MaxMem : 0;
}

public sealed record PveNode(string Name, string Status, double CpuPercent, int MaxCpu, long Mem, long MaxMem, long Uptime);

public sealed record PveStorage(string Name, string Node, string PluginType, string Content, long Used, long Total)
{
    public double UsedPercent => Total > 0 ? Used * 100.0 / Total : 0;
}

public sealed record PveTask(string UpId, string Node, string Type, string Id, string User, DateTimeOffset Start, DateTimeOffset? End, string Status)
{
    public bool Failed => Status.Length > 0 && Status != "OK" && !Status.StartsWith("WARNINGS", StringComparison.Ordinal);
    public bool Running => End is null;
}

public sealed record PveSnapshot(string Name, string Description, DateTimeOffset? Time, string Parent);

public sealed record PveInventory(IReadOnlyList<PveNode> Nodes, IReadOnlyList<PveGuest> Guests, IReadOnlyList<PveStorage> Storage);

public static class ProxmoxCommands
{
    private static readonly Regex SnapName = new("^[A-Za-z][A-Za-z0-9_-]{0,39}\\z", RegexOptions.Compiled);

    public const string Inventory = "pvesh get /cluster/resources --output-format json 2>&1";
    public const string Tasks = "pvesh get /cluster/tasks --output-format json 2>&1";
    public const string Version = "pveversion 2>&1";

    public static string InventoryCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => Elevate(Inventory, elevation);

    public static string TasksCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => Elevate(Tasks, elevation);

    // Cluster-aware pvesh paths work for guests on any node, unlike local qm/pct.
    private static string GuestPath(PveGuest g) => g.Vmid > 0
        ? $"/nodes/{Node(g.Node)}/{(g.IsLxc ? "lxc" : "qemu")}/{g.Vmid}"
        : throw new ArgumentException("Invalid VM/CT id.", nameof(g));

    public static string Snapshots(PveGuest g, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate($"pvesh get {GuestPath(g)}/snapshot --output-format json 2>&1", elevation);

    public static string Power(PveGuest g, string verb, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (verb is not ("start" or "shutdown" or "stop" or "reboot" or "suspend" or "resume"))
            throw new ArgumentException($"Unsupported action '{verb}'.", nameof(verb));
        return Elevate($"pvesh create {GuestPath(g)}/status/{verb} 2>&1 && echo OK", elevation);
    }

    public static string CreateSnapshot(PveGuest g, string name, string? description, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ValidateSnapshotName(name);
        string d = string.IsNullOrWhiteSpace(description) ? "" : $" --description {Quote(description.Trim())}";
        return Elevate($"pvesh create {GuestPath(g)}/snapshot --snapname {name}{d} 2>&1 && echo OK", elevation);
    }

    public static string RollbackSnapshot(PveGuest g, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ValidateSnapshotName(name);
        return Elevate($"pvesh create {GuestPath(g)}/snapshot/{name}/rollback 2>&1 && echo OK", elevation);
    }

    public static string DeleteSnapshot(PveGuest g, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ValidateSnapshotName(name);
        return Elevate($"pvesh delete {GuestPath(g)}/snapshot/{name} 2>&1 && echo OK", elevation);
    }

    private static string Elevate(string cmd, PrivilegeEscalationMode mode) => PrivilegeElevation.Wrap(cmd, mode);

    public static string TaskLog(PveTask t, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string upid = t.UpId ?? "";
        if (!upid.StartsWith("UPID:", StringComparison.Ordinal) || upid.Contains('/') || upid.Contains("..", StringComparison.Ordinal) || upid.Any(char.IsControl))
            throw new ArgumentException("Invalid task id.", nameof(t));
        return Elevate($"pvesh get /nodes/{Node(t.Node)}/tasks/{Quote(upid)}/log --output-format json 2>&1 | python3 -c \"import sys,json; [print(l.get('t','')) for l in json.load(sys.stdin)]\" 2>&1 | tail -n 200", elevation);
    }

    public static void ValidateSnapshotName(string name)
    {
        if (!SnapName.IsMatch(name))
            throw new ArgumentException("Snapshot names must start with a letter and use only letters, digits, '-' and '_' (max 40).", nameof(name));
    }

    private static string Node(string node)
    {
        if (node is null || !Regex.IsMatch(node, "^[A-Za-z0-9.-]+\\z") || node.Contains("..", StringComparison.Ordinal) || node.StartsWith('-'))
            throw new ArgumentException("Invalid node name.", nameof(node));
        return node;
    }

    private static string Quote(string v) => "'" + v.Replace("'", "'\"'\"'") + "'";
}

public static class ProxmoxParser
{
    public static PveInventory ParseInventory(string json)
    {
        var nodes = new List<PveNode>();
        var guests = new List<PveGuest>();
        var storage = new List<PveStorage>();

        foreach (JsonElement e in Items(json))
        {
            string type = Str(e, "type");
            switch (type)
            {
                case "node":
                    nodes.Add(new PveNode(Str(e, "node"), Str(e, "status"), Dbl(e, "cpu") * 100, (int)Lng(e, "maxcpu"),
                        Lng(e, "mem"), Lng(e, "maxmem"), Lng(e, "uptime")));
                    break;
                case "qemu" or "lxc":
                    guests.Add(new PveGuest((int)Lng(e, "vmid"), Str(e, "name"), Str(e, "node"), type, Str(e, "status"),
                        Dbl(e, "cpu") * 100, (int)Lng(e, "maxcpu"), Lng(e, "mem"), Lng(e, "maxmem"), Lng(e, "disk"), Lng(e, "maxdisk"),
                        Lng(e, "uptime"), Lng(e, "template") == 1));
                    break;
                case "storage":
                    storage.Add(new PveStorage(Str(e, "storage"), Str(e, "node"), Str(e, "plugintype"), Str(e, "content"), Lng(e, "disk"), Lng(e, "maxdisk")));
                    break;
            }
        }

        return new PveInventory(nodes, guests.OrderBy(g => g.Vmid).ToList(), storage.OrderBy(s => s.Name).ToList());
    }

    public static IReadOnlyList<PveTask> ParseTasks(string json, int limit = 30)
    {
        return Items(json)
            .Select(e => new PveTask(Str(e, "upid"), Str(e, "node"), Str(e, "type"), Str(e, "id"), Str(e, "user"),
                Unix(Lng(e, "starttime")),
                e.TryGetProperty("endtime", out JsonElement end) && end.ValueKind == JsonValueKind.Number ? Unix(end.GetInt64()) : null,
                Str(e, "status")))
            .OrderByDescending(t => t.Start)
            .Take(limit)
            .ToList();
    }

    public static IReadOnlyList<PveSnapshot> ParseSnapshots(string json)
    {
        return Items(json)
            .Where(e => Str(e, "name") != "current")
            .Select(e => new PveSnapshot(Str(e, "name"), Str(e, "description"),
                e.TryGetProperty("snaptime", out JsonElement t) && t.ValueKind == JsonValueKind.Number ? Unix(t.GetInt64()) : null,
                Str(e, "parent")))
            .OrderBy(s => s.Time)
            .ToList();
    }

    private static List<JsonElement> Items(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(Trim(json ?? ""));
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return [];
            return doc.RootElement.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object).Select(e => e.Clone()).ToList();
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static DateTimeOffset Unix(long seconds) =>
        seconds is >= -62135596800 and <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(seconds) : DateTimeOffset.UnixEpoch;

    // pvesh can print warnings before the JSON; JSON starts on the first line that begins with [ or {.
    private static string Trim(string text)
    {
        int pos = 0;
        while (pos < text.Length)
        {
            int eol = text.IndexOf('\n', pos);
            int end = eol < 0 ? text.Length : eol;
            string line = text[pos..end].TrimStart();
            if (line.StartsWith('[') || line.StartsWith('{'))
                return text[pos..];
            if (eol < 0) break;
            pos = eol + 1;
        }

        return text;
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) ? v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString() : "";

    private static long Lng(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? (long)v.GetDouble() : 0;

    private static double Dbl(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : 0;
}
