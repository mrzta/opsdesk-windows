using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Discovery;

public sealed record ImportResult(List<HostConfig> Merged, int Added, int Skipped);

/// <summary>
/// Moves host definitions between machines. Exports never contain secrets: DPAPI blobs are machine/user bound
/// and useless elsewhere, and KeePass entry paths can reveal personal structure.
/// </summary>
public static class HostsTransfer
{
    private const string Format = "opsdesk-hosts";

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private sealed class Envelope
    {
        public string Format { get; set; } = "";
        public int Version { get; set; } = 1;
        public List<ExportedHost> Hosts { get; set; } = [];
    }

    private sealed class ExportedHost
    {
        public string Name { get; set; } = "";
        public string Group { get; set; } = "Default";
        public string Hostname { get; set; } = "";
        public int Port { get; set; } = 22;
        public string Username { get; set; } = "root";
        public HostAuthMethod AuthMethod { get; set; }
        public string? PrivateKeyPath { get; set; }
        public PrivilegeEscalationMode ElevationMode { get; set; }
        public string? ProxyJump { get; set; }
    }

    public static string Export(IEnumerable<HostConfig> hosts)
    {
        var env = new Envelope
        {
            Format = Format,
            Hosts = hosts.Select(h => new ExportedHost
            {
                Name = h.Name, Group = h.Group, Hostname = h.Hostname, Port = h.Port,
                Username = h.Username, AuthMethod = h.AuthMethod, PrivateKeyPath = h.PrivateKeyPath,
                ElevationMode = h.ElevationMode, ProxyJump = h.ProxyJump
            }).ToList()
        };
        return JsonSerializer.Serialize(env, Options);
    }

    public static ImportResult Import(string json, IEnumerable<HostConfig> existing)
    {
        Envelope? env;
        try { env = JsonSerializer.Deserialize<Envelope>(json, Options); }
        catch (JsonException ex) { throw new FormatException("This is not a valid OpsDesk hosts file.", ex); }
        if (env is null || !string.Equals(env.Format, Format, StringComparison.Ordinal))
            throw new FormatException("This is not an OpsDesk hosts export.");

        List<ExportedHost> entries = (env.Hosts ?? []).Where(h => h is not null).ToList();
        List<ExportedHost> valid = entries.Where(IsValid).ToList();
        int invalid = entries.Count - valid.Count;

        ImportResult res = Add(existing, valid
            .Select(h => new HostConfig
            {
                Name = string.IsNullOrWhiteSpace(h.Name) ? h.Hostname : h.Name,
                Group = string.IsNullOrWhiteSpace(h.Group) ? "Default" : h.Group,
                Hostname = h.Hostname.Trim(),
                Port = h.Port is > 0 and <= 65535 ? h.Port : 22,
                Username = string.IsNullOrWhiteSpace(h.Username) ? "root" : h.Username,
                AuthMethod = h.AuthMethod,
                PrivateKeyPath = string.IsNullOrWhiteSpace(h.PrivateKeyPath) ? "~/.ssh/id_ed25519" : h.PrivateKeyPath,
                ElevationMode = h.ElevationMode,
                ProxyJump = string.IsNullOrWhiteSpace(h.ProxyJump) ? null : h.ProxyJump.Trim()
            }));
        return res with { Skipped = res.Skipped + invalid };
    }

    private static bool Safe(string? s, bool allowSpace = false)
    {
        if (s is null) return true;
        foreach (char c in s)
            if (char.IsControl(c) || (!allowSpace && char.IsWhiteSpace(c))) return false;
        return true;
    }

    private static bool IsValid(ExportedHost h)
    {
        if (string.IsNullOrWhiteSpace(h.Hostname)) return false;
        string host = h.Hostname.Trim();
        if (host.StartsWith('-') || !Safe(host)) return false;
        if (!string.IsNullOrWhiteSpace(h.Username) && (h.Username.StartsWith('-') || !Safe(h.Username))) return false;
        if (!string.IsNullOrWhiteSpace(h.ProxyJump) && (h.ProxyJump.Trim().StartsWith('-') || !Safe(h.ProxyJump.Trim()))) return false;
        if (!string.IsNullOrWhiteSpace(h.PrivateKeyPath) && (h.PrivateKeyPath.Trim().StartsWith('-') || !Safe(h.PrivateKeyPath, true))) return false;
        if (!Safe(h.Name, true) || !Safe(h.Group, true)) return false;
        return Enum.IsDefined(h.AuthMethod) && Enum.IsDefined(h.ElevationMode);
    }

    /// <summary>Adds hosts whose hostname+port+user are not already present.</summary>
    public static ImportResult Add(IEnumerable<HostConfig> existing, IEnumerable<HostConfig> incoming)
    {
        List<HostConfig> merged = existing.ToList();
        var seen = new HashSet<string>(merged.Select(Key), StringComparer.OrdinalIgnoreCase);
        int added = 0, skipped = 0;
        foreach (HostConfig h in incoming)
        {
            if (seen.Add(Key(h))) { merged.Add(h); added++; }
            else skipped++;
        }
        return new ImportResult(merged, added, skipped);
    }

    private static string Key(HostConfig h) => $"{h.Username}@{h.Hostname}:{h.Port}";
}
