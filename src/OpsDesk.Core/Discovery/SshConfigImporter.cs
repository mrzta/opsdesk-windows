using OpsDesk.Core.Models;

namespace OpsDesk.Core.Discovery;

public enum DiscoverySource { SshConfig, KnownHosts, LanScan }

public sealed record DiscoveredHost(
    string Name,
    string Hostname,
    int Port,
    string Username,
    string? KeyPath,
    DiscoverySource Source,
    string? Note = null,
    IReadOnlyList<int>? OpenPorts = null,
    string? ProxyJump = null)
{
    public HostConfig ToHostConfig(string group = "Discovered", string? fallbackKeyPath = null)
    {
        var cfg = new HostConfig
        {
            Name = Name,
            Group = group,
            Hostname = Hostname,
            Port = Port,
            Username = Username,
            ProxyJump = string.IsNullOrWhiteSpace(ProxyJump) ? null : ProxyJump.Trim()
        };
        if (!string.IsNullOrWhiteSpace(KeyPath))
            cfg.PrivateKeyPath = KeyPath;
        else if (!string.IsNullOrWhiteSpace(fallbackKeyPath))
            cfg.PrivateKeyPath = fallbackKeyPath;
        else
            cfg.PrivateKeyPath = SshKeyScanner.AutoTryPath;
        return cfg;
    }

    public string Key => $"{Hostname.ToLowerInvariant()}:{Port}";
}

/// <summary>Reads OpenSSH client configuration and known_hosts so existing servers can be imported.</summary>
public static class SshConfigImporter
{
    private sealed class Block
    {
        public List<string> Aliases { get; } = [];
        public List<string> IdentityFiles { get; } = [];
        public string? HostName, User, ProxyJump;
        public int? Port;
    }

    private const int MaxInputChars = 5_000_000;

    // Hostnames/users come from files the user may not have written; keep out option-like or control-character values.
    private static bool SafeName(string s) =>
        s.Length is > 0 and <= 255 && s[0] != '-' && !s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c));

    public static List<DiscoveredHost> ParseConfig(string text, string? defaultUser = null)
    {
        var blocks = new List<Block>();
        Block? current = null;
        bool inMatch = false;
        if (text.Length > MaxInputChars) text = text[..MaxInputChars];

        foreach (string raw in text.Replace("\r", "").Split('\n'))
        {
            string line = StripComment(raw).Trim();
            if (line.Length == 0 || line.Length > 4096) continue;

            (string key, string value) = SplitKeyValue(line);
            if (key.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                inMatch = false;
                current = new Block();
                current.Aliases.AddRange(SplitArgs(value).Take(64));
                blocks.Add(current);
                continue;
            }
            if (key.Equals("Match", StringComparison.OrdinalIgnoreCase)) { inMatch = true; continue; }
            if (inMatch) continue;

            if (current is null)
            {
                current = new Block { Aliases = { "*" } };
                blocks.Add(current);
            }

            switch (key.ToLowerInvariant())
            {
                case "hostname": current.HostName ??= Unquote(value); break;
                case "user": current.User ??= Unquote(value); break;
                case "port": if (int.TryParse(value, out int p) && p is > 0 and <= 65535) current.Port ??= p; break;
                case "identityfile":
                    string idFile = Unquote(value);
                    if (idFile.Length > 0 && !current.IdentityFiles.Contains(idFile, StringComparer.OrdinalIgnoreCase))
                        current.IdentityFiles.Add(idFile);
                    break;
                case "proxyjump": current.ProxyJump ??= Unquote(value); break;
            }
        }

        // "Host *" supplies defaults for anything the specific block did not set (OpenSSH uses first-match-wins).
        Block[] wildcard = blocks.Where(b => b.Aliases.Contains("*")).ToArray();
        string? defUser = wildcard.Select(b => b.User).FirstOrDefault(u => u is not null) ?? defaultUser;
        int defPort = wildcard.Select(b => b.Port).FirstOrDefault(p => p is not null) ?? 22;
        List<string> defKeys = wildcard.SelectMany(b => b.IdentityFiles).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var result = new List<DiscoveredHost>();
        foreach (Block b in blocks)
        {
            foreach (string alias in b.Aliases)
            {
                if (alias.Length == 0 || alias.StartsWith('!') || alias.Contains('*') || alias.Contains('?')) continue;
                string host = b.HostName?.Replace("%h", alias) ?? alias;
                string user = b.User ?? defUser ?? "root";
                if (!SafeName(host) || !SafeName(alias) || !SafeName(user)) continue;
                List<string> keys = b.IdentityFiles.Count > 0 ? b.IdentityFiles : defKeys;
                string? keySpec = keys.Count == 0 ? null : string.Join(";", keys);
                result.Add(new DiscoveredHost(
                    alias,
                    host,
                    b.Port ?? defPort,
                    user,
                    keySpec,
                    DiscoverySource.SshConfig,
                    b.ProxyJump is null ? null : $"Via jump host {b.ProxyJump}",
                    ProxyJump: b.ProxyJump));
            }
        }
        return result;
    }

    /// <summary>Plain (non-hashed) entries only; hashed hosts cannot be reversed by design.</summary>
    public static List<DiscoveredHost> ParseKnownHosts(string text, string? defaultUser = null)
    {
        var result = new List<DiscoveredHost>();
        if (text.Length > MaxInputChars) text = text[..MaxInputChars];
        foreach (string raw in text.Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.Length > 8192 || line[0] is '#' or '|' or '@') continue;

            string hostField = line.Split([' ', '\t'], 2)[0];
            foreach (string entry in hostField.Split(','))
            {
                string host = entry;
                int port = 22;
                if (host.StartsWith('['))
                {
                    int close = host.IndexOf(']');
                    if (close < 0) continue;
                    if (host.Length > close + 2 && host[close + 1] == ':')
                    {
                        if (!int.TryParse(host[(close + 2)..], out int p) || p is < 1 or > 65535) continue;
                        port = p;
                    }
                    host = host[1..close];
                }
                if (!SafeName(host) || host.Contains('*') || host.Contains('?') || host.StartsWith('!')) continue;
                result.Add(new DiscoveredHost(host, host, port, defaultUser ?? "root", null, DiscoverySource.KnownHosts,
                    "From known_hosts - confirm the username"));
            }
        }
        return result;
    }

    public static List<DiscoveredHost> Merge(params IEnumerable<DiscoveredHost>[] sources)
    {
        var map = new Dictionary<string, DiscoveredHost>();
        foreach (DiscoveredHost h in sources.SelectMany(s => s))
            if (!map.ContainsKey(h.Key)) map[h.Key] = h;
        return map.Values.ToList();
    }

    private static string StripComment(string line)
    {
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '"') quoted = !quoted;
            else if (line[i] == '#' && !quoted) return line[..i];
        }
        return line;
    }

    private static (string, string) SplitKeyValue(string line)
    {
        int i = 0;
        while (i < line.Length && !char.IsWhiteSpace(line[i]) && line[i] != '=') i++;
        string key = line[..i];
        string rest = line[i..].TrimStart();
        if (rest.StartsWith('=')) rest = rest[1..].TrimStart();
        return (key, rest);
    }

    private static IEnumerable<string> SplitArgs(string value)
    {
        var parts = new List<string>();
        var sb = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (char c in value)
        {
            if (c == '"') quoted = !quoted;
            else if (char.IsWhiteSpace(c) && !quoted) { if (sb.Length > 0) { parts.Add(sb.ToString()); sb.Clear(); } }
            else sb.Append(c);
        }
        if (sb.Length > 0) parts.Add(sb.ToString());
        return parts;
    }

    private static string Unquote(string v) => v.Trim().Trim('"');
}
