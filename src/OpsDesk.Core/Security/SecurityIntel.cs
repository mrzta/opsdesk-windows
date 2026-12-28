using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

public enum SecSeverity { Info, Warning, Critical }

public sealed record CrowdSecAlert(string Scenario, string SourceIp, string Country, string As, int Events, DateTimeOffset Start, DateTimeOffset Stop);

public sealed record SshdPosture(
    IReadOnlyDictionary<string, string> Values,
    IReadOnlyList<string> WeakAlgorithms,
    IReadOnlyList<string> Problems);

public sealed record AuthorizedKey(string User, string Type, int Bits, string Fingerprint, string Comment, string Options, bool IsRoot)
{
    public IReadOnlyList<string> Flags
    {
        get
        {
            var f = new List<string>();
            if (Type.Equals("ssh-dss", StringComparison.OrdinalIgnoreCase)) f.Add("DSA key");
            if (Type.Equals("ssh-rsa", StringComparison.OrdinalIgnoreCase) && Bits is > 0 and < 2048) f.Add("RSA below 2048 bits");
            if (Comment.Length == 0) f.Add("No comment");
            if (IsRoot) f.Add("Root access");
            return f;
        }
    }
}

public enum PauseState { Active, Paused }

/// <summary>Enforcement pause with a mandatory auto-resume (15 min default, 4 h max).</summary>
public sealed record PauseWindow(PauseState State, DateTimeOffset? ResumeAt)
{
    public static readonly TimeSpan Default = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan Max = TimeSpan.FromHours(4);

    public static PauseWindow Running => new(PauseState.Active, null);

    public PauseWindow Pause(DateTimeOffset now, TimeSpan? duration = null)
    {
        TimeSpan d = duration ?? Default;
        if (d <= TimeSpan.Zero) d = Default;
        if (d > Max) d = Max;
        return new PauseWindow(PauseState.Paused, now + d);
    }

    public PauseWindow Resume() => Running;

    /// <summary>Returns the resumed state once the timer has elapsed.</summary>
    public PauseWindow Tick(DateTimeOffset now) => State == PauseState.Paused && ResumeAt is { } r && now >= r ? Running : this;
}

public sealed record RotationStep(string Host, string Action, string Detail, bool Verifies);

public static class SecurityIntel
{
    public static IReadOnlyList<CrowdSecAlert> ParseAlerts(string? json)
    {
        var list = new List<CrowdSecAlert>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;
            foreach (JsonElement a in doc.RootElement.EnumerateArray())
            {
                if (a.ValueKind != JsonValueKind.Object) continue;
                JsonElement src = a.TryGetProperty("source", out JsonElement s) && s.ValueKind == JsonValueKind.Object ? s : default;
                list.Add(new CrowdSecAlert(
                    Str(a, "scenario"), Str(src, "ip", "value"), Str(src, "cn"), Str(src, "as_name"),
                    a.TryGetProperty("events_count", out JsonElement e) && e.TryGetInt32(out int n) ? n : 0,
                    Time(a, "start_at"), Time(a, "stop_at")));
            }
        }
        catch (JsonException) { }
        return list;
    }

    private static string Str(JsonElement o, params string[] names)
    {
        if (o.ValueKind != JsonValueKind.Object) return "";
        foreach (string n in names)
            if (o.TryGetProperty(n, out JsonElement v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } t) return t;
        return "";
    }

    private static DateTimeOffset Time(JsonElement o, string name) =>
        DateTimeOffset.TryParse(Str(o, name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset t) ? t : DateTimeOffset.MinValue;

    public static IReadOnlyList<(string Scenario, int Count)> TopScenarios(IEnumerable<CrowdSecAlert> alerts, int take = 5) =>
        alerts.GroupBy(a => a.Scenario).Select(g => (g.Key, g.Count())).OrderByDescending(x => x.Item2).Take(take).ToList();

    /// <summary>Spike when decisions in the last hour exceed 3x the 7-day hourly average (minimum 5 to avoid noise).</summary>
    public static bool IsAttackSpike(IReadOnlyList<DateTimeOffset> localDecisionTimes, DateTimeOffset now)
    {
        int lastHour = localDecisionTimes.Count(t => t > now.AddHours(-1) && t <= now);
        int week = localDecisionTimes.Count(t => t > now.AddDays(-7) && t <= now);
        double avg = week / (7.0 * 24);
        return lastHour >= 5 && lastHour > 3 * avg;
    }

    public static (int Outdated, int Tainted) ParseHub(string? json)
    {
        int outdated = 0, tainted = 0;
        if (string.IsNullOrWhiteSpace(json)) return (0, 0);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            // cscli >=1.5 returns { "collections": [ {name,status,...} ], ... }; older returns an array.
            IEnumerable<JsonElement> items = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray()
                : doc.RootElement.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array).SelectMany(p => p.Value.EnumerateArray());
            foreach (JsonElement i in items)
            {
                string status = Str(i, "status");
                if (status.Contains("update", StringComparison.OrdinalIgnoreCase)) outdated++;
                if (status.Contains("tainted", StringComparison.OrdinalIgnoreCase)) tainted++;
            }
        }
        catch (JsonException) { }
        return (outdated, tainted);
    }

    // ---------- sshd -T ----------

    private static readonly string[] WeakTokens =
        ["3des", "arcfour", "blowfish", "cast128", "-cbc", "hmac-md5", "hmac-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "ssh-dss"];

    public static SshdPosture ParseSshd(string? output)
    {
        if (RustCore.TryParseSshd(output, out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                JsonElement root = document.RootElement;
                var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (root.TryGetProperty("values", out JsonElement valuesJson) && valuesJson.ValueKind == JsonValueKind.Object)
                    foreach (JsonProperty property in valuesJson.EnumerateObject())
                        values[property.Name] = property.Value.GetString() ?? string.Empty;
                var weak = new List<string>();
                if (root.TryGetProperty("weak", out JsonElement weakJson) && weakJson.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement item in weakJson.EnumerateArray())
                        weak.Add(item.GetString() ?? string.Empty);
                var problems = new List<string>();
                if (root.TryGetProperty("problems", out JsonElement problemsJson) && problemsJson.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement item in problemsJson.EnumerateArray())
                        problems.Add(item.GetString() ?? string.Empty);
                return new SshdPosture(values, weak, problems);
            }
            catch (JsonException) { }
        }

        var v = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in (output ?? "").Split('\n'))
        {
            string l = raw.Trim();
            int sp = l.IndexOf(' ');
            if (sp <= 0) continue;
            string key = l[..sp];
            if (!Regex.IsMatch(key, "^[A-Za-z0-9]+$")) continue;
            v[key] = l[(sp + 1)..].Trim();
        }
        return Evaluate(v);
    }

    public static SshdPosture Evaluate(IReadOnlyDictionary<string, string> source)
    {
        var v = source as Dictionary<string, string> ?? new Dictionary<string, string>(source, StringComparer.OrdinalIgnoreCase);
                var weak = new List<string>();
                foreach (string k in new[] { "ciphers", "kexalgorithms", "macs", "hostkeyalgorithms" })
            if (v.TryGetValue(k, out string? val))
                weak.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Where(a => WeakTokens.Any(w => a.Contains(w, StringComparison.OrdinalIgnoreCase))).Distinct());
        var problems = new List<string>();
        if (v.TryGetValue("permitrootlogin", out string? prl) && prl is "yes")
            problems.Add("Root login with a password is allowed (PermitRootLogin yes).");
        if (v.TryGetValue("passwordauthentication", out string? pw) && pw is "yes")
            problems.Add("Password authentication is enabled.");
        if (v.TryGetValue("kbdinteractiveauthentication", out string? kb) && kb is "yes")
            problems.Add("Keyboard-interactive authentication is enabled.");
        if (v.TryGetValue("maxauthtries", out string? mt) && int.TryParse(mt, out int tries) && tries > 4)
            problems.Add($"MaxAuthTries is {tries}.");
        if (weak.Count > 0) problems.Add("Weak algorithms offered: " + string.Join(", ", weak.Take(6)));
        return new SshdPosture(v, weak, problems);
    }

    public static bool SshHardened(SshdPosture p) => p.Problems.Count == 0;

    // ---------- authorized_keys ----------

    private static readonly HashSet<string> KeyTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com" // allowlist: OpenSSH algorithm names
    };

    /// <summary>Parses one user's authorized_keys. Only the public part is ever kept; fingerprint is SHA256 of the key blob.</summary>
    public static IReadOnlyList<AuthorizedKey> ParseAuthorizedKeys(string user, string? text)
    {
        var list = new List<AuthorizedKey>();
        foreach (string raw in (text ?? "").Split('\n'))
        {
            string l = raw.Trim();
            if (l.Length == 0 || l[0] == '#') continue;
            string[] parts = l.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            int ti = Array.FindIndex(parts, p => KeyTypes.Contains(p));
            if (ti < 0 || ti + 1 >= parts.Length) continue;
            byte[] blob;
            try { blob = Convert.FromBase64String(parts[ti + 1]); }
            catch (FormatException) { continue; }
            string fp = "SHA256:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(blob)).TrimEnd('=');
            string comment = string.Join(' ', parts.Skip(ti + 2));
            string options = ti > 0 ? string.Join(' ', parts.Take(ti)) : "";
            list.Add(new AuthorizedKey(user, parts[ti], KeyBits(parts[ti], blob), fp, comment, options, user == "root"));
        }
        return list;
    }

    private static int KeyBits(string type, byte[] blob)
    {
        if (type.StartsWith("ssh-ed25519", StringComparison.OrdinalIgnoreCase) || type.StartsWith("sk-ssh-ed25519", StringComparison.OrdinalIgnoreCase)) return 256;
        if (type.StartsWith("ecdsa", StringComparison.OrdinalIgnoreCase) || type.StartsWith("sk-ecdsa", StringComparison.OrdinalIgnoreCase))
            return type.Contains("nistp521", StringComparison.Ordinal) ? 521 : type.Contains("nistp384", StringComparison.Ordinal) ? 384 : 256;
        if (type is "ssh-rsa") return RsaModulusBits(blob);
        return 0;
    }

    private static bool ReadLen(byte[] b, ref int o, out int len)
    {
        len = 0;
        if (o + 4 > b.Length) return false;
        len = (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
        o += 4;
        if (len < 0 || o + len > b.Length) return false;
        o += len;
        return true;
    }

    private static int RsaModulusBits(byte[] b)
    {
        int o = 0;
        if (!ReadLen(b, ref o, out _) || !ReadLen(b, ref o, out _)) return 0;
        if (o + 4 > b.Length) return 0;
        int len = (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
        o += 4;
        if (len <= 0 || o + len > b.Length) return 0;
        int start = o;
        while (start < o + len && b[start] == 0) start++;
        int bytes = o + len - start;
        if (bytes == 0) return 0;
        int topBits = 8 - System.Numerics.BitOperations.LeadingZeroCount((uint)b[start]) + 24;
        return (bytes - 1) * 8 + topBits;
    }

    /// <summary>Keys present on several hosts (key reuse). Input: host -> keys.</summary>
    public static IReadOnlyList<(string Fingerprint, IReadOnlyList<string> Hosts)> DuplicateKeys(IReadOnlyDictionary<string, IReadOnlyList<AuthorizedKey>> byHost, int minHosts = 3) =>
        byHost.SelectMany(kv => kv.Value.Select(k => (k.Fingerprint, Host: kv.Key)))
            .GroupBy(x => x.Fingerprint)
            .Where(g => g.Select(x => x.Host).Distinct().Count() >= minHosts)
            .Select(g => (g.Key, (IReadOnlyList<string>)g.Select(x => x.Host).Distinct().OrderBy(h => h, StringComparer.OrdinalIgnoreCase).ToList()))
            .ToList();

    /// <summary>"Where is this key?" lookup by fingerprint, or by a pasted public key line.</summary>
    public static IReadOnlyList<(string Host, AuthorizedKey Key)> WhereIsKey(IReadOnlyDictionary<string, IReadOnlyList<AuthorizedKey>> byHost, string query)
    {
        string q = query.Trim();
        if (q.Length == 0) return [];
        if (!q.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase))
        {
            AuthorizedKey? parsed = ParseAuthorizedKeys("", q).FirstOrDefault();
            if (parsed is not null) q = parsed.Fingerprint;
        }
        return byHost.SelectMany(kv => kv.Value.Where(k => k.Fingerprint.Equals(q, StringComparison.Ordinal)).Select(k => (kv.Key, k))).ToList();
    }

    // ---------- key rotation plan ----------

    /// <summary>Ordered plan: deploy new -> verify login with new -> remove old. Removal is only planned after verification per host.</summary>
    public static IReadOnlyList<RotationStep> BuildRotationPlan(IEnumerable<string> hosts, string oldFingerprint, string newFingerprint)
    {
        var steps = new List<RotationStep>();
        List<string> hs = hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (string h in hs)
        {
            steps.Add(new RotationStep(h, "Deploy", $"Append the new public key ({newFingerprint}) to authorized_keys.", false));
            steps.Add(new RotationStep(h, "Verify", "Open a new SSH session using only the new key. Stop for this host if it fails.", true));
            steps.Add(new RotationStep(h, "Remove old", $"Remove {oldFingerprint} from authorized_keys; restore the backup if the next login fails.", false));
        }
        return steps;
    }

    // ---------- attention ----------

    public sealed record SecurityIssue(string Tag, string Host, SecSeverity Severity, string Title);

    public sealed record HostSecurityInput(
        string Host, bool Scanned, DateTimeOffset? LastScan, int Critical, int High, bool EnforcementPaused,
        IReadOnlyList<(string Name, bool Stale)> Bouncers, bool CapiDisconnected, int HubOutdated, bool AttackSpike,
        IReadOnlyList<(int Port, bool Db)> PublicAdminPorts);

    public static IReadOnlyList<SecurityIssue> BuildIssues(HostSecurityInput h, DateTimeOffset now)
    {
        var l = new List<SecurityIssue>();
        if (!h.Scanned) l.Add(new($"sec:{h.Host}:unscanned", h.Host, SecSeverity.Warning, "Not scanned"));
        else if (h.LastScan is { } ls && now - ls > TimeSpan.FromDays(7)) l.Add(new($"sec:{h.Host}:stale", h.Host, SecSeverity.Warning, "Scan stale"));
        if (h.Critical > 0) l.Add(new($"sec:{h.Host}:critical", h.Host, SecSeverity.Critical, $"{h.Critical} critical finding(s)"));
        if (h.High > 0) l.Add(new($"sec:{h.Host}:high", h.Host, SecSeverity.Warning, $"{h.High} high finding(s)"));
        if (h.EnforcementPaused) l.Add(new($"sec:{h.Host}:paused", h.Host, SecSeverity.Critical, "Intrusion prevention is paused"));
        foreach ((string name, bool stale) in h.Bouncers)
            if (stale) l.Add(new($"sec:{h.Host}:bouncer:{name}", h.Host, SecSeverity.Critical, $"Bouncer {name} has not pulled for over 5 minutes"));
        if (h.CapiDisconnected) l.Add(new($"sec:{h.Host}:capi", h.Host, SecSeverity.Warning, "CrowdSec community API is disconnected"));
        if (h.HubOutdated > 0) l.Add(new($"sec:{h.Host}:hub", h.Host, SecSeverity.Info, $"{h.HubOutdated} hub item(s) outdated"));
        if (h.AttackSpike) l.Add(new($"sec:{h.Host}:spike", h.Host, SecSeverity.Info, "Spike in local attacks"));
        foreach ((int port, bool db) in h.PublicAdminPorts)
            l.Add(new($"sec:{h.Host}:port:{port}", h.Host, db ? SecSeverity.Critical : SecSeverity.Warning, $"{(db ? "Database" : "Admin")} port {port} is public"));
        return l;
    }
}
