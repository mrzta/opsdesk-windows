using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml.Linq;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Secrets;

public sealed record KeePassAttachmentInfo(string Name, string SizeDisplay);

public sealed record KeePassEntryDetails(
    string Path,
    string Title,
    string UserName,
    string Password,
    string Url,
    string Notes,
    IReadOnlyDictionary<string, string> CustomAttributes,
    IReadOnlyList<KeePassAttachmentInfo> Attachments);

public sealed record KeePassEntrySummary(
    string FullPath,
    string GroupPath,
    string Title,
    string UserName,
    string Url,
    bool? HasPassword,
    bool HasNotes,
    int AttachmentCount,
    IReadOnlyList<string> AttachmentNames,
    int CustomAttributeCount,
    bool IsInRecycleBin);

public sealed record KeePassCliStatus(
    bool Found,
    string ResolvedPath,
    bool IsCustomPath,
    bool DbFileExists,
    bool KeyFileExists);

public interface IKeePassLookup
{
    /// <summary>Returns the entry's password, asking for the master password if needed.</summary>
    Task<string?> GetPasswordAsync(string entry, CancellationToken ct = default);

    /// <summary>Returns a previously fetched password without any prompting or process launch.</summary>
    string? GetCached(string entry);
}

public sealed class KeePassSettings
{
    public string DbPath { get; set; } = "";
    public string? KeyFilePath { get; set; }
    public string? CliPath { get; set; }
    public bool RememberMaster { get; set; }

    /// <summary>DPAPI-protected master password, only present when RememberMaster is on.</summary>
    public string? ProtectedMaster { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(KeePassSettings))]
internal partial class KeePassJsonContext : JsonSerializerContext;

public sealed class KeePassException(string message, bool wrongMaster = false) : Exception(message)
{
    public bool WrongMaster { get; } = wrongMaster;
}

public delegate Task<(int ExitCode, string StdOut, string StdErr)> KeePassRunner(
    IReadOnlyList<string> args, string stdin, CancellationToken ct);

/// <summary>Reads credentials from a KeePass database through keepassxc-cli. Passwords are only cached in memory.</summary>
public sealed class KeePassService : IKeePassLookup
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan DeclineCooldown = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan CliTimeout = TimeSpan.FromSeconds(30);

    private readonly ISecretProtector _protector;
    private readonly string _path;
    private readonly KeePassRunner _run;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _stateLock = new();
    private readonly object _saveLock = new();
    private readonly Dictionary<string, (SecretBuffer Value, DateTimeOffset Expires)> _cache = new(StringComparer.Ordinal);
    private (IReadOnlyList<KeePassEntrySummary> Items, DateTimeOffset Expires)? _summariesCache;
    private SecretBuffer? _masterBuf;

    // The master password is held as zeroable bytes; this view hands out a short-lived string on demand.
    private string? Master
    {
        get => _masterBuf?.Reveal();
        set
        {
            SecretBuffer? old = _masterBuf;
            _masterBuf = value is null ? null : SecretBuffer.From(value);
            old?.Dispose();
        }
    }
    private bool _unlockedNoPassword;
    private DateTimeOffset _declinedUntil;

    public KeePassSettings Settings { get; private set; }

    /// <summary>Set by the UI. Returns the master password (optionally to remember) or null when the user cancels.</summary>
    public Func<CancellationToken, Task<(string Master, bool Remember)?>>? PromptForMaster { get; set; }

    public event Action? Changed;

    public KeePassService(ISecretProtector protector, string? settingsPath = null, KeePassRunner? runner = null)
    {
        _protector = protector;
        _path = settingsPath ?? AppDataPaths.Combine("keepass.json");
        _run = runner ?? RunCliAsync;
        Settings = Load();
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Settings.DbPath);
    public bool HasMasterRemembered => !string.IsNullOrEmpty(Settings.ProtectedMaster);
    public bool IsUnlocked
    {
        get { lock (_stateLock) return _masterBuf is not null || _unlockedNoPassword; }
    }

    public string? GetCached(string entry)
    {
        lock (_stateLock)
            return _cache.TryGetValue(entry, out var c) && c.Expires > DateTimeOffset.UtcNow ? c.Value.Reveal() : null;
    }

    private void CachePut(string entry, string value)
    {
        lock (_stateLock)
        {
            if (_cache.Remove(entry, out var old)) old.Value.Dispose();
            _cache[entry] = (SecretBuffer.From(value), DateTimeOffset.UtcNow + CacheTtl);
        }
    }

    private void SetSummaries(IReadOnlyList<KeePassEntrySummary> items)
    {
        lock (_stateLock)
            _summariesCache = (items, DateTimeOffset.UtcNow + CacheTtl);
    }

    private void ClearCaches()
    {
        lock (_stateLock)
        {
            foreach (var e in _cache.Values) e.Value.Dispose();
            _cache.Clear();
            _summariesCache = null;
        }
    }

    public IReadOnlyList<KeePassEntrySummary>? GetCachedSummaries(bool includeRecycleBin = false)
    {
        (IReadOnlyList<KeePassEntrySummary> Items, DateTimeOffset Expires)? snapshot;
        lock (_stateLock) snapshot = _summariesCache;

        if (snapshot is not { } c || c.Expires <= DateTimeOffset.UtcNow)
            return null;

        return includeRecycleBin
            ? c.Items
            : c.Items.Where(e => !e.IsInRecycleBin).ToList();
    }

    public KeePassCliStatus CheckEnvironment()
    {
        (bool found, string resolved, bool isCustom) = FindCliExecutable();
        bool dbExists = !string.IsNullOrWhiteSpace(Settings.DbPath) && File.Exists(Settings.DbPath);
        bool keyExists = string.IsNullOrWhiteSpace(Settings.KeyFilePath) || File.Exists(Settings.KeyFilePath);
        return new KeePassCliStatus(found, resolved, isCustom, dbExists, keyExists);
    }

    public async Task<string?> GetPasswordAsync(string entry, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entry)) return null;
        if (GetCached(entry) is { } hit) return hit;
        if (!IsConfigured) throw new KeePassException("KeePass database is not configured. Set it up on the KeePass page.");

        await _gate.WaitAsync(ct);
        try
        {
            if (GetCached(entry) is { } again) return again;

            for (int attempt = 0; attempt < 2; attempt++)
            {
                string master = await EnsureMasterAsync(ct);
                var (exit, stdout, stderr) = await _run(ShowArgs(entry, _unlockedNoPassword), master, ct);
                if (exit == 0)
                {
                    string value = stdout.TrimEnd('\r', '\n');
                    if (value.Length == 0)
                        throw new KeePassException($"KeePass returned an empty password for '{entry}'.");
                    CachePut(entry, value);
                    return value;
                }

                if (IsInvalidCredentials(stderr))
                {
                    HandleInvalidCredentials();
                    if (attempt == 0) continue;
                    throw new KeePassException("KeePass master password was rejected.", wrongMaster: true);
                }

                throw new KeePassException(Clean(stderr, $"Could not read '{entry}' from KeePass."));
            }

            throw new KeePassException("KeePass unlock failed.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<KeePassEntryDetails> GetEntryDetailsAsync(string entry, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entry))
            throw new ArgumentException("Entry path cannot be empty.", nameof(entry));
        if (!IsConfigured)
            throw new KeePassException("KeePass database is not configured. Set it up on the KeePass page.");

        await _gate.WaitAsync(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                string master = await EnsureMasterAsync(ct);
                bool noPw = _unlockedNoPassword;
                var (exit, stdout, stderr) = await _run(ShowDetailsArgs(entry, noPw), master, ct);
                if (exit != 0 && (stderr.Contains("Unknown option", StringComparison.OrdinalIgnoreCase)
                                  || stderr.Contains("unrecognized option", StringComparison.OrdinalIgnoreCase)))
                {
                    (exit, stdout, stderr) = await _run(ShowBasicArgs(entry, noPw), master, ct);
                }

                if (exit == 0)
                {
                    KeePassEntryDetails details = ParseShowOutput(entry, stdout);
                    if (!string.IsNullOrEmpty(details.Password))
                        CachePut(entry, details.Password);
                    return details;
                }

                if (IsInvalidCredentials(stderr))
                {
                    HandleInvalidCredentials();
                    if (attempt == 0) continue;
                    throw new KeePassException("KeePass master password was rejected.", wrongMaster: true);
                }

                throw new KeePassException(Clean(stderr, $"Could not read '{entry}' from KeePass."));
            }

            throw new KeePassException("KeePass unlock failed.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ExportAttachmentAsync(string entry, string attachmentName, string destPath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entry))
            throw new ArgumentException("Entry path cannot be empty.", nameof(entry));
        if (string.IsNullOrWhiteSpace(attachmentName))
            throw new ArgumentException("Attachment name cannot be empty.", nameof(attachmentName));
        if (string.IsNullOrWhiteSpace(destPath))
            throw new ArgumentException("Destination path cannot be empty.", nameof(destPath));
        if (!IsConfigured)
            throw new KeePassException("KeePass database is not configured. Set it up on the KeePass page.");

        await _gate.WaitAsync(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                string master = await EnsureMasterAsync(ct);
                var (exit, _, stderr) = await _run(ExportAttachmentArgs(entry, attachmentName, destPath, _unlockedNoPassword), master, ct);
                if (exit == 0) return;

                if (IsInvalidCredentials(stderr))
                {
                    HandleInvalidCredentials();
                    if (attempt == 0) continue;
                    throw new KeePassException("KeePass master password was rejected.", wrongMaster: true);
                }

                throw new KeePassException(Clean(stderr, $"Could not export attachment '{attachmentName}'."));
            }

            throw new KeePassException("KeePass unlock failed.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<string>> ListEntriesAsync(CancellationToken ct = default)
    {
        if (!IsConfigured)
            throw new KeePassException("KeePass database is not configured. Set it up on the KeePass page.");

        await _gate.WaitAsync(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                string master = await EnsureMasterAsync(ct);
                var (exit, stdout, stderr) = await _run(ListArgs(_unlockedNoPassword), master, ct);
                if (exit == 0)
                {
                    return ParseListLines(stdout, includeRecycleBin: false)
                        .OrderBy(l => l, StringComparer.OrdinalIgnoreCase)
                        .ToList();
                }

                if (IsInvalidCredentials(stderr))
                {
                    HandleInvalidCredentials();
                    if (attempt == 0) continue;
                    throw new KeePassException("KeePass master password was rejected.", wrongMaster: true);
                }

                throw new KeePassException(Clean(stderr, "Could not list KeePass entries."));
            }

            throw new KeePassException("KeePass unlock failed.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<KeePassEntrySummary>> ListEntrySummariesAsync(
        bool includeRecycleBin = false,
        bool forceRefresh = false,
        CancellationToken ct = default)
    {
        if (!IsConfigured)
            throw new KeePassException("KeePass database is not configured. Set it up on the KeePass page.");

        if (!forceRefresh && GetCachedSummaries(includeRecycleBin) is { } hit)
            return hit;

        await _gate.WaitAsync(ct);
        try
        {
            if (!forceRefresh && GetCachedSummaries(includeRecycleBin) is { } again)
                return again;

            IReadOnlyList<KeePassEntrySummary> loaded = await FetchSummariesUnlockedAsync(ct);
            return includeRecycleBin ? loaded : loaded.Where(e => !e.IsInRecycleBin).ToList();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<IReadOnlyList<KeePassEntrySummary>> FetchSummariesUnlockedAsync(CancellationToken ct)
    {
        // Only entry paths are listed; passwords, notes and attachments are fetched lazily via `show` so the whole
        // database is never exported into memory.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            string master = await EnsureMasterAsync(ct);
            bool noPw = _unlockedNoPassword;
            var (exit, stdout, stderr) = await _run(ListArgs(noPw), master, ct);
            if (exit == 0)
            {
                IReadOnlyList<KeePassEntrySummary> parsed = BuildSummariesFromPaths(ParseListLines(stdout, includeRecycleBin: true));
                SetSummaries(parsed);
                return parsed;
            }

            if (IsInvalidCredentials(stderr))
            {
                HandleInvalidCredentials();
                if (attempt == 0) continue;
                throw new KeePassException("KeePass master password was rejected.", wrongMaster: true);
            }

            throw new KeePassException(Clean(stderr, "Could not list KeePass entries."));
        }

        throw new KeePassException("KeePass unlock failed.");
    }

    /// <summary>Validates a master password (or key file alone) against the configured database and unlocks the session.</summary>
    public async Task<(bool Ok, string Message)> UnlockAsync(string master, bool remember, CancellationToken ct = default)
    {
        if (!IsConfigured) return (false, "Choose a KeePass database first.");

        bool noPassword = string.IsNullOrEmpty(master);
        if (noPassword && string.IsNullOrWhiteSpace(Settings.KeyFilePath))
            return (false, "Enter the master password (or attach a key file).");

        await _gate.WaitAsync(ct);
        try
        {
            var (exit, stdout, stderr) = await _run(ListArgs(noPassword), master, ct);
            if (exit != 0)
                return (false, Clean(stderr, IsInvalidCredentials(stderr) ? "Invalid KeePass master password or key file." : "Unlock failed."));

            IReadOnlyList<KeePassEntrySummary> summaries = BuildSummariesFromPaths(ParseListLines(stdout, includeRecycleBin: true));

            lock (_stateLock)
            {
                Master = noPassword ? null : master;
                _unlockedNoPassword = noPassword;
                _declinedUntil = DateTimeOffset.MinValue;
            }
            SetSummaries(summaries);
            SetRemember(remember && !noPassword, master);
            Changed?.Invoke();

            var active = summaries.Where(e => !e.IsInRecycleBin).ToList();
            int groupCount = active.Select(e => e.GroupPath).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            return (true, $"Unlocked · {active.Count} entries in {Math.Max(1, groupCount)} group(s).");
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Configure(string dbPath, string? keyFile, string? cliPath)
    {
        Settings.DbPath = dbPath.Trim();
        Settings.KeyFilePath = string.IsNullOrWhiteSpace(keyFile) ? null : keyFile.Trim();
        Settings.CliPath = string.IsNullOrWhiteSpace(cliPath) ? null : cliPath.Trim();
        ForgetMasterInternal();
        Save();
        Changed?.Invoke();
    }

    /// <summary>Lock the session and delete any remembered master password.</summary>
    public void Forget()
    {
        ForgetMasterInternal();
        Settings.RememberMaster = false;
        Settings.ProtectedMaster = null;
        Save();
        Changed?.Invoke();
    }

    public void Lock()
    {
        ForgetMasterInternal();
        Changed?.Invoke();
    }

    public IReadOnlyList<string> ShowArgs(string entry, bool noPassword = false)
    {
        var a = new List<string> { "show", "-q", "-s", "-a", "Password" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        a.Add(entry);
        return a;
    }

    public IReadOnlyList<string> ShowDetailsArgs(string entry, bool noPassword = false)
    {
        var a = new List<string> { "show", "-q", "-s", "--all", "--show-attachments" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        a.Add(entry);
        return a;
    }

    public IReadOnlyList<string> ShowBasicArgs(string entry, bool noPassword = false)
    {
        var a = new List<string> { "show", "-q", "-s" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        a.Add(entry);
        return a;
    }

    public IReadOnlyList<string> ExportAttachmentArgs(string entry, string attachmentName, string destPath, bool noPassword = false)
    {
        var a = new List<string> { "attachment-export", "-q" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        a.Add(entry);
        a.Add(attachmentName);
        a.Add(destPath);
        return a;
    }

    public IReadOnlyList<string> ExportXmlArgs(bool noPassword = false)
    {
        var a = new List<string> { "export", "-q", "-f", "xml" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        return a;
    }

    public static KeePassEntryDetails ParseShowOutput(string entryPath, string stdout)
    {
        string title = string.Empty;
        string userName = string.Empty;
        string password = string.Empty;
        string url = string.Empty;
        List<string> notesLines = [];
        Dictionary<string, string> custom = new(StringComparer.Ordinal);
        List<KeePassAttachmentInfo> attachments = [];

        bool inNotes = false;
        bool inAttachments = false;
        string[] lines = stdout.Replace("\r\n", "\n").Split('\n');

        foreach (string line in lines)
        {
            if (inNotes)
            {
                if (line.StartsWith("Uuid: ", StringComparison.Ordinal)
                    || line.StartsWith("Tags:", StringComparison.Ordinal)
                    || line.Equals("Attachments:", StringComparison.OrdinalIgnoreCase)
                    || line.Equals("No attachments present.", StringComparison.OrdinalIgnoreCase))
                {
                    inNotes = false;
                }
                else
                {
                    notesLines.Add(line);
                    continue;
                }
            }

            if (inAttachments)
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("- ", StringComparison.Ordinal))
                {
                    string item = trimmed[2..].Trim();
                    int open = item.LastIndexOf(" (", StringComparison.Ordinal);
                    if (open > 0 && item.EndsWith(')'))
                    {
                        string attName = item[..open].Trim();
                        string attSize = item[(open + 2)..^1].Trim();
                        attachments.Add(new KeePassAttachmentInfo(attName, attSize));
                    }
                    else if (item.Length > 0)
                    {
                        attachments.Add(new KeePassAttachmentInfo(item, string.Empty));
                    }
                    continue;
                }

                if (string.IsNullOrWhiteSpace(line))
                    continue;
                inAttachments = false;
            }

            if (line.StartsWith("Title:", StringComparison.Ordinal))
                title = AfterColon(line, 6);
            else if (line.StartsWith("UserName:", StringComparison.Ordinal))
                userName = AfterColon(line, 9);
            else if (line.StartsWith("Password:", StringComparison.Ordinal))
                password = AfterColon(line, 9);
            else if (line.StartsWith("URL:", StringComparison.Ordinal))
                url = AfterColon(line, 4);
            else if (line.StartsWith("Notes:", StringComparison.Ordinal))
            {
                inNotes = true;
                string first = AfterColon(line, 6);
                if (first.Length > 0)
                    notesLines.Add(first);
            }
            else if (line.StartsWith("Uuid:", StringComparison.Ordinal)
                     || line.StartsWith("Tags:", StringComparison.Ordinal)
                     || line.Equals("No attachments present.", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            else if (line.Equals("Attachments:", StringComparison.OrdinalIgnoreCase))
            {
                inAttachments = true;
            }
            else if (!string.IsNullOrWhiteSpace(line) && !char.IsWhiteSpace(line[0]))
            {
                int sep = line.IndexOf(": ", StringComparison.Ordinal);
                if (sep > 0)
                {
                    string key = line[..sep].Trim();
                    string val = line[(sep + 2)..];
                    custom[key] = val;
                }
            }
        }

        string notes = string.Join("\n", notesLines).TrimEnd('\n');
        return new KeePassEntryDetails(entryPath, title, userName, password, url, notes, custom, attachments);
    }

    private static string AfterColon(string line, int prefixLen) =>
        line.Length <= prefixLen ? string.Empty
        : line[prefixLen] == ' ' ? line[(prefixLen + 1)..]
        : line[prefixLen..];

    public static IReadOnlyList<KeePassEntrySummary> ParseExportXml(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) return [];

        XDocument doc;
        try
        {
            doc = XDocument.Parse(xml, LoadOptions.None);
        }
        catch (System.Xml.XmlException ex)
        {
            throw new KeePassException($"Could not parse KeePass XML export: {ex.Message}");
        }

        XElement? rootEl = doc.Root;
        if (rootEl is null) return [];

        string? recycleUuid = ((string?)rootEl.Element("Meta")?.Element("RecycleBinUUID"))?.Trim();
        if (string.IsNullOrEmpty(recycleUuid) || string.Equals(recycleUuid, "AAAAAAAAAAAAAAAAAAAAAA==", StringComparison.Ordinal))
            recycleUuid = null;

        XElement? topGroup = rootEl.Element("Root")?.Element("Group");
        if (topGroup is null) return [];

        var list = new List<KeePassEntrySummary>();

        void WalkGroup(XElement groupEl, string parentPath, bool parentInRecycleBin, bool isRootGroup)
        {
            string groupName = ((string?)groupEl.Element("Name") ?? string.Empty).Trim();
            string groupUuid = ((string?)groupEl.Element("UUID") ?? string.Empty).Trim();
            bool inRecycle = parentInRecycleBin;
            string currentPath = parentPath;

            if (!isRootGroup)
            {
                inRecycle = parentInRecycleBin
                    || (recycleUuid is not null && string.Equals(groupUuid, recycleUuid, StringComparison.Ordinal))
                    || string.Equals(groupName, "Recycle Bin", StringComparison.OrdinalIgnoreCase);

                if (groupName.Length > 0)
                    currentPath = string.IsNullOrEmpty(parentPath) ? groupName : $"{parentPath}/{groupName}";
            }

            foreach (XElement entryEl in groupEl.Elements("Entry"))
            {
                string title = string.Empty;
                string userName = string.Empty;
                string url = string.Empty;
                bool hasPassword = false;
                bool hasNotes = false;
                int customCount = 0;

                foreach (XElement strEl in entryEl.Elements("String"))
                {
                    string key = ((string?)strEl.Element("Key") ?? string.Empty).Trim();
                    string val = (string?)strEl.Element("Value") ?? string.Empty;
                    switch (key)
                    {
                        case "Title":
                            title = val.Trim();
                            break;
                        case "UserName":
                            userName = val.Trim();
                            break;
                        case "Password":
                            hasPassword = !string.IsNullOrEmpty(val);
                            break;
                        case "URL":
                            url = val.Trim();
                            break;
                        case "Notes":
                            hasNotes = !string.IsNullOrWhiteSpace(val);
                            break;
                        default:
                            if (key.Length > 0 && val.Length > 0)
                                customCount++;
                            break;
                    }
                }

                List<string> attachmentNames = entryEl.Elements("Binary")
                    .Select(b => ((string?)b.Attribute("Key") ?? string.Empty).Trim())
                    .Where(n => n.Length > 0)
                    .ToList();

                if (title.Length == 0 && currentPath.Length == 0)
                    continue;

                string fullPath = string.IsNullOrEmpty(currentPath) ? title : $"{currentPath}/{title}";
                list.Add(new KeePassEntrySummary(
                    FullPath: fullPath,
                    GroupPath: currentPath,
                    Title: title.Length > 0 ? title : "(untitled)",
                    UserName: userName,
                    Url: url,
                    HasPassword: hasPassword,
                    HasNotes: hasNotes,
                    AttachmentCount: attachmentNames.Count,
                    AttachmentNames: attachmentNames,
                    CustomAttributeCount: customCount,
                    IsInRecycleBin: inRecycle));
            }

            foreach (XElement childGroup in groupEl.Elements("Group"))
                WalkGroup(childGroup, currentPath, inRecycle, isRootGroup: false);
        }

        WalkGroup(topGroup, string.Empty, parentInRecycleBin: false, isRootGroup: true);

        return list
            .OrderBy(e => e.IsInRecycleBin)
            .ThenBy(e => e.GroupPath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<string> ParseListLines(string stdout, bool includeRecycleBin = false)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return [];

        return stdout.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0
                        && !l.EndsWith('/')
                        && !IsEmptySentinel(l)
                        && (includeRecycleBin || !IsRecycleBinPath(l)))
            .ToList();
    }

    private static bool IsEmptySentinel(string path) =>
        string.Equals(path, "[empty]", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith("/[empty]", StringComparison.OrdinalIgnoreCase);

    private static bool IsRecycleBinPath(string path) =>
        string.Equals(path, "Recycle Bin", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("Recycle Bin/", StringComparison.OrdinalIgnoreCase)
        || path.Contains("/Recycle Bin/", StringComparison.OrdinalIgnoreCase);

    private static IReadOnlyList<KeePassEntrySummary> BuildSummariesFromPaths(IReadOnlyList<string> paths) =>
        paths.Select(p =>
            {
                int sep = p.LastIndexOf('/');
                string group = sep > 0 ? p[..sep] : string.Empty;
                string title = sep >= 0 ? p[(sep + 1)..] : p;
                return new KeePassEntrySummary(
                    FullPath: p,
                    GroupPath: group,
                    Title: title,
                    UserName: string.Empty,
                    Url: string.Empty,
                    HasPassword: null,
                    HasNotes: false,
                    AttachmentCount: 0,
                    AttachmentNames: [],
                    CustomAttributeCount: 0,
                    IsInRecycleBin: IsRecycleBinPath(p));
            })
            .OrderBy(e => e.IsInRecycleBin)
            .ThenBy(e => e.GroupPath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

    public IReadOnlyList<string> ListArgs(bool noPassword = false)
    {
        var a = new List<string> { "ls", "-q", "-R", "-f" };
        AddKey(a, noPassword);
        a.Add("--");
        a.Add(Settings.DbPath);
        return a;
    }

    private void AddKey(List<string> a, bool noPassword = false)
    {
        if (!string.IsNullOrWhiteSpace(Settings.KeyFilePath))
        {
            a.Add("-k");
            a.Add(Settings.KeyFilePath!);
        }
        if (noPassword)
            a.Add("--no-password");
    }

    private async Task<string> EnsureMasterAsync(CancellationToken ct)
    {
        lock (_stateLock)
        {
            if (Master is { } current) return current;
            if (_unlockedNoPassword) return string.Empty;
        }

        if (HasMasterRemembered && TryUnprotectMaster() is { Length: > 0 } saved)
        {
            lock (_stateLock) Master = saved;
            Changed?.Invoke();
            return saved;
        }

        DateTimeOffset declinedUntil;
        lock (_stateLock) declinedUntil = _declinedUntil;
        if (DateTimeOffset.UtcNow < declinedUntil)
            throw new KeePassException("KeePass is locked (unlock was cancelled a moment ago).");
        if (PromptForMaster is null)
            throw new KeePassException("KeePass is locked and no prompt is available.");

        var answer = await PromptForMaster(ct);
        if (answer is null)
        {
            lock (_stateLock) _declinedUntil = DateTimeOffset.UtcNow + DeclineCooldown;
            throw new KeePassException("KeePass unlock was cancelled.");
        }

        lock (_stateLock)
        {
            Master = answer.Value.Master;
            _unlockedNoPassword = false;
        }
        SetRemember(answer.Value.Remember, answer.Value.Master);
        Changed?.Invoke();
        return answer.Value.Master;
    }

    // A corrupted or foreign blob must re-prompt rather than crash.
    private string? TryUnprotectMaster()
    {
        try { return _protector.Unprotect(Settings.ProtectedMaster); }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    private void SetRemember(bool remember, string master)
    {
        Settings.RememberMaster = remember;
        Settings.ProtectedMaster = remember ? _protector.Protect(master) : null;
        Save();
    }

    private void ForgetMasterInternal()
    {
        lock (_stateLock)
        {
            Master = null;
            _unlockedNoPassword = false;
            foreach (var e in _cache.Values) e.Value.Dispose();
            _cache.Clear();
            _summariesCache = null;
        }
    }

    /// <summary>Drops the session and any remembered master so a changed database password re-prompts.</summary>
    private void HandleInvalidCredentials()
    {
        ForgetMasterInternal();
        if (Settings.ProtectedMaster is not null || Settings.RememberMaster)
        {
            Settings.ProtectedMaster = null;
            Settings.RememberMaster = false;
            Save();
        }
    }

    private static bool IsInvalidCredentials(string stderr) =>
        stderr.Contains("Invalid credentials", StringComparison.OrdinalIgnoreCase)
        || stderr.Contains("invalid key", StringComparison.OrdinalIgnoreCase);

    private static string Clean(string stderr, string fallback)
    {
        string[] lines = stderr.Replace("\r", "")
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToArray();

        string? important = lines.FirstOrDefault(l =>
            !l.StartsWith("Usage:", StringComparison.OrdinalIgnoreCase)
            && (l.Contains("error", StringComparison.OrdinalIgnoreCase)
                || l.Contains("invalid", StringComparison.OrdinalIgnoreCase)
                || l.Contains("failed", StringComparison.OrdinalIgnoreCase)
                || l.Contains("unable", StringComparison.OrdinalIgnoreCase)
                || l.Contains("could not", StringComparison.OrdinalIgnoreCase)));

        return important
            ?? lines.FirstOrDefault(l => !l.StartsWith("Usage:", StringComparison.OrdinalIgnoreCase))
            ?? lines.FirstOrDefault()
            ?? fallback;
    }

    private KeePassSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), KeePassJsonContext.Default.KeePassSettings) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return new();
    }

    private void Save()
    {
        lock (_saveLock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Settings, KeePassJsonContext.Default.KeePassSettings));
        }
    }

    private async Task<(int, string, string)> RunCliAsync(IReadOnlyList<string> args, string stdin, CancellationToken ct)
    {
        if (!File.Exists(Settings.DbPath))
            throw new KeePassException($"KeePass database file was not found: {Settings.DbPath}");
        if (!string.IsNullOrWhiteSpace(Settings.KeyFilePath) && !File.Exists(Settings.KeyFilePath))
            throw new KeePassException($"KeePass key file was not found: {Settings.KeyFilePath}");

        (bool found, string cli, _) = FindCliExecutable();
        if (!found)
            throw new KeePassException("keepassxc-cli was not found. Install KeePassXC (winget install KeePassXCTeam.KeePassXC) or set its path on the KeePass page.");

        var psi = new ProcessStartInfo(cli)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(cli) is { Length: > 0 } cliDir ? cliDir : Environment.SystemDirectory
        };
        foreach (string a in args) psi.ArgumentList.Add(a);

        Process? p = null;
        try
        {
            p = Process.Start(psi) ?? throw new KeePassException("Could not start keepassxc-cli.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(CliTimeout);

            Task<string>? o = null, e = null;
            try
            {
                if (!args.TakeWhile(a => a != "--").Contains("--no-password", StringComparer.Ordinal))
                {
                    try { await p.StandardInput.WriteLineAsync(stdin); }
                    catch (IOException) { }
                }
                try { p.StandardInput.Close(); }
                catch (IOException) { }

                o = p.StandardOutput.ReadToEndAsync(timeout.Token);
                e = p.StandardError.ReadToEndAsync(timeout.Token);
                await p.WaitForExitAsync(timeout.Token);
                return (p.ExitCode, await o, await e);
            }
            catch (OperationCanceledException)
            {
                KillQuietly(p);
                ObserveQuietly(o);
                ObserveQuietly(e);
                if (ct.IsCancellationRequested) throw;
                throw new KeePassException("keepassxc-cli timed out.");
            }
            catch
            {
                ObserveQuietly(o);
                ObserveQuietly(e);
                throw;
            }
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new KeePassException("keepassxc-cli was not found. Install KeePassXC (winget install KeePassXCTeam.KeePassXC) or set its path on the KeePass page.");
        }
        finally
        {
            if (p is not null)
            {
                KillQuietly(p);
                p.Dispose();
            }
        }
    }

    private static void ObserveQuietly(Task? t) => t?.ContinueWith(static x => _ = x.Exception, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);

    private static void KillQuietly(Process p)
    {
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { }
    }

    private (bool Found, string ResolvedPath, bool IsCustomPath) FindCliExecutable()
    {
        // Only absolute locations are trusted: a relative name would resolve against the current directory.
        if (!string.IsNullOrWhiteSpace(Settings.CliPath))
        {
            string custom = Settings.CliPath!.Trim();
            if (Path.IsPathFullyQualified(custom))
                return File.Exists(custom) ? (true, custom, true) : (false, custom, true);
            if (FindOnPath(custom) is { } onPath) return (true, onPath, true);
            return (false, custom, true);
        }

        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KeePassXC", "keepassxc-cli.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "KeePassXC", "keepassxc-cli.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "KeePassXC", "keepassxc-cli.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "scoop", "shims", "keepassxc-cli.exe")
        ];

        foreach (string c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && File.Exists(c))
                return (true, c, false);
        }

        if (FindOnPath("keepassxc-cli.exe") is { } exeOnPath) return (true, exeOnPath, false);
        if (FindOnPath("keepassxc-cli") is { } bareOnPath) return (true, bareOnPath, false);

        return (false, "keepassxc-cli", false);
    }

    private static string? FindOnPath(string fileName)
    {
        string? envPath = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(envPath)) return null;

        foreach (string dir in envPath.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                string trimmed = dir.Trim().Trim('"');
                if (trimmed.Length == 0 || !Path.IsPathFullyQualified(trimmed)) continue;
                string full = Path.Combine(trimmed, fileName);
                if (File.Exists(full)) return full;
            }
            catch (ArgumentException) { }
        }
        return null;
    }
}
