using System.Text.Json;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Storage;

public sealed class KnownHostEntry
{
    public string Algorithm { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
}

public sealed class JsonKnownHostsStore : IKnownHostsStore
{
    private readonly object _lock = new();
    private Dictionary<string, KnownHostEntry>? _entries;

    public string StoragePath { get; }

    public JsonKnownHostsStore(string? customPath = null)
    {
        if (!string.IsNullOrWhiteSpace(customPath))
        {
            StoragePath = customPath;
        }
        else
        {
            StoragePath = AppDataPaths.Combine("known_hosts.json");
        }
    }

    public HostKeyDecision Verify(string host, int port, string algorithm, string fingerprint)
    {
        string key = KeyFor(host, port);
        lock (_lock)
        {
            Dictionary<string, KnownHostEntry> entries = Load();
            if (entries.TryGetValue(key, out KnownHostEntry? pinned))
            {
                return string.Equals(pinned.Fingerprint, fingerprint, StringComparison.Ordinal)
                    ? HostKeyDecision.Trusted
                    : HostKeyDecision.Mismatch;
            }

            entries[key] = new KnownHostEntry { Algorithm = algorithm, Fingerprint = fingerprint };
            Save(entries);
            return HostKeyDecision.TrustedNewHost;
        }
    }

    public string? GetFingerprint(string host, int port)
    {
        lock (_lock)
            return Load().TryGetValue(KeyFor(host, port), out KnownHostEntry? e) ? e.Fingerprint : null;
    }

    public void Pin(string host, int port, string algorithm, string fingerprint)
    {
        lock (_lock)
        {
            Dictionary<string, KnownHostEntry> entries = Load();
            entries[KeyFor(host, port)] = new KnownHostEntry { Algorithm = algorithm, Fingerprint = fingerprint };
            Save(entries);
        }
    }

    public bool Forget(string host, int port)
    {
        lock (_lock)
        {
            Dictionary<string, KnownHostEntry> entries = Load();
            if (!entries.Remove(KeyFor(host, port)))
                return false;

            Save(entries);
            return true;
        }
    }

    private static string KeyFor(string host, int port) => $"{host.Trim().ToLowerInvariant()}:{port}";

    private Dictionary<string, KnownHostEntry> Load()
    {
        if (_entries is not null)
            return _entries;

        Dictionary<string, KnownHostEntry>? loaded = null;
        if (File.Exists(StoragePath))
        {
            try
            {
                loaded = JsonSerializer.Deserialize(AtomicFile.ReadAllText(StoragePath), HostKeyJsonContext.Default.DictionaryStringKnownHostEntry);
            }
            catch (JsonException)
            {
                // An unreadable pin file must not silently re-trust everything; keep it and fail closed.
                throw new InvalidDataException($"Known hosts file is corrupt: {StoragePath}. Fix or delete it to re-pin host keys.");
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidDataException)
            {
                throw new InvalidDataException($"Known hosts file cannot be opened: {StoragePath}. Fix or delete it to re-pin host keys.", ex);
            }
        }

        _entries = loaded ?? new Dictionary<string, KnownHostEntry>(StringComparer.Ordinal);
        return _entries;
    }

    private void Save(Dictionary<string, KnownHostEntry> entries)
    {
        string? dir = Path.GetDirectoryName(StoragePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        AtomicFile.WriteAllText(StoragePath, JsonSerializer.Serialize(entries, HostKeyJsonContext.Default.DictionaryStringKnownHostEntry));
    }
}
