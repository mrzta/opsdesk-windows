using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Dns;

public enum DnsProviderKind
{
    Cloudflare,
    Route53,
    Hetzner,
    Porkbun,
    Desec,
    DigitalOcean,
    Bunny
}

/// <summary>One zone from a read-only provider inventory.</summary>
public sealed record DnsZoneInfo(
    DnsProviderKind Provider,
    string Id,
    string Name,
    string Status = "",
    bool IsPrivate = false,
    int RecordCount = 0,
    IReadOnlyList<string>? NameServers = null);

/// <summary>Provider-neutral record. Provider-specific flags are retained without exposing secrets.</summary>
public sealed record DnsRecordInfo(
    DnsProviderKind Provider,
    string ZoneId,
    string ZoneName,
    string Id,
    string Type,
    string Name,
    string Content,
    int Ttl = 0,
    int? Priority = null,
    bool Proxied = false,
    bool Disabled = false,
    int? Flags = null,
    string? Tag = null,
    int? Port = null,
    int? Weight = null)
{
    public bool IsWebHost => Type is "A" or "AAAA" or "CNAME" && !Name.StartsWith('*');

    /// <summary>Route 53 alias DNS target, normalized without a trailing dot.</summary>
    public string? AliasTarget { get; init; }
    /// <summary>Hosted zone id that owns a Route 53 alias target.</summary>
    public string? AliasHostedZoneId { get; init; }
    /// <summary>Route 53 alias health-check behavior; null when this is not an alias.</summary>
    public bool? AliasEvaluateTargetHealth { get; init; }
    public bool IsAlias { get; init; }
    /// <summary>Route 53 routing-policy set identifier.</summary>
    public string? SetIdentifier { get; init; }
    /// <summary>Normalized Route 53 policy: SIMPLE, WEIGHTED, GEO, FAILOVER, LATENCY or MULTIVALUE.</summary>
    public string? RoutingPolicy { get; init; }
    public string? Failover { get; init; }
    public string? Region { get; init; }
    public string? HealthCheckId { get; init; }
    public bool MultiValueAnswer { get; init; }
    public string? GeoContinentCode { get; init; }
    public string? GeoCountryCode { get; init; }
    public string? GeoSubdivisionCode { get; init; }
}

/// <summary>Read-only provider surface. Implementations must not expose write operations.</summary>
public interface IDnsProviderClient : IDisposable
{
    DnsProviderKind Kind { get; }
    Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default);
}

/// <summary>Provider credential fields, never serialized in plaintext.</summary>
public sealed class DnsProviderCredential
{
    public DnsProviderKind Kind { get; set; }
    /// <summary>Token, API key or access key id.</summary>
    public string? ProtectedToken { get; set; }
    /// <summary>Secret key for providers that require two values (Porkbun, Route53).</summary>
    public string? ProtectedSecret { get; set; }
    /// <summary>AWS session token for temporary Route 53 credentials.</summary>
    public string? ProtectedSessionToken { get; set; }
    public string? Region { get; set; }
    public string? AccountHint { get; set; }
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>True when a stored protected value cannot be decrypted by the current user.</summary>
    [JsonIgnore]
    public bool HasUnreadableSecrets { get; internal set; }
}

public sealed class DnsProviderSettings
{
    public List<DnsProviderCredential> Providers { get; set; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(DnsProviderSettings))]
internal sealed partial class DnsProviderJsonContext : JsonSerializerContext;

/// <summary>DPAPI-protected per-provider credentials. Read-only inventories only; no write scopes are requested.</summary>
public sealed class DnsProviderStore
{
    private readonly string _path;
    private readonly ISecretProtector _protector;

    public DnsProviderStore(ISecretProtector protector, string? path = null)
    {
        _protector = protector;
        _path = path ?? AppDataPaths.Combine("dns-providers.json");
    }

    public DnsProviderSettings Load()
    {
        var settings = new DnsProviderSettings();
        try
        {
            if (File.Exists(_path))
                settings = JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), DnsProviderJsonContext.Default.DnsProviderSettings) ?? settings;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        _ = HasUnreadableSecrets(settings);
        return settings;
    }

    public void Save(DnsProviderSettings settings)
    {
        _ = HasUnreadableSecrets(settings);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, DnsProviderJsonContext.Default.DnsProviderSettings));
    }

    public DnsProviderCredential? Find(DnsProviderSettings settings, DnsProviderKind kind)
    {
        DnsProviderCredential? credential = settings.Providers.FirstOrDefault(p => p.Kind == kind);
        if (credential is not null)
            credential.HasUnreadableSecrets = HasUnreadableSecrets(credential);
        return credential;
    }

    public void Upsert(
        DnsProviderSettings settings,
        DnsProviderKind kind,
        string? token,
        string? secret = null,
        string? region = null,
        string? sessionToken = null)
    {
        DnsProviderCredential? existing = settings.Providers.FirstOrDefault(p => p.Kind == kind);
        settings.Providers.RemoveAll(p => p.Kind == kind);
        var credential = new DnsProviderCredential
        {
            Kind = kind,
            ProtectedToken = ReplaceProtected(existing?.ProtectedToken, token),
            ProtectedSecret = ReplaceProtected(existing?.ProtectedSecret, secret),
            ProtectedSessionToken = ReplaceProtected(existing?.ProtectedSessionToken, sessionToken),
            Region = string.IsNullOrWhiteSpace(region) ? null : region.Trim(),
            UpdatedAt = DateTimeOffset.UtcNow
        };
        credential.HasUnreadableSecrets = HasUnreadableSecrets(credential);
        settings.Providers.Add(credential);
    }

    public string? Token(DnsProviderCredential? credential) => Unprotect(credential?.ProtectedToken);

    public string? Secret(DnsProviderCredential? credential) => Unprotect(credential?.ProtectedSecret);

    public string? SessionToken(DnsProviderCredential? credential) => Unprotect(credential?.ProtectedSessionToken);

    /// <summary>Detects protected values that exist but cannot be decrypted, so callers can fail closed.</summary>
    public bool HasUnreadableSecrets(DnsProviderSettings settings)
    {
        bool result = false;
        foreach (DnsProviderCredential credential in settings.Providers)
        {
            credential.HasUnreadableSecrets = HasUnreadableSecrets(credential);
            result |= credential.HasUnreadableSecrets;
        }
        return result;
    }

    private bool HasUnreadableSecrets(DnsProviderCredential credential) =>
        IsUnreadableProtected(credential.ProtectedToken)
        || IsUnreadableProtected(credential.ProtectedSecret)
        || IsUnreadableProtected(credential.ProtectedSessionToken);

    private bool IsUnreadableProtected(string? protectedValue) =>
        !string.IsNullOrWhiteSpace(protectedValue) && Unprotect(protectedValue) is null;

    private string? ReplaceProtected(string? existingProtectedValue, string? plaintext)
    {
        if (!string.IsNullOrWhiteSpace(plaintext))
            return Protect(plaintext);
        // A failed DPAPI read is not permission to erase the original ciphertext.
        return IsUnreadableProtected(existingProtectedValue) ? existingProtectedValue : null;
    }

    private string? Protect(string? value) => string.IsNullOrWhiteSpace(value) ? null : _protector.Protect(value.Trim());

    private string? Unprotect(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        try { return _protector.Unprotect(value); }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or InvalidDataException) { return null; }
    }
}
