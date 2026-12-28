using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Notifications;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Dns;

/// <summary>Per-zone local settings: sync timestamps and the optional, off-by-default Terraform drift source.</summary>
public sealed class DnsZoneConfig
{
    public DnsProviderKind Provider { get; set; }
    public string ZoneId { get; set; } = "";
    public string ZoneName { get; set; } = "";
    public DateTimeOffset? LastSyncUtc { get; set; }
    public DateTimeOffset? LastHealthUtc { get; set; }
    public bool TerraformEnabled { get; set; }
    public string TerraformPath { get; set; } = "";
    public string TerraformWorkingDirectory { get; set; } = "";
}

public sealed class DnsZoneSettings
{
    public List<DnsZoneConfig> Zones { get; set; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(DnsZoneSettings))]
internal sealed partial class DnsZoneSettingsJsonContext : JsonSerializerContext;

public sealed class DnsZoneSettingsStore
{
    private readonly string _path;
    private readonly Lock _gate = new();
    private DnsZoneSettings? _settings;

    public DnsZoneSettingsStore(string? path = null) => _path = path ?? AppDataPaths.Combine("dns-zone-settings.json");

    public DnsZoneSettings Load()
    {
        lock (_gate)
        {
            if (_settings is not null) return _settings;
            try
            {
                _settings = File.Exists(_path)
                    ? JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), DnsZoneSettingsJsonContext.Default.DnsZoneSettings) ?? new()
                    : new();
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException) { _settings = new(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _settings = new(); }
            return _settings;
        }
    }

    public void Save(DnsZoneSettings settings)
    {
        lock (_gate)
        {
            _settings = settings;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, DnsZoneSettingsJsonContext.Default.DnsZoneSettings));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    public DnsZoneConfig For(DnsZoneInfo zone)
    {
        DnsZoneSettings settings = Load();
        DnsZoneConfig? config = settings.Zones.FirstOrDefault(z => z.Provider == zone.Provider && z.ZoneId == zone.Id);
        if (config is not null) return config;
        config = new DnsZoneConfig { Provider = zone.Provider, ZoneId = zone.Id, ZoneName = zone.Name };
        settings.Zones.Add(config);
        return config;
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(List<DnsZoneHealth>))]
internal sealed partial class DnsZoneHealthJsonContext : JsonSerializerContext;

/// <summary>Latest health result per zone, read by notifications even when the page is closed.</summary>
public sealed class DnsZoneHealthStore
{
    private readonly string _path;
    private readonly Lock _gate = new();
    private readonly Func<DateTimeOffset> _now;
    private List<DnsZoneHealth>? _cache;

    /// <summary>Raised after a health snapshot is saved; UI listeners should marshal to their dispatcher.</summary>
    public event Action? Changed;

    public DnsZoneHealthStore(string? path = null, Func<DateTimeOffset>? now = null)
    {
        _path = path ?? AppDataPaths.Combine("dns-zone-health.json");
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    public IReadOnlyList<DnsZoneHealth> All()
    {
        lock (_gate)
        {
            Ensure();
            return _cache!.OrderBy(h => h.ZoneName, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    public DnsZoneHealth? Get(DnsProviderKind provider, string zoneId) =>
        All().FirstOrDefault(h => h.Provider == provider && h.ZoneId == zoneId);

    public void Remove(DnsProviderKind provider, string zoneId)
    {
        lock (_gate)
        {
            Ensure();
            int removed = _cache!.RemoveAll(h => h.Provider == provider && h.ZoneId == zoneId);
            if (removed == 0) return;
            Persist();
        }
        Changed?.Invoke();
    }

    public void Save(IEnumerable<DnsZoneHealth> health)
    {
        lock (_gate)
        {
            Ensure();
            foreach (DnsZoneHealth item in health)
            {
                int index = _cache!.FindIndex(h => h.Provider == item.Provider && h.ZoneId == item.ZoneId);
                if (index >= 0) _cache[index] = item;
                else _cache.Add(item);
            }

            DateTimeOffset cutoff = _now() - TimeSpan.FromDays(30);
            _cache!.RemoveAll(h => h.CheckedAt < cutoff);
            Persist();
        }
        Changed?.Invoke();
    }

    private void Ensure()
    {
        if (_cache is not null) return;
        try
        {
            _cache = File.Exists(_path)
                ? JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), DnsZoneHealthJsonContext.Default.ListDnsZoneHealth) ?? []
                : [];
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException) { _cache = []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _cache = []; }
    }

    private void Persist()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(_cache, DnsZoneHealthJsonContext.Default.ListDnsZoneHealth));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

public sealed class DnsHostHistory
{
    public List<DnsHostHistoryEntry> Hosts { get; set; } = [];
}

public sealed class DnsHostHistoryEntry
{
    public Guid HostId { get; set; }
    public string HostName { get; set; } = "";
    public string Address { get; set; } = "";
    public bool Production { get; set; }
    public DateTimeOffset LastSeenUtc { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(DnsHostHistory))]
internal sealed partial class DnsHostHistoryJsonContext : JsonSerializerContext;

/// <summary>Remembers host addresses so a DNS record can still be tied to a host removed from OpsDesk.</summary>
public sealed class DnsHostHistoryStore
{
    public static readonly TimeSpan Retain = TimeSpan.FromDays(90);
    private readonly string _path;
    private readonly Lock _gate = new();
    private DnsHostHistory? _state;

    public DnsHostHistoryStore(string? path = null) => _path = path ?? AppDataPaths.Combine("dns-host-history.json");

    public void Update(IEnumerable<DnsHostAddress> current, DateTimeOffset now)
    {
        lock (_gate)
        {
            DnsHostHistory state = LoadUnsafe();
            foreach (DnsHostAddress host in current.Where(h => !h.IsHistorical))
            {
                DnsHostHistoryEntry? entry = state.Hosts.FirstOrDefault(h => h.HostId.ToString() == host.HostId && h.Address == host.Address);
                if (entry is null)
                {
                    state.Hosts.Add(new() { HostId = Guid.TryParse(host.HostId, out Guid id) ? id : Guid.Empty, HostName = host.HostName, Address = host.Address, Production = host.Production, LastSeenUtc = now });
                }
                else
                {
                    entry.HostName = host.HostName;
                    entry.Production = host.Production;
                    entry.LastSeenUtc = now;
                }
            }

            state.Hosts.RemoveAll(h => now - h.LastSeenUtc > Retain);
            if (state.Hosts.Count > 5000) state.Hosts.RemoveRange(0, state.Hosts.Count - 5000);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(state, DnsHostHistoryJsonContext.Default.DnsHostHistory));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    public IReadOnlyList<DnsHostAddress> Historical(DateTimeOffset now)
    {
        lock (_gate)
        {
            return LoadUnsafe().Hosts
                .Where(h => now - h.LastSeenUtc <= Retain)
                .Select(h => new DnsHostAddress(h.HostId.ToString(), h.HostName, h.Address, h.Production, true))
                .ToList();
        }
    }

    private DnsHostHistory LoadUnsafe()
    {
        if (_state is not null) return _state;
        try
        {
            _state = File.Exists(_path)
                ? JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), DnsHostHistoryJsonContext.Default.DnsHostHistory) ?? new()
                : new();
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or IOException or UnauthorizedAccessException) { _state = new(); }
        return _state;
    }
}

/// <summary>Bridges zone health to AlertCenter and the Windows notification catalogue.</summary>
public static class DnsZoneAttention
{
    public static Guid RuleId(DnsZoneInfo zone) => RuleId(zone.Provider, zone.Id);

    public static Guid RuleId(DnsProviderKind provider, string zoneId) =>
        Guid.Parse(DnsCore.Text("zoneRuleId", new() { ["provider"] = provider.ToString(), ["zoneId"] = zoneId }));

    public static AlertEvent? Alert(DnsZoneHealth health, DateTimeOffset now)
    {
        DnsZoneAlertData? alert = DnsCore.Call("zoneAlert", Args(health), DnsCoreJson.Default.DnsZoneAlertData);
        return alert is null ? null : Event(health, AlertEventKind.Fired, health.Issues.Count, alert.Message, now, alert.Severity switch
        {
            DnsIssueSeverity.Critical => AlertSeverity.Critical,
            DnsIssueSeverity.Warning => AlertSeverity.Warning,
            _ => AlertSeverity.Info
        });
    }

    public static AlertEvent Resolved(DnsZoneHealth health, DateTimeOffset now) =>
        Event(health, AlertEventKind.Resolved, 0, $"{health.ZoneName}: DNS checks are clean.", now, AlertSeverity.Warning);

    private static AlertEvent Event(DnsZoneHealth health, AlertEventKind kind, int value, string message, DateTimeOffset now, AlertSeverity severity)
    {
        Guid id = RuleId(health.Provider, health.ZoneId);
        return new(id, "DNS zone", id, health.ZoneName, kind, value, message, now, severity);
    }

    /// <summary>Issue ids include zone, record and issue so toast tags stay stable and unique. Accepted ones are marked, not left out.</summary>
    public static IReadOnlyList<NoticeIssue> Notices(IEnumerable<DnsZoneHealth> healths, DateTimeOffset now, Func<DnsZoneHealth, IReadOnlySet<string>>? accepted = null)
    {
        var all = new JsonArray();
        foreach (DnsZoneHealth health in healths)
        {
            JsonObject args = Args(health);
            if (accepted is not null) args["accepted"] = DnsCore.Strings(accepted(health));
            all.Add(args);
        }
        return DnsCore.Call("zoneNotices", new() { ["healths"] = all }, DnsCoreJson.Default.IReadOnlyListDnsZoneNoticeData)!
            .Select(notice => new NoticeIssue(
                notice.Id,
                NoticeKind.DnsZoneIssue,
                notice.Severity == DnsIssueSeverity.Critical ? NoticeSeverity.Critical : NoticeSeverity.Warning,
                notice.Group,
                notice.Subject,
                notice.Reason,
                "certs",
                notice.DetectedAt,
                Source: notice.Source,
                Accepted: notice.Accepted)).ToList();
    }

    private static JsonObject Args(DnsZoneHealth health) =>
        DnsCore.Node(health, DnsCoreJson.Default.DnsZoneHealth)!.AsObject();
}
