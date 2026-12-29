using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Certificates;

public enum DdnsRecordType
{
    A,
    AAAA
}

/// <summary>Health of one DDNS watch. Unknown never resolves an existing alert.</summary>
public enum DdnsHealth
{
    Unknown,
    Healthy,
    Pending,
    Mismatch,
    Cgnat,
    Private,
    Disabled,
    Error
}

public enum DdnsAlertTransition
{
    None,
    Fired,
    Resolved
}

/// <summary>A user-configured DDNS hostname to verify against a WAN IP.</summary>
public sealed class DdnsWatch
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Host { get; set; } = "";
    public string Hostname { get; set; } = "";
    public DdnsRecordType RecordType { get; set; } = DdnsRecordType.A;
    public int IntervalMinutes { get; set; } = 5;
    public bool Enabled { get; set; } = true;

    /// <summary>Ignore Cloudflare-proxied answers when the caller supplies that flag.</summary>
    public bool SkipProxied { get; set; }

    /// <summary>Consecutive mismatches required before the watch alerts. Values below one are treated as one.</summary>
    public int MismatchThreshold { get; set; } = 3;

    /// <summary>Minimum time since the first mismatch before the watch alerts.</summary>
    public int GraceMinutes { get; set; } = 5;

    [JsonIgnore]
    public TimeSpan Interval => TimeSpan.FromMinutes(Math.Max(1, IntervalMinutes));

    /// <summary>Alias for callers that persist polling intervals in seconds.</summary>
    [JsonIgnore]
    public int IntervalSeconds
    {
        get => Math.Max(1, IntervalMinutes) * 60;
        set => IntervalMinutes = Math.Max(1, (value + 59) / 60);
    }

    [JsonIgnore]
    public TimeSpan Grace => TimeSpan.FromMinutes(Math.Max(0, GraceMinutes));
}

/// <summary>One DNS answer plus the provider-specific proxied flag. DNS itself cannot report this flag.</summary>
public sealed record DdnsRecordAnswer(string Address, bool Proxied = false);

/// <summary>Result of comparing one WAN IP with the address records for a watch.</summary>
public sealed record DdnsComparison(
    bool Match,
    string? WanIp,
    IReadOnlyList<string> DnsAddresses,
    IReadOnlyList<string> MismatchedAddresses,
    bool Cgnat,
    bool Private,
    bool ProxiedSkipped,
    bool PollSucceeded,
    string? Error)
{
    public bool HasAnswers => DnsAddresses.Count > 0;
}

/// <summary>Persisted per-watch poll state. Alerting survives Unknown polls and pending mismatches.</summary>
public sealed record DdnsWatchState
{
    public int ConsecutiveMismatches { get; init; }
    public DateTimeOffset? FirstMismatchAt { get; init; }
    public bool Alerting { get; init; }
    public DdnsHealth LastHealth { get; init; } = DdnsHealth.Unknown;
    public string? LastWanIp { get; init; }
    public IReadOnlyList<string> LastDnsAddresses { get; init; } = [];
    public DateTimeOffset? LastCheckedAt { get; init; }

    [JsonIgnore]
    public bool IsAlerting => Alerting;
}

/// <summary>Safe observation shape intended for UI and history. Raw endpoint bodies are never stored.</summary>
public sealed record DdnsObservation(
    Guid WatchId,
    string Host,
    string Hostname,
    DdnsRecordType RecordType,
    string? WanIp,
    IReadOnlyList<string> DnsAddresses,
    bool Match,
    bool Cgnat,
    bool Private,
    bool ProxiedSkipped,
    string? Error,
    DdnsHealth Health,
    DateTimeOffset ObservedAt);

public sealed record DdnsEvaluation(
    DdnsWatch Watch,
    DdnsComparison Comparison,
    DdnsHealth Health,
    DdnsWatchState State,
    DdnsAlertTransition Transition,
    string Message,
    DateTimeOffset ObservedAt)
{
    public bool IsAlerting => State.Alerting;

    public DdnsObservation Observation => new(
        Watch.Id, Watch.Host, Watch.Hostname, Watch.RecordType,
        Comparison.WanIp, Comparison.DnsAddresses, Comparison.Match,
        Comparison.Cgnat, Comparison.Private, Comparison.ProxiedSkipped,
        Comparison.Error, Health, ObservedAt);
}

/// <summary>Pure IP normalization and DNS-answer comparison. No network access.</summary>
public static class DdnsComparer
{
    /// <summary>Canonicalizes IPv4, IPv6, bracketed IPv6 and IPv4-mapped IPv6. Invalid input returns null.</summary>
    public static string? NormalizeIp(string? value)
    {
        if (RustCore.TryNormalizeDnsIp(value, out string nativeIp))
            return nativeIp;

        if (string.IsNullOrWhiteSpace(value)) return null;
        string text = value.Trim();
        if (text.Length >= 2 && text[0] == '[' && text[^1] == ']') text = text[1..^1];
        IPAddress address;
        try
        {
            // DnsNames owns the shared IP validation rules; parse the normalized result again
            // so mapped IPv4 and scope identifiers can be reduced to one canonical form.
            address = IPAddress.Parse(DnsNames.RequireIp(text));
        }
        catch (ArgumentException)
        {
            return null;
        }

        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            address = new IPAddress(address.GetAddressBytes());
        return address.ToString();
    }

    public static bool IsCgnat(string? value)
    {
        string? normalized = NormalizeIp(value);
        if (normalized is null || !IPAddress.TryParse(normalized, out IPAddress? address) ||
            address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return false;
        byte[] bytes = address.GetAddressBytes();
        return bytes[0] == 100 && bytes[1] is >= 64 and <= 127;
    }

    /// <summary>True for RFC 1918, loopback, link-local, IPv6 ULA and CGNAT addresses that cannot be published directly.</summary>
    public static bool IsPrivate(string? value)
    {
        string? normalized = NormalizeIp(value);
        if (normalized is null || !IPAddress.TryParse(normalized, out IPAddress? address)) return false;
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            byte[] b = address.GetAddressBytes();
            return b[0] == 10 ||
                (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 169 && b[1] == 254) ||
                (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                b[0] == 127 ||
                b[0] == 0;
        }

        byte[] bytes = address.GetAddressBytes();
        return IPAddress.IsLoopback(address) ||
            address.IsIPv6LinkLocal ||
            address.IsIPv6SiteLocal ||
            (bytes[0] & 0xfe) == 0xfc ||
            address.Equals(IPAddress.IPv6Any);
    }

    public static DdnsComparison Compare(
        DdnsWatch watch,
        string? wanIp,
        IEnumerable<DdnsRecordAnswer>? answers,
        string? error = null)
    {
        ArgumentNullException.ThrowIfNull(watch);
        if (error is not null) return Unavailable(error, wanIp);

        string? wan = NormalizeIp(wanIp);
        if (wan is null) return Unavailable("WAN IP is missing or invalid.", null);

        List<string> addresses = [];
        List<string> mismatches = [];
        bool proxiedSkipped = false;
        bool match = false;
        int invalid = 0;
        if (answers is not null)
        {
            foreach (DdnsRecordAnswer answer in answers)
            {
                if (answer is null)
                {
                    invalid++;
                    continue;
                }

                string? address = NormalizeIp(answer.Address);
                if (address is null)
                {
                    invalid++;
                    continue;
                }

                if (!addresses.Contains(address, StringComparer.Ordinal))
                    addresses.Add(address);
                if (watch.SkipProxied && answer.Proxied)
                {
                    proxiedSkipped = true;
                    continue;
                }

                if (string.Equals(address, wan, StringComparison.Ordinal)) match = true;
                else if (!mismatches.Contains(address, StringComparer.Ordinal)) mismatches.Add(address);
            }
        }

        if (invalid > 0 && addresses.Count == 0)
            return Unavailable("DNS answers contained no valid IP address.", wan);

        return new DdnsComparison(match, wan, addresses, mismatches,
            IsCgnat(wan), IsPrivate(wan) && !IsCgnat(wan), proxiedSkipped, true, null);
    }

    public static DdnsComparison Compare(
        DdnsWatch watch,
        string? wanIp,
        IEnumerable<string>? answers)
    {
        ArgumentNullException.ThrowIfNull(watch);
        return Compare(watch, wanIp, answers?.Select(a => new DdnsRecordAnswer(a)));
    }

    /// <summary>Uses IDnsQueryClient output. A failed query stays unknown and never becomes a DNS mismatch.</summary>
    public static DdnsComparison Compare(DdnsWatch watch, string? wanIp, DnsQueryResult? result)
    {
        ArgumentNullException.ThrowIfNull(watch);
        if (result is null) return Unavailable("DNS query returned no result.", wanIp);
        if (!result.Success)
            return Unavailable(result.Error is { Length: > 0 } error
                ? error
                : FormattableString.Invariant($"DNS query failed with status {result.Status}."), wanIp);

        string type = watch.RecordType.ToString();
        IEnumerable<DdnsRecordAnswer> answers = result.Answers
            .Where(a => string.IsNullOrWhiteSpace(a.Type) || string.Equals(a.Type, type, StringComparison.OrdinalIgnoreCase))
            .Select(a => new DdnsRecordAnswer(a.Data));
        return Compare(watch, wanIp, answers);
    }

    public static DdnsComparison Unavailable(string error, string? wanIp = null)
    {
        string? wan = NormalizeIp(wanIp);
        return new DdnsComparison(false, wan, [], [], IsCgnat(wan), IsPrivate(wan) && !IsCgnat(wan), false, false, error);
    }
}

/// <summary>Pure transition, threshold and grace logic for one DDNS watch.</summary>
public static class DdnsHealthLogic
{
    public static DdnsEvaluation Evaluate(
        DdnsWatch watch,
        DdnsComparison comparison,
        DdnsWatchState? previous,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(watch);
        ArgumentNullException.ThrowIfNull(comparison);
        DdnsWatchState prior = previous ?? new();
        DateTimeOffset now = nowUtc.ToUniversalTime();

        if (!watch.Enabled)
        {
            DdnsWatchState state = Reset(prior, DdnsHealth.Disabled, comparison, now) with { Alerting = false };
            return Build(watch, comparison, DdnsHealth.Disabled, state,
                prior.Alerting ? DdnsAlertTransition.Resolved : DdnsAlertTransition.None,
                "DDNS watch is disabled.", now);
        }

        if (!comparison.PollSucceeded || comparison.Error is not null)
        {
            DdnsWatchState state = prior with
            {
                LastHealth = DdnsHealth.Unknown,
                LastWanIp = comparison.WanIp ?? prior.LastWanIp,
                LastDnsAddresses = comparison.DnsAddresses.Count > 0 ? comparison.DnsAddresses : prior.LastDnsAddresses,
                LastCheckedAt = now
            };
            return Build(watch, comparison, DdnsHealth.Unknown, state, DdnsAlertTransition.None,
                comparison.Error ?? "DDNS poll failed; health is unknown.", now);
        }

        if (comparison.Cgnat)
        {
            DdnsWatchState state = Reset(prior, DdnsHealth.Cgnat, comparison, now) with { Alerting = false };
            return Build(watch, comparison, DdnsHealth.Cgnat, state,
                prior.Alerting ? DdnsAlertTransition.Resolved : DdnsAlertTransition.None,
                "WAN IP is in the carrier-grade NAT range (100.64.0.0/10); public DDNS comparison is unreliable.", now);
        }

        if (comparison.Private)
        {
            DdnsWatchState state = Reset(prior, DdnsHealth.Private, comparison, now) with { Alerting = false };
            return Build(watch, comparison, DdnsHealth.Private, state,
                prior.Alerting ? DdnsAlertTransition.Resolved : DdnsAlertTransition.None,
                "WAN IP is private or special-purpose; it cannot be published by a public DDNS record.", now);
        }

        if (comparison.ProxiedSkipped && !comparison.Match && comparison.MismatchedAddresses.Count == 0)
        {
            DdnsWatchState state = prior with
            {
                LastHealth = DdnsHealth.Unknown,
                LastWanIp = comparison.WanIp ?? prior.LastWanIp,
                LastDnsAddresses = comparison.DnsAddresses,
                LastCheckedAt = now
            };
            return Build(watch, comparison, DdnsHealth.Unknown, state, DdnsAlertTransition.None,
                "All DNS answers are Cloudflare-proxied and were skipped; DDNS match is unknown.", now);
        }

        if (comparison.Match)
        {
            DdnsWatchState state = Reset(prior, DdnsHealth.Healthy, comparison, now) with { Alerting = false };
            return Build(watch, comparison, DdnsHealth.Healthy, state,
                prior.Alerting ? DdnsAlertTransition.Resolved : DdnsAlertTransition.None,
                "WAN IP matches the DDNS DNS answer.", now);
        }

        int threshold = Math.Max(1, watch.MismatchThreshold);
        TimeSpan grace = TimeSpan.FromMinutes(Math.Max(0, watch.GraceMinutes));
        int count = prior.ConsecutiveMismatches + 1;
        DateTimeOffset first = prior.FirstMismatchAt ?? now;
        TimeSpan elapsed = now - first;
        if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
        bool reached = count >= threshold && elapsed >= grace;
        DdnsHealth health = reached ? DdnsHealth.Mismatch : DdnsHealth.Pending;
        bool alerting = reached || prior.Alerting;
        DdnsWatchState next = prior with
        {
            ConsecutiveMismatches = count,
            FirstMismatchAt = first,
            Alerting = alerting,
            LastHealth = health,
            LastWanIp = comparison.WanIp,
            LastDnsAddresses = comparison.DnsAddresses,
            LastCheckedAt = now
        };
        DdnsAlertTransition transition = alerting && !prior.Alerting
            ? DdnsAlertTransition.Fired
            : DdnsAlertTransition.None;
        string message = comparison.HasAnswers
            ? FormattableString.Invariant($"WAN IP mismatch {count}/{threshold}; DNS answers: {string.Join(", ", comparison.DnsAddresses)}.")
            : FormattableString.Invariant($"No {watch.RecordType} DNS answer was found; mismatch {count}/{threshold}.");
        return Build(watch, comparison, health, next, transition, message, now);
    }

    /// <summary>Alias matching the ACME classifier name for callers that use one mental model.</summary>
    public static DdnsEvaluation Classify(
        DdnsWatch watch,
        DdnsComparison comparison,
        DdnsWatchState? previous,
        DateTimeOffset nowUtc) =>
        Evaluate(watch, comparison, previous, nowUtc);

    /// <summary>Convenience overload for a normalized WAN IP and plain DNS answer strings.</summary>
    public static DdnsEvaluation Evaluate(
        DdnsWatch watch,
        string? wanIp,
        IEnumerable<string>? answers,
        DdnsWatchState? previous,
        DateTimeOffset nowUtc) =>
        Evaluate(watch, DdnsComparer.Compare(watch, wanIp, answers), previous, nowUtc);

    private static DdnsWatchState Reset(
        DdnsWatchState prior,
        DdnsHealth health,
        DdnsComparison comparison,
        DateTimeOffset now) =>
        prior with
        {
            ConsecutiveMismatches = 0,
            FirstMismatchAt = null,
            LastHealth = health,
            LastWanIp = comparison.WanIp ?? prior.LastWanIp,
            LastDnsAddresses = comparison.DnsAddresses,
            LastCheckedAt = now
        };

    private static DdnsEvaluation Build(
        DdnsWatch watch,
        DdnsComparison comparison,
        DdnsHealth health,
        DdnsWatchState state,
        DdnsAlertTransition transition,
        string message,
        DateTimeOffset now) =>
        new(watch, comparison, health, state, transition, message, now);
}

/// <summary>Result of the user-configured WAN IP endpoint probe.</summary>
public sealed record DdnsWanIpResult(bool Configured, bool Success, string? Address, string? Error)
{
    public bool IsUnknown => !Configured || !Success;
}

/// <summary>
/// Fetches the WAN IP from exactly the endpoint the user configured. An empty endpoint is never replaced
/// with a third-party default. The response must be a single valid IP address.
/// </summary>
public sealed class DdnsWanIpProbe : IDisposable
{
    public const int MaxResponseChars = 256;
    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    public DdnsWanIpProbe(HttpClient? httpClient = null)
    {
        _http = httpClient ?? OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(10));
        _ownsClient = httpClient is null;
    }

    public async Task<DdnsWanIpResult> ProbeAsync(string? endpoint, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return new DdnsWanIpResult(false, false, null, "No WAN IP endpoint is configured.");

        string configured = endpoint.Trim();
        if (!Uri.TryCreate(configured, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
            uri.UserInfo.Length > 0)
            return new DdnsWanIpResult(true, false, null, "WAN IP endpoint must be an absolute HTTP or HTTPS URL without embedded credentials.");

        try
        {
            using HttpResponseMessage response = await _http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!response.IsSuccessStatusCode)
                return new DdnsWanIpResult(true, false, null,
                    FormattableString.Invariant($"WAN IP endpoint returned HTTP {(int)response.StatusCode}."));
            string text = (await response.Content.ReadAsStringAsync(ct)).Trim();
            if (text.Length == 0)
                return new DdnsWanIpResult(true, false, null, "WAN IP endpoint returned an empty response.");
            if (text.Length > MaxResponseChars)
                return new DdnsWanIpResult(true, false, null, "WAN IP endpoint response was too large.");
            string? address = DdnsComparer.NormalizeIp(text);
            return address is null
                ? new DdnsWanIpResult(true, false, null, "WAN IP endpoint did not return a single valid IP address.")
                : new DdnsWanIpResult(true, true, address, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException or TaskCanceledException)
        {
            return new DdnsWanIpResult(true, false, null, "WAN IP probe failed: " + ex.Message);
        }
    }

    public void Dispose()
    {
        if (_ownsClient) _http.Dispose();
    }
}

/// <summary>Periodic DDNS check: configured WAN endpoint, IDnsQueryClient lookup, pure comparison and health transition.</summary>
public sealed class DdnsMonitor : IDisposable
{
    private readonly IDnsQueryClient _dns;
    private readonly DdnsWanIpProbe _wanProbe;
    private readonly bool _ownsProbe;

    public DdnsMonitor(IDnsQueryClient dns, DdnsWanIpProbe? wanProbe = null)
    {
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
        _wanProbe = wanProbe ?? new DdnsWanIpProbe();
        _ownsProbe = wanProbe is null;
    }

    public async Task<DdnsEvaluation> PollAsync(
        DdnsWatch watch,
        string? wanIpEndpoint,
        DdnsWatchState? previous = null,
        DateTimeOffset? now = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(watch);
        DateTimeOffset at = (now ?? DateTimeOffset.UtcNow).ToUniversalTime();
        if (!watch.Enabled)
        {
            DdnsComparison disabled = new(false, null, [], [], false, false, false, true, null);
            return DdnsHealthLogic.Evaluate(watch, disabled, previous, at);
        }

        try
        {
            DnsNames.ValidateDomain(watch.Hostname);
        }
        catch (ArgumentException ex)
        {
            DdnsComparison invalid = DdnsComparer.Unavailable(ex.Message);
            return DdnsHealthLogic.Evaluate(watch, invalid, previous, at);
        }

        DdnsWanIpResult wan = await _wanProbe.ProbeAsync(wanIpEndpoint, ct);
        if (wan.IsUnknown)
        {
            DdnsComparison unavailable = DdnsComparer.Unavailable(wan.Error ?? "WAN IP is unknown.");
            return DdnsHealthLogic.Evaluate(watch, unavailable, previous, at);
        }

        DnsQueryResult result;
        try
        {
            result = await _dns.QueryAsync(watch.Hostname, watch.RecordType.ToString(), null, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DdnsComparison unavailable = DdnsComparer.Unavailable("DNS query failed: " + ex.Message, wan.Address);
            return DdnsHealthLogic.Evaluate(watch, unavailable, previous, at);
        }

        DdnsComparison comparison = DdnsComparer.Compare(watch, wan.Address, result);
        return DdnsHealthLogic.Evaluate(watch, comparison, previous, at);
    }

    public void Dispose()
    {
        if (_ownsProbe) _wanProbe.Dispose();
    }
}

/// <summary>Non-secret DDNS settings: watch definitions and the user-configured WAN IP endpoint.</summary>
public sealed class DdnsSettings
{
    public string? WanIpEndpoint { get; set; }
    public List<DdnsWatch> Watches { get; set; } = [];
    public Dictionary<Guid, DdnsWatchState> States { get; set; } = [];
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(DdnsSettings))]
internal sealed partial class DdnsJsonContext : JsonSerializerContext;

/// <summary>
/// Atomic JSON store for DDNS watches. This is a new non-secret file; CertSettings is deliberately not extended.
/// </summary>
public sealed class DdnsSettingsStore
{
    private readonly string _path;

    public DdnsSettingsStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("ddns-watches.json");

    public DdnsSettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                DdnsSettings? settings = JsonSerializer.Deserialize(
                    AtomicFile.ReadAllText(_path), DdnsJsonContext.Default.DdnsSettings);
                if (settings is not null)
                {
                    settings.Watches ??= [];
                    settings.States ??= [];
                    return settings;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new DdnsSettings();
    }

    private static readonly Lock Gate = new();

    /// <summary>Changes what is stored now. A check takes a while, and what was added meanwhile must not be lost.</summary>
    public void Update(Action<DdnsSettings> change)
    {
        lock (Gate)
        {
            DdnsSettings latest = Load();
            change(latest);
            Save(latest);
        }
    }

    public void Save(DdnsSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string? directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, DdnsJsonContext.Default.DdnsSettings), encrypt: false);
    }
}
