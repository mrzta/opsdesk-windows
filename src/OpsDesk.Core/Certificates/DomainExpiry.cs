using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Storage;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Certificates;

/// <summary>Registration state of a tracked domain. Unknown is never treated as healthy or expired.</summary>
public enum DomainExpiryState
{
    Unknown,
    Ok,
    Warning,
    Critical,
    Expired,
    Invalid
}

/// <summary>A registrable domain whose RDAP registration expiry should be watched.</summary>
public sealed class TrackedDomain
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Domain { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public int? WarnDays { get; set; }
    public int? CriticalDays { get; set; }
    public string Source { get; set; } = "";
}

/// <summary>Latest RDAP observation. Never contains contact data, only name/date/status metadata.</summary>
public sealed record DomainExpirySnapshot(
    string Domain,
    DateTimeOffset CheckedAt,
    DateTimeOffset? ExpiresAt,
    DomainExpiryState State,
    string Message)
{
    public string? Registrar { get; init; }
    public IReadOnlyList<string> Statuses { get; init; } = [];
    public IReadOnlyList<string> Nameservers { get; init; } = [];
    public bool SecureDns { get; init; }
    public string? Error { get; init; }
    public bool Alerting { get; init; }
    public RdapServiceSource ServiceSource { get; init; }
    public string? ServiceUrl { get; init; }
    public HttpStatusCode? StatusCode { get; init; }
    public TimeSpan? RetryAfter { get; init; }
    public DateTimeOffset? RetryAt { get; init; }
    public string? BootstrapError { get; init; }

    [JsonIgnore]
    public int? DaysLeft => ExpiresAt is { } expires
        ? (int)Math.Floor((expires - CheckedAt).TotalDays)
        : null;
}

/// <summary>Identifies the fixed registry directory used for an RDAP lookup.</summary>
public enum RdapServiceSource
{
    Unknown,
    IanaBootstrap,
    RdapOrgFallback
}

/// <summary>Structured RDAP lookup result. Failure is an unknown observation, not an expiry verdict.</summary>
public sealed record RdapExpiryResult(
    string Domain,
    bool Success,
    DateTimeOffset? ExpiresAt,
    IReadOnlyList<string> Statuses,
    string? Error)
{
    public string? Registrar { get; init; }
    public DateTimeOffset? RegisteredAt { get; init; }
    public DateTimeOffset? UpdatedAt { get; init; }
    public IReadOnlyList<string> Nameservers { get; init; } = [];
    public bool SecureDns { get; init; }
    public RdapServiceSource ServiceSource { get; init; }
    public string? ServiceUrl { get; init; }
    public HttpStatusCode? StatusCode { get; init; }

    /// <summary>Retry-After delay from the RDAP service, or from bootstrap when it forced fallback.</summary>
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>Absolute UTC next-attempt time paired with <see cref="RetryAfter"/>.</summary>
    public DateTimeOffset? RetryAt { get; init; }

    public string? BootstrapError { get; init; }
}

/// <summary>Threshold and identity rules for domain registration expiry.</summary>
public static class DomainExpiryLogic
{
    private static readonly IdnMapping Idn = new();

    public const int DefaultWarnDays = 30;
    public const int DefaultCriticalDays = 7;

    /// <summary>Deterministic alert identity so snooze/cooldown survives restarts and domain edits.</summary>
    public static Guid RuleId(string domain)
    {
        string normalized = Normalize(domain);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("domain:" + normalized));
        byte[] id = hash[..16];
        id[6] = (byte)((id[6] & 0x0f) | 0x50);
        id[8] = (byte)((id[8] & 0x3f) | 0x80);
        return new Guid(id);
    }

    public static string Normalize(string? domain)
    {
        try
        {
            return NormalizeForLookup(domain);
        }
        catch (ArgumentException)
        {
            return (domain ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        }
    }

    internal static string NormalizeForLookup(string? domain)
    {
        string name = (domain ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (name.Length == 0) return name;
        try
        {
            return Idn.GetAscii(name).TrimEnd('.').ToLowerInvariant();
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Domain is not a valid DNS name.", nameof(domain), ex);
        }
    }

    public static bool IsAlerting(DomainExpiryState state) =>
        state is DomainExpiryState.Warning or DomainExpiryState.Critical or DomainExpiryState.Expired or DomainExpiryState.Invalid;

    public static AlertSeverity Severity(DomainExpiryState state) =>
        state is DomainExpiryState.Critical or DomainExpiryState.Expired or DomainExpiryState.Invalid
            ? AlertSeverity.Critical
            : AlertSeverity.Warning;

    /// <summary>Classifies a successful RDAP observation. Registry holds are flagged separately from mere expiry.</summary>
    public static DomainExpirySnapshot Classify(
        TrackedDomain tracked,
        RdapExpiryResult result,
        DateTimeOffset now,
        int defaultWarnDays = DefaultWarnDays,
        int defaultCriticalDays = DefaultCriticalDays)
    {
        ArgumentNullException.ThrowIfNull(tracked);
        ArgumentNullException.ThrowIfNull(result);
        int warn = Math.Max(1, tracked.WarnDays ?? defaultWarnDays);
        int critical = Math.Clamp(tracked.CriticalDays ?? defaultCriticalDays, 0, warn);
        string domain = Normalize(tracked.Domain);

        if (!result.Success || result.ExpiresAt is null)
        {
            string message = result.Error is { Length: > 0 } error
                ? $"RDAP registration data is unavailable: {error}"
                : "RDAP did not publish a registration expiration date.";
            return new DomainExpirySnapshot(domain, now.ToUniversalTime(), null, DomainExpiryState.Unknown, message)
            {
                Registrar = result.Registrar,
                Statuses = result.Statuses,
                Nameservers = result.Nameservers,
                SecureDns = result.SecureDns,
                Error = result.Error,
                ServiceSource = result.ServiceSource,
                ServiceUrl = result.ServiceUrl,
                StatusCode = result.StatusCode,
                RetryAfter = result.RetryAfter,
                RetryAt = result.RetryAt,
                BootstrapError = result.BootstrapError
            };
        }

        double days = (result.ExpiresAt.Value - now.ToUniversalTime()).TotalDays;
        DomainExpiryState state;
        string stateMessage;
        bool hold = result.Statuses.Any(status => status.Contains("hold", StringComparison.OrdinalIgnoreCase)
            || status.Contains("pending delete", StringComparison.OrdinalIgnoreCase)
            || status.Contains("redemption", StringComparison.OrdinalIgnoreCase));
        if (days < 0)
        {
            state = DomainExpiryState.Expired;
            stateMessage = $"{domain} expired {Math.Abs((int)Math.Floor(days))} day(s) ago.";
        }
        else if (days <= critical)
        {
            state = hold ? DomainExpiryState.Invalid : DomainExpiryState.Critical;
            stateMessage = hold
                ? $"{domain} is in a registry hold/redeem state and expires in {(int)Math.Floor(days)} day(s)."
                : $"{domain} registration expires in {(int)Math.Floor(days)} day(s).";
        }
        else if (days <= warn)
        {
            state = hold ? DomainExpiryState.Invalid : DomainExpiryState.Warning;
            stateMessage = hold
                ? $"{domain} is in a registry hold/redeem state and expires in {(int)Math.Floor(days)} day(s)."
                : $"{domain} registration expires in {(int)Math.Floor(days)} day(s).";
        }
        else
        {
            state = DomainExpiryState.Ok;
            stateMessage = $"{domain} registration expires in {(int)Math.Floor(days)} day(s).";
        }

        return new DomainExpirySnapshot(domain, now.ToUniversalTime(), result.ExpiresAt, state, stateMessage)
        {
            Registrar = result.Registrar,
            Statuses = result.Statuses,
            Nameservers = result.Nameservers,
            SecureDns = result.SecureDns,
            ServiceSource = result.ServiceSource,
            ServiceUrl = result.ServiceUrl,
            StatusCode = result.StatusCode,
            RetryAfter = result.RetryAfter,
            RetryAt = result.RetryAt,
            BootstrapError = result.BootstrapError
        };
    }

    /// <summary>Transitions only on real state changes; Unknown never resolves an existing alert.</summary>
    public static bool ShouldPublish(bool wasAlerting, DomainExpiryState next) =>
        IsAlerting(next) != wasAlerting && (IsAlerting(next) || next == DomainExpiryState.Ok);
}

/// <summary>Minimal read-only RDAP client. No WHOIS fallback and no contact-data parsing.</summary>
public sealed class RdapExpiryClient : IDisposable
{
    public const int MaxResponseBytes = 1024 * 1024;
    public const int MaxRedirects = 3;
    public const int MaxJsonDepth = 64;
    public static readonly TimeSpan BootstrapCacheDuration = TimeSpan.FromHours(24);
    public static readonly TimeSpan BootstrapFailureCacheDuration = TimeSpan.FromMinutes(5);

    private const int MaxBootstrapServices = 1024;
    private const int MaxSuffixesPerService = 256;
    private const int MaxServiceUrlsPerEntry = 8;

    private static readonly Uri IanaBootstrapUri = new("https://data.iana.org/rdap/dns.json");
    private const string FallbackServiceUrl = "https://rdap.org";

    private readonly HttpClient _http;
    private readonly TimeSpan _timeout;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _bootstrapGate = new(1, 1);
    private readonly object _backoffGate = new();
    private readonly Dictionary<Uri, DateTimeOffset> _serviceBackoffUntil = new();
    private IReadOnlyDictionary<string, BootstrapService>? _bootstrapServices;
    private DateTimeOffset _bootstrapExpiresAt;
    private DateTimeOffset _bootstrapRetryAt;
    private RetryDirective? _bootstrapRetry;
    private string? _bootstrapError;

    public RdapExpiryClient(HttpMessageHandler? handler = null, TimeSpan? timeout = null)
        : this(handler, timeout, null)
    {
    }

    public RdapExpiryClient(HttpMessageHandler? handler, TimeSpan? timeout, TimeProvider? timeProvider)
    {
        _timeout = timeout ?? TimeSpan.FromSeconds(10);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_timeout, TimeSpan.Zero, nameof(timeout));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false }, disposeHandler: handler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public async Task<RdapExpiryResult> LookupAsync(string domain, CancellationToken ct = default)
    {
        string name = DnsNames.ValidateDomain(DomainExpiryLogic.NormalizeForLookup(domain));
        ServiceSelection? selection = null;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_timeout);
        try
        {
            selection = await SelectServiceAsync(name, cts.Token).ConfigureAwait(false);
            RdapExpiryResult result = await LookupFromServiceAsync(name, selection, cts.Token).ConfigureAwait(false);
            return ApplySelection(result, selection);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return ApplySelection(Fail(name, $"RDAP did not respond within {_timeout.TotalSeconds:0} seconds."), selection);
        }
        catch (HttpRequestException ex)
        {
            return ApplySelection(Fail(name, "RDAP request failed: " + ex.Message), selection);
        }
        catch (IOException)
        {
            return ApplySelection(Fail(name, "RDAP response could not be read."), selection);
        }
    }

    private async Task<ServiceSelection> SelectServiceAsync(string domain, CancellationToken ct)
    {
        await _bootstrapGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            if (_bootstrapServices is not null && now < _bootstrapExpiresAt)
                return SelectCachedService(domain, _bootstrapServices);
            if (now < _bootstrapRetryAt)
                return FallbackSelection(_bootstrapError, _bootstrapRetry);

            _bootstrapServices = null;
            BootstrapLoad load;
            try
            {
                load = await FetchBootstrapAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                load = new BootstrapLoad(null, "IANA RDAP bootstrap did not respond in time.", null);
            }
            catch (HttpRequestException)
            {
                load = new BootstrapLoad(null, "IANA RDAP bootstrap request failed.", null);
            }
            catch (IOException)
            {
                load = new BootstrapLoad(null, "IANA RDAP bootstrap response could not be read.", null);
            }
            catch (InvalidDataException)
            {
                load = new BootstrapLoad(null, "IANA RDAP bootstrap response was invalid or exceeded the size limit.", null);
            }
            catch (JsonException)
            {
                load = new BootstrapLoad(null, "IANA RDAP bootstrap JSON was invalid.", null);
            }

            if (load.Services is not null)
            {
                _bootstrapServices = load.Services;
                _bootstrapExpiresAt = _timeProvider.GetUtcNow().Add(BootstrapCacheDuration);
                _bootstrapRetryAt = DateTimeOffset.MinValue;
                _bootstrapRetry = null;
                _bootstrapError = null;
                return SelectCachedService(domain, load.Services);
            }

            _bootstrapError = load.Error;
            _bootstrapRetry = load.Retry;
            _bootstrapRetryAt = load.Retry?.At ?? _timeProvider.GetUtcNow().Add(BootstrapFailureCacheDuration);
            return FallbackSelection(_bootstrapError, _bootstrapRetry);
        }
        finally
        {
            _bootstrapGate.Release();
        }
    }

    private ServiceSelection SelectCachedService(
        string domain,
        IReadOnlyDictionary<string, BootstrapService> services)
    {
        string[] labels = domain.Split('.');
        for (int start = 0; start < labels.Length; start++)
        {
            string suffix = string.Join('.', labels, start, labels.Length - start);
            if (!services.TryGetValue(suffix, out BootstrapService? service)) continue;
            return new ServiceSelection(RdapServiceSource.IanaBootstrap, service.Url, null, null);
        }
        return FallbackSelection("IANA RDAP bootstrap has no service for this TLD.", null);
    }

    private static ServiceSelection FallbackSelection(string? error, RetryDirective? retry) =>
        new(RdapServiceSource.RdapOrgFallback, FallbackServiceUrl, error, retry);

    private async Task<BootstrapLoad> FetchBootstrapAsync(CancellationToken ct)
    {
        Uri current = IanaBootstrapUri;
        for (int hop = 0; hop <= MaxRedirects; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using HttpResponseMessage response = await _http
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
            {
                if (hop == MaxRedirects)
                    return new BootstrapLoad(null, "Too many IANA RDAP bootstrap redirects.", null);
                Uri? target;
                try
                {
                    target = response.Headers.Location is { } location
                        ? location.IsAbsoluteUri ? location : new Uri(current, location)
                        : null;
                }
                catch (UriFormatException)
                {
                    return new BootstrapLoad(null, "IANA RDAP bootstrap redirect was blocked.", null);
                }
                if (target is null || !target.IsAbsoluteUri || target.Scheme != Uri.UriSchemeHttps
                    || !string.IsNullOrEmpty(target.UserInfo))
                    return new BootstrapLoad(null, "IANA RDAP bootstrap redirect was blocked.", null);
                current = target;
                continue;
            }

            RetryDirective? retry = ReadRetryAfter(response, _timeProvider.GetUtcNow());
            if (!response.IsSuccessStatusCode)
                return new BootstrapLoad(null, $"IANA RDAP bootstrap returned HTTP {(int)response.StatusCode}.", retry);

            byte[] body;
            try
            {
                body = await ReadCappedAsync(response.Content, ct).ConfigureAwait(false);
            }
            catch (InvalidDataException)
            {
                return new BootstrapLoad(null, "IANA RDAP bootstrap response exceeded the size limit.", null);
            }
            return new BootstrapLoad(ParseBootstrap(body), null, null);
        }
        return new BootstrapLoad(null, "Too many IANA RDAP bootstrap redirects.", null);
    }

    private async Task<RdapExpiryResult> LookupFromServiceAsync(
        string domain,
        ServiceSelection selection,
        CancellationToken ct)
    {
        Uri serviceBase = new(selection.Url, UriKind.Absolute);
        if (TryGetBackoff(serviceBase, _timeProvider.GetUtcNow(), out RetryDirective? serviceBackoff))
            return Fail(domain, "RDAP service asked to wait before retrying.", retry: serviceBackoff);

        string prefix = selection.Url.EndsWith('/') ? selection.Url : selection.Url + "/";
        Uri current = new(prefix + "domain/" + Uri.EscapeDataString(domain), UriKind.Absolute);
        List<Uri> attempted = [];
        for (int hop = 0; hop <= MaxRedirects; hop++)
        {
            if (TryGetBackoff(current, _timeProvider.GetUtcNow(), out RetryDirective? backoff))
                return Fail(domain, "RDAP service asked to wait before retrying.", retry: backoff);

            attempted.Add(current);
            using var request = new HttpRequestMessage(HttpMethod.Get, current);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/rdap+json"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using HttpResponseMessage response = await _http
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
            {
                if (hop == MaxRedirects)
                    return Fail(domain, "Too many RDAP redirects.", response.StatusCode);
                Uri? target;
                try
                {
                    target = response.Headers.Location is { } location
                        ? location.IsAbsoluteUri ? location : new Uri(current, location)
                        : null;
                }
                catch (UriFormatException)
                {
                    return Fail(domain, "RDAP redirect was blocked.", response.StatusCode);
                }
                if (target is null || !target.IsAbsoluteUri || target.Scheme != Uri.UriSchemeHttps
                    || !string.IsNullOrEmpty(target.UserInfo))
                    return Fail(domain, "RDAP redirect was blocked.", response.StatusCode);
                current = target;
                continue;
            }

            RetryDirective? retry = ReadRetryAfter(response, _timeProvider.GetUtcNow());
            if (retry is not null)
            {
                attempted.Add(serviceBase);
                RememberBackoff(attempted, retry);
                return Fail(domain, $"RDAP returned HTTP {(int)response.StatusCode}.", response.StatusCode, retry);
            }

            if (response.StatusCode == HttpStatusCode.NotFound)
                return Fail(domain, "The registry does not publish RDAP data for this TLD or domain.", response.StatusCode);
            if (!response.IsSuccessStatusCode)
                return Fail(domain, $"RDAP returned HTTP {(int)response.StatusCode}.", response.StatusCode);

            byte[] body;
            try
            {
                body = await ReadCappedAsync(response.Content, ct).ConfigureAwait(false);
            }
            catch (InvalidDataException)
            {
                return Fail(domain, "RDAP response exceeded the size limit.", response.StatusCode);
            }

            return Parse(domain, body) with { StatusCode = response.StatusCode };
        }
        return Fail(domain, "Too many RDAP redirects.");
    }

    private RdapExpiryResult ApplySelection(RdapExpiryResult result, ServiceSelection? selection)
    {
        if (selection is null) return result;
        RdapExpiryResult selected = result with
        {
            ServiceSource = selection.Source,
            ServiceUrl = selection.Url,
            BootstrapError = selection.BootstrapError
        };
        if (selected.RetryAfter is null && selection.Retry is { } retry)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            TimeSpan remaining = retry.At > now ? retry.At - now : TimeSpan.Zero;
            return selected with { RetryAfter = remaining, RetryAt = retry.At };
        }
        return selected;
    }

    private static RdapExpiryResult Fail(
        string domain,
        string error,
        HttpStatusCode? statusCode = null,
        RetryDirective? retry = null) =>
        new(domain, false, null, [], error)
        {
            StatusCode = statusCode,
            RetryAfter = retry?.Delay,
            RetryAt = retry?.At
        };

    private static RetryDirective? ReadRetryAfter(HttpResponseMessage response, DateTimeOffset now)
    {
        if (response.StatusCode is not (HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
            || !response.Headers.TryGetValues("Retry-After", out IEnumerable<string>? values)) return null;

        foreach (string header in values)
        {
            if (!RetryConditionHeaderValue.TryParse(header, out RetryConditionHeaderValue? value) || value is null) continue;
            DateTimeOffset retryAt;
            TimeSpan delay;
            if (value.Delta is { } delta)
            {
                if (delta < TimeSpan.Zero) continue;
                try
                {
                    retryAt = now.Add(delta);
                }
                catch (ArgumentOutOfRangeException)
                {
                    retryAt = DateTimeOffset.MaxValue;
                }
                delay = retryAt - now;
            }
            else if (value.Date is { } date)
            {
                retryAt = date.ToUniversalTime();
                if (retryAt < now) retryAt = now;
                delay = retryAt - now;
            }
            else
            {
                continue;
            }
            return new RetryDirective(delay, retryAt);
        }
        return null;
    }

    private bool TryGetBackoff(Uri uri, DateTimeOffset now, out RetryDirective? retry)
    {
        lock (_backoffGate)
        {
            if (_serviceBackoffUntil.TryGetValue(uri, out DateTimeOffset until) && now < until)
            {
                retry = new RetryDirective(until - now, until);
                return true;
            }
        }
        retry = null;
        return false;
    }

    private void RememberBackoff(IEnumerable<Uri> uris, RetryDirective retry)
    {
        lock (_backoffGate)
        {
            foreach (Uri uri in uris)
            {
                if (!_serviceBackoffUntil.TryGetValue(uri, out DateTimeOffset existing) || retry.At > existing)
                    _serviceBackoffUntil[uri] = retry.At;
            }
        }
    }

    private static IReadOnlyDictionary<string, BootstrapService> ParseBootstrap(byte[] body)
    {
        string? native=RustCore.ParseRdapBootstrap(Encoding.UTF8.GetString(body));
        if(!string.IsNullOrWhiteSpace(native))
        {
            try
            {
                using JsonDocument nativeDocument=JsonDocument.Parse(native);
                if(nativeDocument.RootElement.ValueKind==JsonValueKind.Array)
                {
                    var nativeServices=new Dictionary<string,BootstrapService>(StringComparer.OrdinalIgnoreCase);
                    foreach(JsonElement item in nativeDocument.RootElement.EnumerateArray())
                    {
                        string? suffix=item.TryGetProperty("suffix",out JsonElement s)?s.GetString():null;
                        string? url=item.TryGetProperty("url",out JsonElement u)?u.GetString():null;
                        if(!string.IsNullOrWhiteSpace(suffix)&&!string.IsNullOrWhiteSpace(url)&&TryCreateBootstrapUri(url))
                            nativeServices.TryAdd(suffix,new BootstrapService(url));
                    }
                    if(nativeServices.Count>0)return nativeServices;
                }
            }
            catch(JsonException){}
        }

        using JsonDocument document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = MaxJsonDepth });
        JsonElement root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !TryGet(root, "services", out JsonElement entries)
            || entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() > MaxBootstrapServices)
            throw new InvalidDataException("Invalid IANA RDAP bootstrap.");

        var services = new Dictionary<string, BootstrapService>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonElement entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Array || entry.GetArrayLength() < 2) continue;
            JsonElement suffixEntries = entry[0];
            JsonElement urlEntries = entry[1];
            if (suffixEntries.ValueKind != JsonValueKind.Array || suffixEntries.GetArrayLength() > MaxSuffixesPerService
                || urlEntries.ValueKind != JsonValueKind.Array) continue;

            var suffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonElement item in suffixEntries.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || item.GetString() is not { Length: > 0 } text) continue;
                string suffix;
                try
                {
                    suffix = DomainExpiryLogic.NormalizeForLookup(text);
                }
                catch (ArgumentException)
                {
                    continue;
                }
                if (IsValidSuffix(suffix)) suffixes.Add(suffix);
            }
            if (suffixes.Count == 0) continue;

            BootstrapService? service = null;
            int urlCount = urlEntries.GetArrayLength();
            for (int index = 0; index < urlCount && index < MaxServiceUrlsPerEntry; index++)
            {
                if (urlEntries[index].ValueKind != JsonValueKind.String
                    || urlEntries[index].GetString() is not { Length: > 0 } url
                    || !TryCreateBootstrapUri(url)) continue;
                service = new BootstrapService(url);
                break;
            }
            if (service is null) continue;
            foreach (string suffix in suffixes)
                services.TryAdd(suffix, service);
        }
        if (services.Count == 0) throw new InvalidDataException("IANA RDAP bootstrap has no usable services.");
        return services;
    }

    private static bool TryCreateBootstrapUri(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value != value.Trim()
            || !Uri.TryCreate(value, UriKind.Absolute, out Uri? parsed)) return false;
        return parsed.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(parsed.UserInfo)
            && parsed.Query.Length == 0 && parsed.Fragment.Length == 0;
    }

    private static bool IsValidSuffix(string suffix)
    {
        if (suffix.Length is 0 or > 253 || IPAddress.TryParse(suffix, out _)) return false;
        foreach (string label in suffix.Split('.'))
        {
            if (label.Length is 0 or > 63 || !IsAsciiAlphaNumeric(label[0]) || !IsAsciiAlphaNumeric(label[^1])) return false;
            foreach (char character in label)
            {
                if (!IsAsciiAlphaNumeric(character) && character != '-') return false;
            }
        }
        return true;
    }

    private static bool IsAsciiAlphaNumeric(char value) =>
        value is >= 'a' and <= 'z' or >= '0' and <= '9';

    private static async Task<byte[]> ReadCappedAsync(HttpContent content, CancellationToken ct)
    {
        await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes) throw new InvalidDataException("RDAP response too large.");
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private static RdapExpiryResult Parse(string domain, byte[] body)
    {
        string? native=RustCore.ParseRdapResponse(domain,Encoding.UTF8.GetString(body));
        if(!string.IsNullOrWhiteSpace(native))
        {
            try
            {
                using JsonDocument document=JsonDocument.Parse(native);
                JsonElement root=document.RootElement;
                bool success=root.TryGetProperty("success",out JsonElement ok)&&ok.ValueKind==JsonValueKind.True;
                if(success)
                {
                    DateTimeOffset? expires=RdapUnix(root,"expires_at");
                    DateTimeOffset? registered=RdapUnix(root,"registered_at");
                    DateTimeOffset? updated=RdapUnix(root,"updated_at");
                    IReadOnlyList<string> statuses=RdapStrings(root,"statuses");
                    IReadOnlyList<string> nameservers=RdapStrings(root,"nameservers");
                    bool secure=root.TryGetProperty("secure_dns",out JsonElement secureElement)&&secureElement.ValueKind==JsonValueKind.True;
                    string? registrar=root.TryGetProperty("registrar",out JsonElement registrarElement)&&registrarElement.ValueKind==JsonValueKind.String?registrarElement.GetString():null;
                    return new RdapExpiryResult(domain,true,expires,statuses,null){
                        Registrar=registrar,RegisteredAt=registered,UpdatedAt=updated,
                        Nameservers=nameservers,SecureDns=secure};
                }
                string? error=root.TryGetProperty("error",out JsonElement errorElement)&&errorElement.ValueKind==JsonValueKind.String?errorElement.GetString():null;
                return Fail(domain,error??"Invalid RDAP response.");
            }
            catch(JsonException){}
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = MaxJsonDepth });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Fail(domain, "Invalid RDAP response.");

            List<string> statuses = [];
            if (TryGet(root, "status", out JsonElement status) && status.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in status.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } text)
                        statuses.Add(Truncate(text, 64));
                }
            }

            DateTimeOffset? expiration = null;
            DateTimeOffset? registered = null;
            DateTimeOffset? updated = null;
            if (TryGet(root, "events", out JsonElement events) && events.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in events.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    string? action = GetString(item, "eventAction");
                    DateTimeOffset? date = ParseDate(GetString(item, "eventDate"));
                    if (date is null || action is null) continue;
                    if (action.Equals("expiration", StringComparison.OrdinalIgnoreCase)) expiration = date;
                    else if (action.Equals("registration", StringComparison.OrdinalIgnoreCase)) registered = date;
                    else if (action.Equals("last changed", StringComparison.OrdinalIgnoreCase)) updated = date;
                }
            }

            string? registrar = null;
            if (TryGet(root, "entities", out JsonElement entities) && entities.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement entity in entities.EnumerateArray())
                {
                    if (entity.ValueKind != JsonValueKind.Object) continue;
                    if (!TryGet(entity, "roles", out JsonElement roles) || roles.ValueKind != JsonValueKind.Array
                        || !roles.EnumerateArray().Any(r => r.ValueKind == JsonValueKind.String
                            && string.Equals(r.GetString(), "registrar", StringComparison.OrdinalIgnoreCase)))
                        continue;
                    registrar = ReadVcardName(entity);
                    if (registrar is not null) break;
                }
            }

            List<string> nameservers = [];
            if (TryGet(root, "nameservers", out JsonElement ns) && ns.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in ns.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    string? host = GetString(item, "ldhName");
                    if (host is { Length: > 0 }) nameservers.Add(Truncate(host.TrimEnd('.').ToLowerInvariant(), 253));
                }
            }

            bool secure = TryGet(root, "secureDNS", out JsonElement secureDns) && secureDns.ValueKind == JsonValueKind.Object
                && TryGet(secureDns, "delegationSigned", out JsonElement signed) && signed.ValueKind is JsonValueKind.True;

            return new RdapExpiryResult(domain, true, expiration, statuses, null)
            {
                Registrar = registrar,
                RegisteredAt = registered,
                UpdatedAt = updated,
                Nameservers = nameservers,
                SecureDns = secure
            };
        }
        catch (JsonException)
        {
            return Fail(domain, "Invalid RDAP JSON.");
        }
    }

    private static string? ReadVcardName(JsonElement entity)
    {
        if (!TryGet(entity, "vcardArray", out JsonElement vcard) || vcard.ValueKind != JsonValueKind.Array
            || vcard.GetArrayLength() < 2) return null;
        JsonElement properties = vcard[1];
        if (properties.ValueKind != JsonValueKind.Array) return null;
        foreach (JsonElement property in properties.EnumerateArray())
        {
            if (property.ValueKind != JsonValueKind.Array || property.GetArrayLength() < 4) continue;
            if (property[0].ValueKind != JsonValueKind.String
                || !string.Equals(property[0].GetString(), "fn", StringComparison.OrdinalIgnoreCase)) continue;
            if (property[3].ValueKind == JsonValueKind.String && property[3].GetString() is { Length: > 0 } name)
                return Truncate(name, 160);
        }
        return null;
    }

    private static DateTimeOffset? RdapUnix(JsonElement root,string name)=>
        root.TryGetProperty(name,out JsonElement value)&&value.ValueKind!=JsonValueKind.Null&&value.TryGetInt64(out long seconds)
            ?DateTimeOffset.FromUnixTimeSeconds(seconds):null;

    private static IReadOnlyList<string> RdapStrings(JsonElement root,string name)
    {
        if(!root.TryGetProperty(name,out JsonElement array)||array.ValueKind!=JsonValueKind.Array)return [];
        var values=new List<string>();
        foreach(JsonElement item in array.EnumerateArray())
            if(item.ValueKind==JsonValueKind.String&&item.GetString() is {Length:>0} value)values.Add(value);
        return values;
    }

    private static DateTimeOffset? ParseDate(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset parsed)
            ? parsed
            : null;

    private static string? GetString(JsonElement element, string name) =>
        TryGet(element, name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static bool TryGet(JsonElement element, string name, out JsonElement value)
    {
        if (element.TryGetProperty(name, out value)) return true;
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
            value = property.Value;
            return true;
        }
        return false;
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];

    private sealed record BootstrapService(string Url);

    private sealed record ServiceSelection(
        RdapServiceSource Source,
        string Url,
        string? BootstrapError,
        RetryDirective? Retry);

    private sealed record BootstrapLoad(
        IReadOnlyDictionary<string, BootstrapService>? Services,
        string? Error,
        RetryDirective? Retry);

    private sealed record RetryDirective(TimeSpan Delay, DateTimeOffset At);

    public void Dispose()
    {
        _http.Dispose();
        _bootstrapGate.Dispose();
    }
}

/// <summary>Tracked domains plus the latest RDAP snapshot per normalized domain.</summary>
public sealed class DomainExpirySettings
{
    public int WarnDays { get; set; } = DomainExpiryLogic.DefaultWarnDays;
    public int CriticalDays { get; set; } = DomainExpiryLogic.DefaultCriticalDays;
    public List<TrackedDomain> Domains { get; set; } = [];
    public List<DomainExpirySnapshot> Snapshots { get; set; } = [];
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(DomainExpirySettings))]
internal sealed partial class DomainExpiryJsonContext : JsonSerializerContext;

/// <summary>Atomic JSON store for registration watches and their last observation.</summary>
public sealed class DomainExpiryStore
{
    private readonly string _path;

    public DomainExpiryStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("domain-expiry.json");

    public DomainExpirySettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                DomainExpirySettings? settings = JsonSerializer.Deserialize(
                    AtomicFile.ReadAllText(_path), DomainExpiryJsonContext.Default.DomainExpirySettings);
                if (settings is not null)
                {
                    settings.Domains ??= [];
                    settings.Snapshots ??= [];
                    return settings;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return new DomainExpirySettings();
    }

    private static readonly Lock Gate = new();

    /// <summary>Changes what is stored now. A check takes a while, and what was added meanwhile must not be lost.</summary>
    public void Update(Action<DomainExpirySettings> change)
    {
        lock (Gate)
        {
            DomainExpirySettings latest = Load();
            change(latest);
            Save(latest);
        }
    }

    public void Save(DomainExpirySettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string? directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, DomainExpiryJsonContext.Default.DomainExpirySettings), encrypt: false);
    }
}
