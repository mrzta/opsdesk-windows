using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Dns;

/// <summary>The Rust core reported a failure that is not a rejected argument.</summary>
internal sealed class DnsCoreException(string message) : InvalidOperationException(message);

/// <summary>Calls the DNS logic in the Rust core. C# only runs the lookups and web requests it asks for.</summary>
internal static class DnsCore
{
    internal static T? Call<T>(string operation, JsonObject args, JsonTypeInfo<T> type) =>
        CoreReply.Read(RustCore.DnsCall(operation, args.ToJsonString()), type, message => new DnsCoreException(message));

    internal static string Text(string operation, JsonObject args) => Call(operation, args, DnsCoreJson.Default.String) ?? "";

    /// <summary>Runs an operation that needs lookups: it asks, C# answers, until it returns its result.</summary>
    /// <param name="keepPartial">A failed lookup ends the questions instead of the whole operation.</param>
    internal static async Task<T> RunAsync<T>(
        string operation,
        JsonObject args,
        JsonTypeInfo<T> type,
        Func<DnsCoreQuery, Task<DnsQueryResult>> query,
        Func<DnsCoreFetch, Task<DnsCoreFetchReply>>? fetch,
        bool keepPartial)
    {
        var replies = new JsonArray();
        args["replies"] = replies;
        while (true)
        {
            DnsCoreStep step = Call(operation, args, DnsCoreJson.Default.DnsCoreStep)
                ?? throw new DnsCoreException("The DNS core returned no step.");
            if (step.Fetch is { } request && fetch is not null)
            {
                replies.Add(Node(await fetch(request).ConfigureAwait(false), DnsCoreJson.Default.DnsCoreFetchReply));
                continue;
            }
            if (step.Queries is not { Count: > 0 } queries)
                return step.Result.Deserialize(type) ?? throw new DnsCoreException("The DNS core returned no result.");

            using var gate = new SemaphoreSlim(DnsAuditLimits.MaxConcurrentQueries);
            Task<DnsQueryResult>[] running = queries.Select(async item =>
            {
                await gate.WaitAsync().ConfigureAwait(false);
                try { return await query(item).ConfigureAwait(false); }
                finally { gate.Release(); }
            }).ToArray();
            await ((Task)Task.WhenAll(running)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            foreach (Task<DnsQueryResult> task in running)
            {
                if (task.IsFaulted && keepPartial)
                {
                    replies.Add(new JsonObject { ["lost"] = true });
                    break;
                }
                replies.Add(Node(await task.ConfigureAwait(false), DnsCoreJson.Default.DnsQueryResult));
            }
        }
    }

    internal static JsonNode? Node<T>(T value, JsonTypeInfo<T> type) => CoreReply.Node(value, type);

    internal static JsonArray Strings(IEnumerable<string>? values) =>
        new((values ?? []).Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());
}

internal sealed record DnsCoreQuery(string Name, string Type, string? Resolver);

internal sealed record DnsCoreFetch(string Url, string? Base, IReadOnlyList<string> Accept, int MaxBytes, bool SameDeadline = false);

/// <summary>What a web request came to. Nothing set means that the body could not be read.</summary>
internal sealed record DnsCoreFetchReply
{
    public int? Status { get; init; }
    public string? Url { get; init; }
    public string? Location { get; init; }
    public string? Body { get; init; }
    public bool TimedOut { get; init; }
    public bool TooLarge { get; init; }
    public string? Blocked { get; init; }
    public string? Failed { get; init; }
}

internal sealed record DnsCoreStep
{
    public IReadOnlyList<DnsCoreQuery>? Queries { get; init; }
    public DnsCoreFetch? Fetch { get; init; }
    public JsonElement Result { get; init; }
}

/// <summary>Answers per name, in the order they were found.</summary>
internal sealed record DnsNamedValues(string Name, IReadOnlyList<string> Values)
{
    internal static IReadOnlyList<DnsNamedValues> From(IReadOnlyDictionary<string, IReadOnlyList<string>> values) =>
        values.Select(pair => new DnsNamedValues(pair.Key, pair.Value)).ToList();

    internal static Dictionary<string, IReadOnlyList<string>> ToDictionary(IEnumerable<DnsNamedValues> values) =>
        values.ToDictionary(item => item.Name, item => item.Values, StringComparer.OrdinalIgnoreCase);
}

internal sealed record DnsZoneProbeData(
    IReadOnlyList<string> PublicNameServers,
    IReadOnlyList<string>? ProviderNameServers,
    IReadOnlyList<string> Caa,
    IReadOnlyList<string> Spf,
    IReadOnlyList<string> Dmarc,
    IReadOnlyList<DnsNamedValues> Dkim,
    bool DnssecPresent,
    IReadOnlyList<DnsNamedValues> TargetAddresses,
    bool QuerySucceeded = true);

internal sealed record DnsZoneFindings(string ZoneName, IReadOnlyList<DnsZoneCheck> Checks, IReadOnlyList<DnsZoneIssue> Issues);

internal sealed record DnsZoneAlertData(DnsIssueSeverity Severity, string Message);

internal sealed record DnsZoneNoticeData(string Id, DnsIssueSeverity Severity, string Group, string Subject, string Reason, DateTimeOffset DetectedAt, string Source, bool Accepted);

internal sealed record DnsResolverProbeData(DnsResolverStatus Status, DateTimeOffset ProbedAt, DnsResolverHealth Health);

internal sealed record DnsTerraformRow(int? Live, int? Terraform, string State);

internal sealed record DnsTerraformComparison(
    int Matches, int Differs, int NotInTerraform, int NotInLive, IReadOnlyList<DnsTerraformRow> Rows, string Summary);

internal sealed record DnsDohRequest(string Name = "", string Type = "", string Url = "", string? Unsupported = null);

internal sealed record DnsProviderPage<T>(IReadOnlyList<T> Items, string? Url, int Start);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    IgnoreReadOnlyProperties = true)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(bool))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
[JsonSerializable(typeof(DnsCoreStep))]
[JsonSerializable(typeof(DnsCoreFetchReply))]
[JsonSerializable(typeof(DnsQueryResult))]
[JsonSerializable(typeof(DnsResolverTarget))]
[JsonSerializable(typeof(DnsRelatedService))]
[JsonSerializable(typeof(DnsDiscoveryResult))]
[JsonSerializable(typeof(DnsResolverProbeData))]
[JsonSerializable(typeof(DnsContainerProbeResult))]
[JsonSerializable(typeof(DnsActionPlan))]
[JsonSerializable(typeof(DnsDomainAudit))]
[JsonSerializable(typeof(IReadOnlyList<DnsCheckResult>))]
[JsonSerializable(typeof(DnsPostureSummary))]
[JsonSerializable(typeof(DnsZoneInfo))]
[JsonSerializable(typeof(IReadOnlyList<DnsZoneInfo>))]
[JsonSerializable(typeof(IReadOnlyList<DnsRecordInfo>))]
[JsonSerializable(typeof(IReadOnlyList<DnsHostAddress>))]
[JsonSerializable(typeof(DnsZoneProbeData))]
[JsonSerializable(typeof(DnsZoneFindings))]
[JsonSerializable(typeof(DnsZoneHealth))]
[JsonSerializable(typeof(IReadOnlyList<DnsZoneHealth>))]
[JsonSerializable(typeof(DnsZoneAlertData))]
[JsonSerializable(typeof(IReadOnlyList<DnsZoneNoticeData>))]
[JsonSerializable(typeof(DnsEmailRecords.SpfAnalysis))]
[JsonSerializable(typeof(DnsEmailRecords.DmarcAnalysis))]
[JsonSerializable(typeof(DnsEmailRecords.DkimAnalysis))]
[JsonSerializable(typeof(IReadOnlyList<DnsObservation>))]
[JsonSerializable(typeof(IReadOnlyList<DnsTerraformRecord>))]
[JsonSerializable(typeof(DnsTerraformComparison))]
[JsonSerializable(typeof(DnsDohRequest))]
[JsonSerializable(typeof(DnsProviderPage<DnsZoneInfo>), TypeInfoPropertyName = "ZonePage")]
[JsonSerializable(typeof(DnsProviderPage<DnsRecordInfo>), TypeInfoPropertyName = "RecordPage")]
internal sealed partial class DnsCoreJson : JsonSerializerContext;
