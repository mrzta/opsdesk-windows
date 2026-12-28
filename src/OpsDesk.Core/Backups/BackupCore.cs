using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Backups;

/// <summary>The Rust core reported a failure that is not a rejected argument.</summary>
internal sealed class BackupCoreException(string message) : InvalidOperationException(message);

/// <summary>Calls the backup logic in the Rust core. C# only holds the data types and runs the commands.</summary>
internal static class BackupCore
{
    internal static T? Call<T>(string operation, JsonObject args, JsonTypeInfo<T> type) =>
        CoreReply.Read(RustCore.BackupCall(operation, args.ToJsonString()), type, message => new BackupCoreException(message));

    internal static T Get<T>(string operation, JsonObject args, JsonTypeInfo<T> type) where T : class =>
        Call(operation, args, type) ?? throw new BackupCoreException("The backup core returned nothing.");

    internal static string Text(string operation, JsonObject args) => Get(operation, args, BackupCoreJson.Default.String);
    internal static bool Flag(string operation, JsonObject args) => Call(operation, args, BackupCoreJson.Default.Boolean);
    internal static IReadOnlyList<string> Lines(string operation, JsonObject args) =>
        Get(operation, args, BackupCoreJson.Default.IReadOnlyListString);

    internal static JsonNode? Node(BackupPlan value) => CoreReply.Node(value, BackupCoreJson.Default.BackupPlan);
    internal static JsonNode? Node(BackupSet value) => CoreReply.Node(value, BackupCoreJson.Default.BackupSet);
    internal static JsonNode? Node(BackupRepository value) => CoreReply.Node(value, BackupCoreJson.Default.BackupRepository);
    internal static JsonNode? Node(BackupSource value) => CoreReply.Node(value, BackupCoreJson.Default.BackupSource);
    internal static string Time(DateTimeOffset value) => value.ToString("O");
    internal static string? Name<T>(T value) where T : struct, Enum => Enum.IsDefined(value) ? value.ToString() : null;
}

internal sealed record BackupTimerList(IReadOnlyList<BackupTimerInfo> Timers, string? ResticVersion);

internal sealed record BackupNotice(
    string Id, NoticeKind Kind, NoticeSeverity Severity, string Group, string Subject, string Reason, DateTimeOffset DetectedAt, Guid HostId, string Source);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    IgnoreReadOnlyProperties = true)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(bool))]
[JsonSerializable(typeof(Guid))]
[JsonSerializable(typeof(BackupAlertTransition))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
[JsonSerializable(typeof(BackupPlan))]
[JsonSerializable(typeof(BackupPlanManifest))]
[JsonSerializable(typeof(BackupHookSet))]
[JsonSerializable(typeof(BackupSet))]
[JsonSerializable(typeof(BackupRepository))]
[JsonSerializable(typeof(BackupSource))]
[JsonSerializable(typeof(RepositoryCredentials))]
[JsonSerializable(typeof(BackupTimerInfo))]
[JsonSerializable(typeof(BackupTimerList))]
[JsonSerializable(typeof(BackupInventory))]
[JsonSerializable(typeof(IReadOnlyList<ResticSnapshot>))]
[JsonSerializable(typeof(IReadOnlyList<BackupSnapshot>))]
[JsonSerializable(typeof(IReadOnlyList<DumpPipeline>))]
[JsonSerializable(typeof(SnapshotTreeResult))]
[JsonSerializable(typeof(SnapshotTreeLimits))]
[JsonSerializable(typeof(BackupRunStatus))]
[JsonSerializable(typeof(IReadOnlyList<BackupRunStatus>))]
[JsonSerializable(typeof(BackupRunRecord))]
[JsonSerializable(typeof(RestorePlan))]
[JsonSerializable(typeof(PostureBadge))]
[JsonSerializable(typeof(BackupPostureEstimate))]
[JsonSerializable(typeof(BackupHealthAssessment))]
[JsonSerializable(typeof(IReadOnlyList<BackupNotice>))]
[JsonSerializable(typeof(ProtectedItem))]
[JsonSerializable(typeof(IReadOnlyList<ProtectedItem>))]
[JsonSerializable(typeof(DetectedBackupItem))]
[JsonSerializable(typeof(SafetyAssessment))]
[JsonSerializable(typeof(SafetySummary))]
[JsonSerializable(typeof(ThreeTwoOne))]
[JsonSerializable(typeof(BackupOverview))]
[JsonSerializable(typeof(BackupSetCard))]
[JsonSerializable(typeof(BackupAdoption))]
[JsonSerializable(typeof(BackupConfigInfo))]
internal sealed partial class BackupCoreJson : JsonSerializerContext;
