using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Notifications;

/// <summary>Calls the notification logic in the Rust core. Without a planner only operations that need no memory work.</summary>
internal static class NotificationCore
{
    internal static T? Call<TArgs, T>(RustCore.NoticesHandle? planner, string operation, TArgs args, JsonTypeInfo<TArgs> argsType, JsonTypeInfo<T> type) =>
        CoreReply.Read(RustCore.NoticesCall(planner, operation, JsonSerializer.Serialize(args, argsType)), type, message => new InvalidOperationException(message));
}

internal sealed record NoticeRequest
{
    public NoticeFacts? Facts { get; init; }
    public NotificationSettings? Settings { get; init; }
    public PlannerContext? Context { get; init; }
    public DateTimeOffset? Now { get; init; }
    public IReadOnlyCollection<NoticeIssue>? Issues { get; init; }
    public IReadOnlyCollection<string>? Ids { get; init; }
    public string? Id { get; init; }
    public string? Notice { get; init; }
    public DateTimeOffset? Until { get; init; }
    public bool Summary { get; init; }
    public string? Job { get; init; }
    public string? Title { get; init; }
    public string? Status { get; init; }
    public int Done { get; init; }
    public int Failed { get; init; }
    public int Total { get; init; }
    public IReadOnlyDictionary<string, string>? Arguments { get; init; }
    public AlertRule? Rule { get; init; }
}

internal sealed record ReminderRequest(IReadOnlyCollection<AlertEvent> Alerts, IReadOnlyCollection<Guid> Muted, int Minutes, DateTimeOffset Now);

/// <summary>A message channel as the core sees it. The token is only in memory.</summary>
internal sealed record ChannelRequest(ChannelKind Kind, string? Url, string? Target = null, string? Token = null, string? Message = null, string? Transaction = null)
{
    internal T? Call<T>(string operation, JsonTypeInfo<T> type) => NotificationCore.Call(null, operation, this, NotificationCoreJson.Default.ChannelRequest, type);
}

internal sealed record ChannelHttpRequest(string Method, string Url, string ContentType, string Body, string? Title, string? Authorization);

internal sealed record MailServer(string Host, int Port);

internal sealed record NoticeCommand(ToastSpec? Show, UpdateProgress? Update, RemoveToast? Remove)
{
    public NotificationCommand ToCommand() => Show is not null ? new ShowToast(Show) : (NotificationCommand?)Update ?? Remove!;
}

internal sealed record NoticeReply(IReadOnlyList<NoticeCommand> Commands, int Badge, IReadOnlyList<string>? Remembered);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals)]
[JsonSerializable(typeof(NoticeRequest))]
[JsonSerializable(typeof(NoticeReply))]
[JsonSerializable(typeof(IReadOnlyList<NoticeCommand>))]
[JsonSerializable(typeof(IReadOnlyList<ToastSpec>))]
[JsonSerializable(typeof(IReadOnlyList<CatalogueEntry>))]
[JsonSerializable(typeof(ToastCommand))]
[JsonSerializable(typeof(ReminderRequest))]
[JsonSerializable(typeof(ChannelRequest))]
[JsonSerializable(typeof(ChannelHttpRequest))]
[JsonSerializable(typeof(MailServer))]
[JsonSerializable(typeof(IReadOnlyList<int>))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
[JsonSerializable(typeof(string))]
internal sealed partial class NotificationCoreJson : JsonSerializerContext;
