using System.Text.Json.Serialization.Metadata;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Notifications;

/// <summary>
/// Remembers what was shown and decides what to show next. All rules are in the Rust core: a problem must last before it notifies, comes once,
/// many at once become one summary, and nothing private appears on the lock screen.
/// </summary>
public sealed class NotificationPlanner : IDisposable
{
    private readonly RustCore.NoticesHandle _native = RustCore.NoticesNew();
    private readonly Func<NotificationSettings> _settings;

    // The core allows one caller at a time.
    private readonly Lock _gate = new();

    /// <param name="remembered">Problems that were already shown before a restart and are not repeated.</param>
    public NotificationPlanner(Func<NotificationSettings> settings, IReadOnlyCollection<string>? remembered = null)
    {
        _settings = settings;
        if (remembered is { Count: > 0 }) Call("seed", new() { Ids = remembered }, NotificationCoreJson.Default.String);
    }

    public NotificationRound Evaluate(NoticeFacts facts, PlannerContext context, DateTimeOffset now)
    {
        NoticeReply reply = Call("evaluate", Request(context, now) with { Facts = facts }, NotificationCoreJson.Default.NoticeReply)!;
        return new(Commands(reply.Commands), reply.Badge, reply.Remembered);
    }

    public void Acknowledge(string issueId) => Call("acknowledge", new() { Id = issueId }, NotificationCoreJson.Default.String);

    /// <summary>Keeps the notification of a problem away until then. It comes back when the problem is still there.</summary>
    public void Snooze(string issueId, DateTimeOffset until) => Call("snooze", new() { Id = issueId, Until = until }, NotificationCoreJson.Default.IReadOnlyListString);

    /// <summary>The same for a notification the user clicked; a summary stands for everything in it. Returns what it was about.</summary>
    public IReadOnlyList<string> SnoozeNotice(string notice, DateTimeOffset until) =>
        Call("snooze", new() { Notice = notice, Until = until }, NotificationCoreJson.Default.IReadOnlyListString)!;

    /// <summary>After a pause (app closed, PC asleep), the monitors found down within the next minute come as one notice.</summary>
    public void BeginCatchUp(DateTimeOffset now) => Call("catchUp", new() { Now = now }, NotificationCoreJson.Default.String);

    public IReadOnlyList<NotificationCommand> JobProgress(string jobId, string title, int done, int total, string status, PlannerContext context) =>
        Commands(Call("jobProgress", Request(context, DateTimeOffset.UtcNow) with { Job = jobId, Title = title, Done = done, Total = total, Status = status },
            NotificationCoreJson.Default.IReadOnlyListNoticeCommand)!);

    public IReadOnlyList<NotificationCommand> JobFinished(string jobId, string title, int failed, int total, PlannerContext context) =>
        Commands(Call("jobFinished", Request(context, DateTimeOffset.UtcNow) with { Job = jobId, Title = title, Failed = failed, Total = total },
            NotificationCoreJson.Default.IReadOnlyListNoticeCommand)!);

    /// <summary>These problems exactly as they would look, without waiting: one notification each, or one summary.</summary>
    public IReadOnlyList<ToastSpec> Preview(IReadOnlyCollection<NoticeIssue> issues, PlannerContext context, DateTimeOffset now, bool summary = false) =>
        Call("preview", Request(context, now) with { Issues = issues, Summary = summary }, NotificationCoreJson.Default.IReadOnlyListToastSpec)!;

    public void Dispose() => _native.Dispose();

    private NoticeRequest Request(PlannerContext context, DateTimeOffset now) => new() { Settings = _settings(), Context = context, Now = now };

    private T? Call<T>(string operation, NoticeRequest request, JsonTypeInfo<T> type)
    {
        lock (_gate) return NotificationCore.Call(_native, operation, request, NotificationCoreJson.Default.NoticeRequest, type);
    }

    private static IReadOnlyList<NotificationCommand> Commands(IReadOnlyList<NoticeCommand> commands) => [.. commands.Select(command => command.ToCommand())];
}
