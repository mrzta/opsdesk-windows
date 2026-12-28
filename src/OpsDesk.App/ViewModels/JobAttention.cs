using OpsDesk.Core.Activity;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Keeps failed jobs visible: persisted in the attention store, raised in Alerts and written to Activity, so a later
/// status-bar message can no longer hide them. A failure clears when acknowledged or when the same job succeeds.
/// </summary>
public static class JobAttention
{
    public static void Failed(HostCardViewModel host, string job, string detail)
    {
        FailedJob f = App.Attention.RecordFailure(host.Id, host.Name, job, LogRedactor.Redact(detail));
        App.Alerts.Publish(new AlertEvent(f.Id, "Job", f.Id, host.Name, AlertEventKind.Fired, 0,
            $"{host.Name}: {job} failed · {f.Detail}", DateTimeOffset.UtcNow, AlertSeverity.Warning));
    }

    public static void Succeeded(HostCardViewModel host, string job)
    {
        if (App.Attention.RecordSuccess(host.Id, job) is { } f) Resolve(f, "cleared by a successful rerun");
    }

    public static void Acknowledge(Guid hostId)
    {
        foreach (FailedJob f in App.Attention.Acknowledge(hostId)) Resolve(f, "acknowledged");
    }

    /// <summary>Host removed: drop its failures and their alerts without logging an acknowledgement.</summary>
    public static void RemoveHost(Guid hostId)
    {
        foreach (FailedJob f in App.Attention.RemoveHost(hostId)) App.Alerts.ClearExternal(f.Id);
    }

    private static void Resolve(FailedJob f, string how)
    {
        App.Alerts.Publish(new AlertEvent(f.Id, "Job", f.Id, f.HostName, AlertEventKind.Resolved, 0,
            $"{f.HostName}: {f.Job} failure {how}", DateTimeOffset.UtcNow, AlertSeverity.Warning));
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, f.HostName, $"{f.Job} failure {how}", true, 0, 0, f.Detail));
    }
}
