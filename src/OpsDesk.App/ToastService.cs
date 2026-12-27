using Microsoft.Windows.AppLifecycle;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;
using Microsoft.Windows.BadgeNotifications;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Notifications;

namespace OpsDesk.App;

/// <summary>
/// Windows implementation of <see cref="INotificationService"/> on Windows App SDK app notifications (Notification Centre).
/// Content and rules come from Core's <see cref="NotificationPlanner"/>; this class only renders, removes and routes clicks.
/// Falls back to the tray balloon when Windows notifications are unavailable.
/// </summary>
public sealed class WindowsNotificationService : INotificationService
{
    private bool _registered;
    private bool? _urgentSupported;
    private bool _badgeFailed;

    /// <summary>Raised on the UI thread's behalf for every toast or button click, with validated arguments.</summary>
    public event Action<ToastCommand>? Invoked;

    public bool IsAvailable => _registered && BlockedReason is null;

    public string? BlockedReason
    {
        get
        {
            if (IsElevated) return "Windows does not show notifications for apps run as administrator. Start OpsDesk normally (not elevated).";
            if (!_registered) return "Windows notifications are not available for this build of OpsDesk.";
            try
            {
                return AppNotificationManager.Default.Setting switch
                {
                    AppNotificationSetting.Enabled => null,
                    AppNotificationSetting.DisabledForApplication => "Windows notifications are turned off for OpsDesk.",
                    AppNotificationSetting.DisabledForUser => "Windows notifications are turned off for all apps.",
                    AppNotificationSetting.DisabledByGroupPolicy => "Windows notifications are turned off by your organisation's policy.",
                    _ => "Windows notifications are unavailable."
                };
            }
            catch (Exception) { return "Windows notifications are unavailable."; }
        }
    }

    private static readonly Lazy<bool> Elevated = new(() =>
    {
        try { return new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); }
        catch (Exception) { return false; }
    });

    /// <summary>App notifications are not supported for elevated processes (Microsoft docs); the Setting then reads Unsupported.</summary>
    public static bool IsElevated => Elevated.Value;

    public bool SupportsUrgent
    {
        get
        {
            try { return _urgentSupported ??= AppNotificationBuilder.IsUrgentScenarioSupported(); }
            catch (Exception) { return false; }
        }
    }

    /// <summary>Registers for activation. Call before reading the launch's activation arguments (Microsoft's documented order).</summary>
    public void Register()
    {
        try
        {
            AppNotificationManager.Default.NotificationInvoked += OnInvoked;
            AppNotificationManager.Default.Register();
            _registered = true;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Toast", LogEvents.ActionOk, $"App notifications unavailable, using tray balloons: {ex.Message}");
        }
    }

    /// <summary>Cold start from a toast click: the documented path is an AppNotification activation; some builds report a plain launch and raise NotificationInvoked instead (handled there).</summary>
    public ToastCommand? ReadLaunchActivation()
    {
        if (!_registered) return null;
        try
        {
            AppActivationArguments args = AppInstance.GetCurrent().GetActivatedEventArgs();
            if (args.Kind == ExtendedActivationKind.AppNotification && args.Data is AppNotificationActivatedEventArgs n)
                return Parse(n);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Toast", LogEvents.ActionOk, "Reading the launch activation failed: " + ex.Message);
        }
        return null;
    }

    public void Unregister()
    {
        if (!_registered) return;
        try { AppNotificationManager.Default.Unregister(); } catch (Exception) { }
        _registered = false;
    }

    private void OnInvoked(AppNotificationManager sender, AppNotificationActivatedEventArgs args) => Invoked?.Invoke(Parse(args));

    private static ToastCommand Parse(AppNotificationActivatedEventArgs args)
    {
        // A button's arguments arrive merged with the toast's own; the button's keys win.
        var merged = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in args.Arguments) merged[kv.Key] = kv.Value;
        ToastCommand cmd = ToastArgs.Parse(merged);
        AppLog.Info("Toast", LogEvents.ActionOk, $"Notification clicked: {cmd.Action} {cmd.Target.Kind}");
        return cmd;
    }

    public void Execute(NotificationCommand command)
    {
        switch (command)
        {
            case ShowToast s: Show(s.Toast); break;
            case UpdateProgress u: Update(u); break;
            case RemoveToast r: Remove(r.Tag, r.Group); break;
        }
    }

    private void Show(ToastSpec t)
    {
        if (!IsAvailable)
        {
            if (!t.Silent) App.Tray?.Balloon(t.Title, t.Body);
            return;
        }
        try
        {
            var b = new AppNotificationBuilder();
            foreach (var kv in t.ClickArguments) b.AddArgument(kv.Key, kv.Value);
            b.AddText(t.Title, new AppNotificationTextProperties().SetMaxLines(2));
            b.AddText(t.Body, new AppNotificationTextProperties().SetMaxLines(3));
            if (!string.IsNullOrEmpty(t.Attribution)) b.SetAttributionText(t.Attribution);
            b.SetTimeStamp(DateTime.Now);
            foreach (ToastButton tb in t.Buttons.Take(5))
            {
                var button = new AppNotificationButton(tb.Label);
                foreach (var kv in tb.Arguments) button.AddArgument(kv.Key, kv.Value);
                b.AddButton(button);
            }
            if (t.Progress is { } p)
            {
                b.AddProgressBar(new AppNotificationProgressBar()
                    .BindTitle()
                    .BindStatus()
                    .BindValue()
                    .BindValueStringOverride());
            }
            if (t.Urgent && SupportsUrgent) b.SetScenario(AppNotificationScenario.Urgent);
            if (t.Silent) b.MuteAudio();

            AppNotification n = b.BuildNotification();
            n.Tag = t.Tag;
            n.Group = t.Group;
            n.ExpiresOnReboot = t.Kind is NoticeKind.JobProgress or NoticeKind.NetworkLost;
            n.SuppressDisplay = t.SuppressPopup;
            if (t.ExpiresAfter is { } exp) n.Expiration = DateTimeOffset.Now + exp;
            if (t.Progress is { } prog) n.Progress = ToData(prog, 1);
            AppNotificationManager.Default.Show(n);
            AppLog.Info("Toast", LogEvents.ActionOk, $"Notification shown: {t.Kind} ({t.Severity})");
        }
        catch (Exception ex)
        {
            AppLog.Warn("Toast", LogEvents.ActionOk, $"Notification failed, using tray balloon: {ex.Message}");
            App.Tray?.Balloon(t.Title, t.Body);
        }
    }

    private uint _sequence = 1;

    private static AppNotificationProgressData ToData(ToastProgress p, uint sequence) => new(sequence)
    {
        Title = p.Title,
        Status = p.Status,
        Value = p.Value ?? 0,
        ValueStringOverride = p.ValueLabel
    };

    private void Update(UpdateProgress u)
    {
        if (!IsAvailable) return;
        try { _ = AppNotificationManager.Default.UpdateAsync(ToData(u.Progress, Interlocked.Increment(ref _sequence)), u.Tag, u.Group); }
        catch (Exception ex) { AppLog.Warn("Toast", LogEvents.ActionOk, "Progress update failed: " + ex.Message); }
    }

    public void Remove(string tag, string group)
    {
        if (!_registered || string.IsNullOrEmpty(tag)) return;
        try { _ = AppNotificationManager.Default.RemoveByTagAndGroupAsync(tag, group); }
        catch (Exception ex) { AppLog.Warn("Toast", LogEvents.ActionOk, $"Removing a notification failed: {ex.Message}"); }
    }

    public void RemoveGroup(string group)
    {
        if (!_registered) return;
        try { _ = AppNotificationManager.Default.RemoveByGroupAsync(group); }
        catch (Exception ex) { AppLog.Warn("Toast", LogEvents.ActionOk, $"Removing notifications failed: {ex.Message}"); }
    }

    public void SetBadge(int count)
    {
        if (_badgeFailed) return;
        try
        {
            if (count <= 0) BadgeNotificationManager.Current.ClearBadge();
            else BadgeNotificationManager.Current.SetBadgeAsCount((uint)Math.Min(count, 99));
        }
        catch (Exception ex)
        {
            // Unpackaged builds may have no badge support; the tray icon still shows the count.
            _badgeFailed = true;
            AppLog.Info("Toast", LogEvents.ActionOk, "Taskbar badge unavailable: " + ex.Message);
        }
    }
}
