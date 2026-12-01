using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Notifications;

namespace OpsDesk.App.Views;

/// <summary>Settings › Notifications: Windows Notification Centre toasts driven by the attention model.</summary>
public static class NotificationsPanel
{
    public static StackPanel Build()
    {
        NotificationSettingsStore store = App.Notifications.Store;
        INotificationService service = App.Notifications.Service;
        var panel = new StackPanel { Spacing = 10 };

        panel.Children.Add(PageKit.Text("Alerts reach you through Windows Notification Centre when OpsDesk is not in front. Clicking one opens the exact problem. Buttons only open, acknowledge or snooze; nothing runs on a server from a notification.", 12, fg: PageKit.Muted));

        if (service.BlockedReason is { } blocked)
        {
            var bar = new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Title = blocked, Message = "OpsDesk falls back to tray balloons until this is fixed." };
            var open = new HyperlinkButton { Content = "Open Windows notification settings" };
            open.Click += (_, _) => OpenWindowsSettings();
            bar.ActionButton = open;
            panel.Children.Add(bar);
        }

        CheckBox Check(string text, bool value, Action<bool> set, string? tip = null)
        {
            var c = new CheckBox { Content = text, IsChecked = value };
            if (tip is not null) ToolTipService.SetToolTip(c, tip);
            c.Click += (_, _) => store.Update(s => set(c.IsChecked == true));
            return c;
        }

        NotificationSettings st = store.Settings;
        var master = new ToggleSwitch { Header = "Windows notifications", IsOn = st.Enabled, OnContent = "On", OffContent = "Off" };
        var details = new StackPanel { Spacing = 10, Visibility = st.Enabled ? Visibility.Visible : Visibility.Collapsed };
        master.Toggled += (_, _) =>
        {
            store.Update(s => s.Enabled = master.IsOn);
            details.Visibility = master.IsOn ? Visibility.Visible : Visibility.Collapsed;
        };
        panel.Children.Add(master);
        panel.Children.Add(details);

        details.Children.Add(PageKit.Text("Notify me about", 14, bold: true));
        var kinds = new StackPanel { Spacing = 2 };
        foreach (CatalogueEntry e in NotificationCatalogue.UserToggleable)
        {
            NoticeKind kind = e.Kind;
            kinds.Children.Add(Check($"{e.Label} ({NotificationCatalogue.SeverityWord(e.Severity)})", st.IsOn(kind), on => store.Settings.Set(kind, on)));
        }
        details.Children.Add(kinds);

        details.Children.Add(PageKit.Text("Uptime monitors", 14, bold: true));
        var monitorKinds = new StackPanel { Spacing = 2 };
        foreach (CatalogueEntry e in NotificationCatalogue.MonitorToggleable)
        {
            NoticeKind kind = e.Kind;
            string label = kind == NoticeKind.MonitorRecovered ? "Notify when a monitor recovers (Info)" : $"{e.Label} ({NotificationCatalogue.SeverityWord(e.Severity)})";
            monitorKinds.Children.Add(Check(label, st.IsOn(kind), on => store.Settings.Set(kind, on)));
        }
        details.Children.Add(monitorKinds);
        var slaRisk = new NumberBox { Header = "Warn when the SLA error budget falls below (%)", Value = st.SlaRiskPercent, Minimum = 1, Maximum = 99, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline, HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 260 };
        slaRisk.ValueChanged += (_, _) => { if (!double.IsNaN(slaRisk.Value)) store.Update(s => s.SlaRiskPercent = (int)slaRisk.Value); };
        details.Children.Add(slaRisk);
        details.Children.Add(PageKit.Text("Each monitor can override this (Default, Critical only, Off) in its ⋯ menu or editor. Maintenance and paused monitors never notify.", 12, fg: PageKit.Muted));

        details.Children.Add(PageKit.Text("Sound", 14, bold: true));
        details.Children.Add(Check("Play a sound for Critical", st.SoundCritical, on => store.Settings.SoundCritical = on));
        details.Children.Add(Check("Play a sound for Warning", st.SoundWarning, on => store.Settings.SoundWarning = on));
        details.Children.Add(Check("Play a sound for Info", st.SoundInfo, on => store.Settings.SoundInfo = on));

        details.Children.Add(PageKit.Text("Focus and privacy", 14, bold: true));
        var breakthrough = Check("Critical alerts break through Do Not Disturb", st.CriticalBreakthrough, on => store.Settings.CriticalBreakthrough = on,
            "Uses Windows' urgent notification type. Windows may also ask you to allow OpsDesk as a priority app.");
        breakthrough.IsEnabled = service.SupportsUrgent;
        details.Children.Add(breakthrough);
        if (!service.SupportsUrgent)
            details.Children.Add(PageKit.Text("This version of Windows does not support urgent notifications, so Do Not Disturb always applies.", 12, fg: PageKit.Muted));
        details.Children.Add(Check("Hide details on the lock screen for Production hosts", st.HideDetailsWhenLocked, on => store.Settings.HideDetailsWhenLocked = on,
            "While Windows is locked, notifications say \"a Production host\" without names or reasons. Full text appears after you unlock."));
        details.Children.Add(PageKit.Text("Quiet hours, per-host snooze and maintenance windows are on the Alerts page. During quiet hours notifications go straight to Notification Centre without a pop-up or sound.", 12, fg: PageKit.Muted));

        details.Children.Add(PageKit.Text("Noise control", 14, bold: true));
        var flap = new NumberBox { Header = "Checks a problem must persist before notifying", Value = st.FlapChecks, Minimum = 1, Maximum = 10, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline, HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 260 };
        flap.ValueChanged += (_, _) => { if (!double.IsNaN(flap.Value)) store.Update(s => s.FlapChecks = (int)flap.Value); };
        var cooldown = new NumberBox { Header = "Don't repeat the same problem within (minutes)", Value = st.CooldownMinutes, Minimum = 0, Maximum = 1440, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline, HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 260 };
        cooldown.ValueChanged += (_, _) => { if (!double.IsNaN(cooldown.Value)) store.Update(s => s.CooldownMinutes = (int)cooldown.Value); };
        details.Children.Add(flap);
        details.Children.Add(cooldown);
        details.Children.Add(PageKit.Text("More than 3 problems within a minute arrive as one summary. If this PC loses its network, you get one notice instead of one per host.", 12, fg: PageKit.Muted));

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var test = new Button { Content = "Send test notification" };
        ToolTipService.SetToolTip(test, "Sends one Critical, one Warning and one Info notification");
        test.Click += (_, _) => App.Notifications.SendTest();
        var winSettings = new HyperlinkButton { Content = "Windows notification settings" };
        winSettings.Click += (_, _) => OpenWindowsSettings();
        actions.Children.Add(test);
#if DEBUG
        var demo = new Button { Content = "Fire every type (debug)" };
        demo.Click += (_, _) => UiSafe.Fire(App.Notifications.FireDemoAsync(), "NotificationDemo");
        actions.Children.Add(demo);
#endif
        actions.Children.Add(winSettings);
        panel.Children.Add(new ScrollViewer { Content = actions, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled });
        return panel;
    }

    private static void OpenWindowsSettings() =>
        UiSafe.Fire(Windows.System.Launcher.LaunchUriAsync(new Uri("ms-settings:notifications")).AsTask(), "OpenNotificationSettings");
}
