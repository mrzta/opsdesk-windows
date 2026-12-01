using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage
{
    private static readonly Regex UserName = new("^[a-z_][a-z0-9_.-]{0,31}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex Fingerprint = new("^SHA256:[A-Za-z0-9+/=]{20,64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Tier 3: shows the exact command and requires typing the target's name.</summary>
    private async Task<bool> ConfirmTypedAsync(string title, string description, string script, string expected, string button, UIElement? extra = null)
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640 };
        panel.Children.Add(PageKit.Text(description));
        if (extra is not null) panel.Children.Add(extra);
        var box = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), FontSize = 11, MinHeight = 90, MaxHeight = 240, TextWrapping = TextWrapping.NoWrap };
        box.Text = script;
        AutomationProperties.SetName(box, "Exact command that will run");
        panel.Children.Add(box);
        panel.Children.Add(PageKit.Text($"Type {expected} to confirm.", 12, true));
        var typed = new TextBox { PlaceholderText = expected };
        AutomationProperties.SetName(typed, "Type the name to confirm");
        panel.Children.Add(typed);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = panel, PrimaryButtonText = button, CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, IsPrimaryButtonEnabled = false };
        typed.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = string.Equals(typed.Text.Trim(), expected, StringComparison.OrdinalIgnoreCase);
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    private static void Log(HostCardViewModel h, string text, string id) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, h.Name, text, true, 0, 0, id));

    private async Task RunStreamAsync(HostCardViewModel h, string title, string script)
    {
        var dialog = new StreamViewerDialog($"{title} — {h.Name}", h, script, isJob: true) { XamlRoot = XamlRoot };
        await dialog.ShowAsync();
    }

    // ---- findings ----

    private async Task ToggleRiskAsync(Finding f)
    {
        if (f.Accepted)
        {
            if (App.Attention.RevokeRisk(f.Host.Id, f.Id)) Log(f.Host, $"Revoked accepted risk: {f.Title}", f.Id);
            Rebuild();
            return;
        }

        var panel = new StackPanel { Spacing = 8, MaxWidth = 520 };
        panel.Children.Add(PageKit.Text($"Accepting the risk for \"{f.Title}\" on {f.Host.Name} hides it from attention and notifications. You can revoke it later. The reason is written to the activity log."));
        var reason = new TextBox { PlaceholderText = "Reason (required)", AcceptsReturn = true, MinHeight = 70, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(reason, "Reason for accepting this risk");
        panel.Children.Add(reason);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Accept risk", Content = panel, PrimaryButtonText = "Accept risk", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, IsPrimaryButtonEnabled = false };
        reason.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = reason.Text.Trim().Length >= 3;
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        if (App.Attention.AcceptRisk(f.Host.Id, f.Id, f.Title)) Log(f.Host, $"Accepted risk: {f.Title} — {reason.Text.Trim()}", f.Id);
        Rebuild();
    }

    private async Task ApplyFixAsync(HostCardViewModel h, Remediation fix)
    {
        string script = RemoteActionCommands.Elevate(fix.Script.Replace("\r\n", "\n"), h.Config.ElevationMode);
        if (fix.Risky)
        {
            // Lockout-risk fix: typed confirmation, and the user must confirm a second way in exists.
            var check = new CheckBox { Content = "I have verified that I can open a second SSH session (key auth works) and have console or VPN access." };
            AutomationProperties.SetName(check, "Confirm a second way in exists");
            if (!await ConfirmTypedAsync($"{fix.Title} on {h.Name}", fix.Description + " This can lock you out of the host.", script, h.Name, "Apply", check)) return;
            if (check.IsChecked != true) return;
        }
        else if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{fix.Title} on {h.Name}", fix.Description, script, "Apply now", false)) return;

        Log(h, $"Security fix applied: {fix.Title}", "sec-fix");
        await RunStreamAsync(h, fix.Title, script);
        await ScanHostAsync(h);
    }

    // ---- CrowdSec actions ----

    private async Task UnbanAsync(HostCardViewModel h, string ip)
    {
        string script = CrowdSecProbe.Unban(ip, h.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Unban {ip} on {h.Name}", "Removes this ban from CrowdSec. If the address is still attacking it will be banned again.", script, "Unban", false)) return;
        var r = await PageKit.Quiet(h, script, 30);
        Log(h, r.Success ? $"Unbanned {ip}" : $"Unban of {ip} failed", "sec-unban");
        await App.Security.RefreshAsync(h);
    }

    private async Task<bool> SetSharingAsync(HostCardViewModel h, bool enabled)
    {
        string script = CrowdSecProbe.SetSharing(enabled, h.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{(enabled ? "Enable" : "Disable")} community sharing on {h.Name}", enabled ? "Shares attacking IPs, the scenario and a timestamp with the CrowdSec community." : "Stops sharing signals. Blocklist downloads keep working.", script, enabled ? "Enable sharing" : "Disable sharing", false)) return false;
        var r = await PageKit.Quiet(h, script, 60);
        Log(h, $"Community sharing {(enabled ? "enabled" : "disabled")}: {(r.Success ? "ok" : "failed")}", "sec-capi");
        await App.Security.RefreshAsync(h);
        return r.Success;
    }

    private async Task PauseAsync(HostCardViewModel h)
    {
        var duration = new ComboBox { MinWidth = 200 };
        foreach ((string label, int minutes) in new[] { ("15 minutes (default)", 15), ("1 hour", 60), ("4 hours (maximum)", 240) })
            duration.Items.Add(new ComboBoxItem { Content = label, Tag = minutes });
        duration.SelectedIndex = 0;
        AutomationProperties.SetName(duration, "Auto-resume after");
        var extra = new StackPanel { Spacing = 6 };
        extra.Children.Add(PageKit.Text("While paused nothing is blocked on this host. Enforcement resumes automatically, even if OpsDesk is closed.", 12, true, PageKit.Warn));
        extra.Children.Add(PageKit.Text("Auto-resume after", 12, false, PageKit.Muted));
        extra.Children.Add(duration);
        TimeSpan span = TimeSpan.FromMinutes(15);
        string preview = EnforcementPause.PauseScript(span, h.Config.ElevationMode);
        if (!await ConfirmTypedAsync($"Pause enforcement on {h.Name}", "Stops the CrowdSec firewall bouncer and schedules it to start again.", preview, h.Name, "Pause enforcement", extra)) return;
        span = TimeSpan.FromMinutes((int)((ComboBoxItem)duration.SelectedItem).Tag);
        var r = await PageKit.Quiet(h, EnforcementPause.PauseScript(span, h.Config.ElevationMode), 60);
        Log(h, $"Enforcement paused for {(int)span.TotalMinutes} min: {(r.Success ? "ok" : "failed")}", "sec-pause");
        if (r.Success) App.Security.SetPause(h.Id, PauseWindow.Running.Pause(DateTimeOffset.UtcNow, span));
        await App.Security.RefreshAsync(h);
    }

    private async Task ResumeAsync(HostCardViewModel h)
    {
        var r = await PageKit.Quiet(h, EnforcementPause.ResumeScript(h.Config.ElevationMode), 60);
        Log(h, $"Enforcement resumed: {(r.Success ? "ok" : "failed")}", "sec-resume");
        if (r.Success) App.Security.SetPause(h.Id, PauseWindow.Running);
        await App.Security.RefreshAsync(h);
    }

    // ---- keys ----

    private async Task RemoveKeyAsync(HostCardViewModel h, AuthorizedKey key)
    {
        if (!UserName.IsMatch(key.User) || !Fingerprint.IsMatch(key.Fingerprint)) return;
        string script = RemoteActionCommands.Elevate($$"""
            set -e
            user={{RemoteActionCommands.ShellQuote(key.User)}}
            home=$(getent passwd "$user" | cut -d: -f6)
            f="$home/.ssh/authorized_keys"
            cp -p -- "$f" "$f.opsdesk.bak"
            tmp=$(mktemp)
            while IFS= read -r line || [ -n "$line" ]; do
              fp=$(printf '%s\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
              [ "$fp" = {{RemoteActionCommands.ShellQuote(key.Fingerprint)}} ] || printf '%s\n' "$line"
            done < "$f.opsdesk.bak" > "$tmp"
            cat "$tmp" > "$f"
            rm -f "$tmp"
            printf 'Removed. Backup kept at %s\n' "$f.opsdesk.bak"
            """.Replace("\r\n", "\n"), h.Config.ElevationMode);
        string warn = key.User == h.Config.Username
            ? "This key belongs to the account OpsDesk signs in with. If it is the key OpsDesk uses you will lose access to this host."
            : "Anyone using this key loses access to this account. A backup of authorized_keys is kept next to the file.";
        if (!await ConfirmTypedAsync($"Remove key from {key.User}@{h.Name}", warn, script, key.User + "@" + h.Name, "Remove key")) return;
        Log(h, $"Removed authorized key {key.Fingerprint} for {key.User}", "sec-key");
        await RunStreamAsync(h, "Remove key", script);
        await App.Security.RefreshAsync(h);
    }

    private async Task ShowRotationPlanAsync(string identity, List<HostView> users)
    {
        IReadOnlyList<RotationStep> plan = SecurityIntel.BuildRotationPlan(users.Select(u => u.Host.Name), identity, "(new key)");
        string text = string.Join("\n", plan.Select((s, i) => $"{i + 1}. {s.Host} · {s.Action}: {s.Detail}"));
        var box = new TextBox { IsReadOnly = true, AcceptsReturn = true, MinHeight = 180, MaxHeight = 340, TextWrapping = TextWrapping.Wrap };
        box.Text = text;
        AutomationProperties.SetName(box, "Key rotation plan");
        var panel = new StackPanel { Spacing = 8, MaxWidth = 640 };
        panel.Children.Add(PageKit.Text("Per host: deploy the new key, verify a login with only the new key, then remove the old one. A failed verification stops that host. This is a plan to review; nothing runs from here yet."));
        panel.Children.Add(box);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = $"Rotate {identity}", Content = panel, SecondaryButtonText = "Copy plan", CloseButtonText = "Close", DefaultButton = ContentDialogButton.Close };
        dlg.SecondaryButtonClick += (_, a) => { a.Cancel = true; ClipboardHelper.Copy(text, false); };
        await DialogGate.ShowAsync(dlg);
    }

    private async Task OpenKeyDeployAsync() => await SshKeyDeployDialog.ShowAsync(XamlRoot);
}
