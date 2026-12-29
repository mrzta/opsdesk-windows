using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>Everything on the page that changes a host. Nothing runs before the user has seen the commands.</summary>
public sealed partial class SecurityPage
{
    private static void Log(HostCardViewModel host, string text, bool ok = true, int? exitCode = 0) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host.Name, text, ok, exitCode, 0, ""));

    private bool IsDemo()
    {
        if (App.Security.IsDemo) ShowStatus("Demo", "This is demo data, so nothing was run.", InfoBarSeverity.Informational);
        return App.Security.IsDemo;
    }

    /// <summary>Runs a short command, says how it went and reads the host again.</summary>
    private async Task<CommandExecutionResult?> RunAsync(HostCardViewModel host, string done, string script, int seconds = 60)
    {
        if (IsDemo()) return null;
        Busy.Visibility = Visibility.Visible;
        try
        {
            CommandExecutionResult result = await PageKit.Quiet(host, script, seconds);
            Log(host, done, result.Success, result.ExitCode);
            string output = result.CombinedOutput.Trim();
            if (result.Success) ShowStatus(done, host.Name, InfoBarSeverity.Success);
            else ShowStatus($"That did not work on {host.Name}", output.Length > 0 ? output : "The host gave no answer.", InfoBarSeverity.Error);
            await App.Security.ReadAsync(new[] { host });
            return result;
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
    }

    private Task<bool> ConfirmAsync(string title, string text, string script, string button, bool risky = false, string? type = null) =>
        PageKit.ConfirmScriptAsync(XamlRoot, title, text, script, button, risky, type);

    // ---- Findings ----

    private async Task ApplyFixAsync(HostCardViewModel host, Remediation fix)
    {
        // The script checks that the user has a key. OpsDesk itself can still be the one that needs the password.
        if (host.Config.AuthMethod == HostAuthMethod.Password && SecurityActions.TurnsOffPasswords(fix.Script, host.Config.Username))
        {
            ShowStatus($"OpsDesk signs in to {host.Name} with a password",
                "After this change it could not connect any more. Edit the host and let it sign in with an SSH key first, then try again.", InfoBarSeverity.Warning);
            return;
        }
        if (!await ConfirmAsync($"{fix.Title} on {host.Name}?", fix.Description, fix.Script, "Run", fix.Risky, fix.Risky ? host.Name : null) || IsDemo()) return;
        Log(host, "Security fix started: " + fix.Title);
        await new StreamViewerDialog($"{fix.Title} on {host.Name}", host, RemoteActionCommands.Elevate(fix.Script, host.Config.ElevationMode), isJob: true) { XamlRoot = XamlRoot }.ShowAsync();
        await ScanAsync(new[] { host });
    }

    private async Task AcceptRiskAsync(HostCardViewModel host, SecurityFindingRow finding)
    {
        var reason = new TextBox { Header = "Why is this fine? (kept in the activity log)", AcceptsReturn = true, MinHeight = 70, TextWrapping = TextWrapping.Wrap };
        var panel = new StackPanel { Spacing = 12, MaxWidth = 480 };
        panel.Children.Add(PageKit.Text($"“{finding.Title}” on {host.Name} will no longer count or raise notifications. You can undo this under Accepted risks."));
        panel.Children.Add(reason);
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Accept this risk?",
            Content = panel,
            PrimaryButtonText = "Accept risk",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false
        };
        reason.TextChanged += (_, _) => dialog.IsPrimaryButtonEnabled = reason.Text.Trim().Length >= 3;
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        if (App.Attention.AcceptRisk(host.Id, finding.Id, finding.Title)) Log(host, $"Accepted risk: {finding.Title}. {reason.Text.Trim()}");
        Render();
    }

    private void RevokeRisk(HostCardViewModel host, SecurityFindingRow finding)
    {
        if (App.Attention.RevokeRisk(host.Id, finding.Id)) Log(host, "No longer accepted: " + finding.Title);
        Render();
    }

    /// <summary>Only fills in the question; the user reads and sends it.</summary>
    private static void AskAi(HostCardViewModel host, SecurityFindingRow finding)
    {
        SecurityScanner.PendingAiPrompt = $"A security scan of the host \"{host.Name}\" found: {finding.Title} ({finding.Severity}). {finding.Detail}\n"
            + "Explain the risk, how to check it without changing anything, and the safest fix. Do not run anything.";
        App.MainWindowInstance?.NavigateToAi(host.Id);
    }

    // ---- CrowdSec ----

    private async Task UnbanAsync(HostCardViewModel host, string address)
    {
        string script = SecurityActions.Unban(address, host.Config.ElevationMode);
        if (await ConfirmAsync($"Unban {address} on {host.Name}?", "The address can connect again. If it attacks again, it is banned again.", script, "Unban"))
            await RunAsync(host, "Unbanned " + address, script);
    }

    private async Task SetSharingAsync(HostCardViewModel host, bool on)
    {
        string script = SecurityActions.SetSharing(on, host.Config.ElevationMode);
        string text = on
            ? "CrowdSec then reports the address of each attacker, the kind of attack and the time. It does not send logs, host names or your own traffic."
            : "CrowdSec no longer reports attackers. This host still gets the community list.";
        if (await ConfirmAsync(on ? $"Share attackers from {host.Name}?" : $"Stop sharing from {host.Name}?", text, script, on ? "Share" : "Stop sharing"))
            await RunAsync(host, on ? "Sharing is on" : "Sharing is off", script);
    }

    private async Task PauseAsync(HostCardViewModel host)
    {
        var duration = new ComboBox { Header = "Block again after", MinWidth = 200, SelectedIndex = 0 };
        foreach ((string label, int minutes) in new[] { ("15 minutes", 15), ("1 hour", 60), ("4 hours", 240) }) duration.Items.Add(new ComboBoxItem { Content = label, Tag = minutes });
        duration.SelectedIndex = 0;
        var script = new ScriptFold();
        string Command() => SecurityActions.Pause(TimeSpan.FromMinutes((int)((ComboBoxItem)duration.SelectedItem).Tag), host.Config.ElevationMode);
        duration.SelectionChanged += (_, _) => script.Script = Command();
        script.Script = Command();
        var panel = new StackPanel { Spacing = 12, Width = 500 };
        panel.Children.Add(PageKit.Text("CrowdSec keeps watching, but blocks nobody until the time is up. The host itself turns blocking on again, also when OpsDesk is closed."));
        panel.Children.Add(duration);
        panel.Children.Add(script);
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Pause blocking on {host.Name}?",
            Content = panel,
            PrimaryButtonText = "Pause blocking",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dialog) == ContentDialogResult.Primary) await RunAsync(host, "Blocking is paused", Command());
    }

    private async Task ResumeAsync(HostCardViewModel host) => await RunAsync(host, "Blocking is on", SecurityActions.Resume(host.Config.ElevationMode));

    private async Task SearchLogsAsync(HostCardViewModel host, string address)
    {
        if (IsDemo()) return;
        Busy.Visibility = Visibility.Visible;
        CommandExecutionResult result;
        try { result = await PageKit.Quiet(host, SecurityActions.SearchLogs(address, host.Config.ElevationMode), 60); }
        finally { Busy.Visibility = Visibility.Collapsed; }
        string lines = result.StdOut.Trim();
        await ShowTextAsync(XamlRoot, $"{address} in the logs of {host.Name}",
            lines.Length > 0 ? Code(lines, 460) : PageKit.Text("No log line of the last 7 days mentions this address."));
    }

    // ---- Keys ----

    private async Task RemoveKeyAsync(HostCardViewModel host, SecurityKeyRow key)
    {
        string script = SecurityActions.RemoveKey(key.User, key.Fingerprint, host.Config.ElevationMode);
        string text = key.OwnAccount
            ? $"OpsDesk signs in to {host.Name} as {key.User}. If this is the key it uses, you lose access to the host."
            : $"Whoever uses this key can no longer sign in as {key.User}. The previous file is kept next to it.";
        if (await ConfirmAsync($"Remove a key of {key.User} on {host.Name}?", $"{key.Title}\n{text}", script, "Remove key", risky: true, type: host.Name))
            await RunAsync(host, "Removed the key " + key.Title, script);
    }

    private Task ShowRotationAsync(string identity, IReadOnlyList<HostCardViewModel> hosts)
    {
        var panel = new StackPanel { Spacing = 12, MaxWidth = 640 };
        panel.Children.Add(PageKit.Text("Do this for one host after the other. OpsDesk does not run these steps for you."));
        panel.Children.Add(Code(SecurityActions.RotationSteps(hosts.Select(host => host.Name)), 400));
        return ShowTextAsync(XamlRoot, "Replace " + identity, panel);
    }
}
