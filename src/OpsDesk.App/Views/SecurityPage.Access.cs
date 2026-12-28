using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>Attacks and what blocks them, and who can sign in.</summary>
public sealed partial class SecurityPage
{
    private const int ShownBans = 20;
    private readonly HashSet<Guid> _allBans = [];

    // ---- Attacks ----

    private void RenderAttacks()
    {
        AttacksPanel.Children.Clear();
        foreach (SecurityProtection protection in _view!.Protection)
        {
            HostCardViewModel host = _hosts[protection.Host];
            var rows = new List<UIElement>();
            if (protection.Note.Length > 0) rows.Add(PageKit.Text(protection.Note, 12, fg: PageKit.Muted));
            if (protection.Crowdsec is { } crowdsec) rows.AddRange(BuildCrowdSec(host, crowdsec));
            if (protection.Fail2ban is { } fail2ban)
                rows.Add(Line(fail2ban.Tone, Lines("fail2ban", fail2ban.Status, fail2ban.Tone, fail2ban.Details), null, new MenuFlyout(), "fail2ban"));
            if (protection.Crowdsec is null && protection.Fail2ban is null && App.SecurityPosture.GetReport(host.Id)?.Findings.Any(f => f.Id == "no-bruteforce") == true)
                rows.Add(Action("Show how to fix it", () => { FindingFilter.SelectedIndex = 0; Tabs.SelectedItem = FindingsTab; return Task.CompletedTask; }, $"Show how to fix it on {host.Name}"));
            AttacksPanel.Children.Add(Section(host.Name, rows));
        }
    }

    private IEnumerable<UIElement> BuildCrowdSec(HostCardViewModel host, CrowdSecCard card)
    {
        var menu = new MenuFlyout();
        if (card.CanPause) Add(menu, "Pause blocking…", () => PauseAsync(host));
        if (card.Sharing is { } sharing) Add(menu, sharing ? "Stop sharing attackers…" : "Share attackers with the community…", () => SetSharingAsync(host, !sharing));
        Button? action = card.CanResume ? Action("Turn blocking on", () => ResumeAsync(host), $"Turn blocking on for {host.Name}") : null;
        yield return Line(card.Tone, Lines("CrowdSec", card.Status, card.Tone, card.Details), action, menu, "CrowdSec on " + host.Name);

        var attacks = new StackPanel { Spacing = 6 };
        attacks.Children.Add(PageKit.Text(card.Attacks, 13, true));
        if (card.Hours.Any(count => count > 0)) attacks.Children.Add(BuildChart(card.Hours));
        foreach (string line in card.Top.Concat(card.Community)) attacks.Children.Add(PageKit.Text(line, 12, fg: PageKit.Muted));
        yield return Divider();
        yield return attacks;

        yield return Divider();
        yield return PageKit.Text(card.Bans.Count switch { 0 => "This host bans nobody right now", 1 => "1 address banned by this host", int count => $"{count} addresses banned by this host" }, 13, true);
        foreach (SecurityBan ban in card.Bans.Take(_allBans.Contains(host.Id) ? int.MaxValue : ShownBans))
        {
            var more = new MenuFlyout();
            Add(more, "Search its log lines", () => SearchLogsAsync(host, ban.Ip));
            Add(more, "Copy address", () => ClipboardHelper.Copy(ban.Ip, false));
            yield return Line(Tone.Muted, Lines(ban.Ip, "", Tone.Muted, ban.Details), Action("Unban…", () => UnbanAsync(host, ban.Ip), "Unban " + ban.Ip), more, ban.Ip);
        }
        if (card.Bans.Count > ShownBans && !_allBans.Contains(host.Id))
            yield return Action($"Show all {card.Bans.Count}", () => { _allBans.Add(host.Id); RenderAttacks(); return Task.CompletedTask; }, "Show all banned addresses");
    }

    private static Grid BuildChart(IReadOnlyList<long> hours)
    {
        long max = Math.Max(1, hours.Max());
        var chart = new Grid { ColumnSpacing = 2, Height = 48, MaxWidth = 420, HorizontalAlignment = HorizontalAlignment.Left };
        for (int i = 0; i < hours.Count; i++)
        {
            chart.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            int ago = hours.Count - 1 - i;
            var bar = new Border
            {
                Height = Math.Max(2, 48.0 * hours[i] / max),
                VerticalAlignment = VerticalAlignment.Bottom,
                CornerRadius = new CornerRadius(2),
                Background = hours[i] > 0 ? Resource("AccentFillColorDefaultBrush") : Resource("ControlStrokeColorDefaultBrush")
            };
            ToolTipService.SetToolTip(bar, $"{hours[i]:N0} events, {(ago == 0 ? "in the last hour" : $"{ago} h ago")}");
            Grid.SetColumn(bar, i);
            chart.Children.Add(bar);
        }
        AutomationProperties.SetName(chart, $"Attack events per hour over the last {hours.Count} hours, at most {max:N0} in one hour");
        return chart;
    }

    private void OnLookupClick(object sender, RoutedEventArgs e) => UiSafe.Fire(LookupAsync(), nameof(OnLookupClick));

    private void OnLookupKeyDown(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        if (e.Key != Windows.System.VirtualKey.Enter) return;
        e.Handled = true;
        UiSafe.Fire(LookupAsync(), nameof(OnLookupKeyDown));
    }

    private async Task LookupAsync()
    {
        string address = LookupBox.Text.Trim();
        LookupText.Visibility = Visibility.Visible;
        try { SecurityActions.Lookup(address, PrivilegeEscalationMode.None); }
        catch (ArgumentException) { LookupText.Text = "Enter an IP address, or a range such as 192.0.2.0/24."; return; }
        if (App.Security.IsDemo) { LookupText.Text = "This is demo data, so no host was asked."; return; }

        LookupText.Text = "Looking up…";
        LookupButton.IsEnabled = false;
        try
        {
            string[] answers = await Task.WhenAll(_hosts.Select(async host =>
            {
                CommandExecutionResult result = await PageKit.Quiet(host, SecurityActions.Lookup(address, host.Config.ElevationMode), 45);
                return $"{host.Name}: {SecurityActions.ReadLookup(address, result.Success ? result.StdOut : result.CombinedOutput, result.Success).Text}";
            }));
            LookupText.Text = string.Join('\n', answers);
        }
        finally { LookupButton.IsEnabled = true; }
    }

    // ---- Who can sign in ----

    private void OnKeyQueryChanged(object sender, TextChangedEventArgs e) => _redraw.Start();

    private void OnAddKeyClick(object sender, RoutedEventArgs e) => UiSafe.Fire(SshKeyDeployDialog.ShowAsync(XamlRoot), nameof(OnAddKeyClick));

    private void RenderKeys()
    {
        KeysPanel.Children.Clear();
        foreach (SecurityKeyRow key in _view!.Keys)
        {
            HostCardViewModel host = _hosts[key.Host];
            var menu = new MenuFlyout();
            Add(menu, "Copy fingerprint", () => ClipboardHelper.Copy(key.Fingerprint, false));
            Add(menu, "Remove this key…", () => RemoveKeyAsync(host, key));
            string title = _hosts.Count > 1 ? $"{host.Name} · {key.Title}" : key.Title;
            KeysPanel.Children.Add(Line(key.Tone, Lines(title, key.Status, key.Tone, key.Details), null, menu, "key " + key.Title));
        }
        if (KeysPanel.Children.Count == 0)
            KeysPanel.Children.Add(PageKit.Text(KeyBox.Text.Trim().Length > 0 ? "No host accepts a key like that." : "No keys were found yet. Reading them needs root access.", 12, fg: PageKit.Muted));
    }

    private void RenderAccess()
    {
        AccessPanel.Children.Clear();
        AccessPanel.Children.Add(Section("SSH settings", _view!.Ssh.Select(row => BuildHostLine(row))));
        if (_view.Sudo.Count > 0) AccessPanel.Children.Add(Section("Administrator rights (sudo)", _view.Sudo.Select(row => BuildHostLine(row))));

        var identities = _hosts.GroupBy(host => Identity(host.Config)).OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase).Select(group =>
        {
            var menu = new MenuFlyout();
            Add(menu, "Steps to replace it", () => ShowRotationAsync(group.Key, group.ToList()));
            return (UIElement)Line(Tone.Muted, Lines(group.Key, "", Tone.Muted, "for " + string.Join(", ", group.Select(host => host.Name))), null, menu, group.Key);
        });
        AccessPanel.Children.Add(Section("How OpsDesk itself signs in", identities));
    }

    private Grid BuildHostLine(SecurityLine row) => Line(row.Tone, Lines(_hosts[row.Host].Name, row.Status, row.Tone, row.Details), null, new MenuFlyout(), _hosts[row.Host].Name);

    private static string Identity(HostConfig host)
    {
        if (!string.IsNullOrWhiteSpace(host.KeePassEntry)) return "KeePass entry " + host.KeePassEntry;
        return host.AuthMethod switch
        {
            HostAuthMethod.SshAgent => string.IsNullOrWhiteSpace(host.AgentKeyFingerprint) ? "SSH agent" : "SSH agent key " + host.AgentKeyFingerprint,
            HostAuthMethod.PrivateKey => string.IsNullOrWhiteSpace(host.PrivateKeyPath) ? "Any of your SSH keys" : "Key file " + Path.GetFileName(host.PrivateKeyPath),
            _ => $"Password of {host.Username}"
        };
    }
}
