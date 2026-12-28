using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

/// <summary>Overview card summarising the latest Security scans, worst host first.</summary>
public sealed partial class DashboardPage
{
    private bool _securityScanning;
    private string? _scanProgress;

    private void OnSecurityLoaded(object sender, RoutedEventArgs e)
    {
        App.SecurityPosture.Changed -= OnPostureChanged;
        App.SecurityPosture.Changed += OnPostureChanged;
        BuildSecurityCard();
    }

    private void OnSecurityUnloaded(object sender, RoutedEventArgs e) => App.SecurityPosture.Changed -= OnPostureChanged;

    private void OnPostureChanged() => DispatcherQueue.TryEnqueue(BuildSecurityCard);

    private void BuildSecurityCard()
    {
        IReadOnlyList<HostCardViewModel> hosts = App.ViewModel.AllHosts.ToList();
        SecurityCardHost.Children.Clear();
        if (hosts.Count == 0) { SecurityCardHost.Visibility = Visibility.Collapsed; return; }

        Dictionary<Guid, HostCardViewModel> byId = hosts.ToDictionary(h => h.Id);
        List<SecuritySummary> rows = App.SecurityPosture.All().Where(s => byId.ContainsKey(s.HostId)).ToList();

        var panel = new StackPanel { Spacing = 10 };
        var head = new Grid { ColumnSpacing = 10 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(PageKit.Text("Security posture", 11, true, PageKit.Muted, wrap: false));

        var scanAll = new Button
        {
            Content = _securityScanning ? _scanProgress ?? "Scanning…" : rows.Count == 0 ? "Scan all hosts" : "Rescan all",
            IsEnabled = !_securityScanning,
            Padding = new Thickness(10, 3, 10, 3),
            FontSize = 12
        };
        scanAll.Click += (_, _) => UiSafe.Fire(ScanAllAsync(), "DashboardScanAll");
        Grid.SetColumn(scanAll, 1);
        head.Children.Add(scanAll);
        panel.Children.Add(head);

        if (rows.Count == 0)
        {
            panel.Children.Add(PageKit.Text("No scans yet. A scan is read-only: it checks SSH hardening, firewall, fail2ban/CrowdSec and exposed ports.", 12, fg: PageKit.Muted));
        }
        else
        {
            int issues = rows.Sum(r => r.Issues), high = rows.Sum(r => r.HighIssues);
            panel.Children.Add(PageKit.Text(
                $"{rows.Count} of {hosts.Count} hosts scanned · {issues} issue{(issues == 1 ? "" : "s")}" + (high > 0 ? $" ({high} high or critical)" : string.Empty),
                12, fg: high > 0 ? PageKit.Bad : PageKit.Muted));

            foreach (SecuritySummary s in rows.Take(6)) panel.Children.Add(BuildSecurityRow(byId[s.HostId], s));
            if (rows.Count > 6) panel.Children.Add(PageKit.Text($"+ {rows.Count - 6} more on the Security page", 11, fg: PageKit.Muted));
        }

        var scannedIds = rows.Select(r => r.HostId).ToHashSet();
        foreach (HostCardViewModel unscanned in hosts.Where(h => !scannedIds.Contains(h.Id)))
            panel.Children.Add(BuildUnscannedRow(unscanned));

        SecurityCardHost.Children.Add(PageKit.Card(panel));
        SecurityCardHost.Visibility = Visibility.Visible;
    }

    private UIElement BuildUnscannedRow(HostCardViewModel host)
    {
        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(36) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var grade = PageKit.Text("—", 20, true, PageKit.Muted, wrap: false);
        grade.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(grade);
        var info = PageKit.Text($"{host.Name}  ·  Not scanned", 13, true, wrap: false);
        info.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(info, 1);
        row.Children.Add(info);
        var scan = PageKit.LinkButton("Scan now", () => UiSafe.Fire(ScanOneAsync(host), "DashboardScanOne"));
        scan.IsEnabled = !_securityScanning;
        Grid.SetColumn(scan, 2);
        row.Children.Add(scan);
        return row;
    }

    private async Task ScanOneAsync(HostCardViewModel host)
    {
        if (_securityScanning) return;
        _securityScanning = true;
        _scanProgress = $"Scanning {host.Name}…";
        BuildSecurityCard();
        try { await App.Security.ScanAsync(new[] { host }); }
        catch (Exception ex) { AppLog.Warn("Security", LogEvents.ActionFailed, $"Scan of {host.Name} failed: {ex.Message}"); }
        finally
        {
            _securityScanning = false;
            _scanProgress = null;
            BuildSecurityCard();
        }
    }

    private static UIElement BuildSecurityRow(HostCardViewModel host, SecuritySummary s)
    {
        var brush = s.Score >= 80 ? PageKit.Good : s.Score >= 50 ? PageKit.Warn : PageKit.Bad;
        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(36) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var grade = PageKit.Text(s.Grade, 20, true, brush, wrap: false);
        grade.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(grade);

        var info = new StackPanel { Spacing = 1 };
        info.Children.Add(PageKit.Text($"{host.Name}  ·  {s.Score}/100  ·  {(s.Issues == 0 ? "no issues" : $"{s.Issues} issue{(s.Issues == 1 ? "" : "s")}")}", 13, true, wrap: false));
        string detail = s.TopFindings.Count > 0 ? string.Join("; ", s.TopFindings) : "Nothing to fix";
        var sub = PageKit.Text($"{detail}  ·  {SecurityScanner.AgeText(s.ScannedAt)}", 11, fg: PageKit.Muted, wrap: false);
        sub.TextTrimming = TextTrimming.CharacterEllipsis;
        info.Children.Add(sub);
        Grid.SetColumn(info, 1);
        row.Children.Add(info);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        actions.Children.Add(PageKit.LinkButton("Details", () => App.MainWindowInstance?.NavigateTo("security", host.Id)));
        actions.Children.Add(PageKit.LinkButton("Terminal", () => App.MainWindowInstance?.NavigateToTerminal(host.Id)));
        actions.Children.Add(PageKit.LinkButton("Files", () => App.MainWindowInstance?.NavigateToFiles(host.Id)));
        actions.Children.Add(PageKit.LinkButton("Ask AI", () =>
        {
            SecurityScanner.PendingAiPrompt = $"Host \"{host.Name}\" scored {s.Score}/100 ({s.Grade}) in the last security scan. " +
                (s.TopFindings.Count > 0 ? $"Top findings: {string.Join("; ", s.TopFindings)}. " : string.Empty) +
                "What should I fix first, and how do I verify each fix read-only? Do not run anything.";
            App.MainWindowInstance?.NavigateToAi(host.Id);
        }));
        Grid.SetColumn(actions, 2);
        row.Children.Add(actions);
        return row;
    }

    /// <summary>One host at a time: keeps sudo prompts and SSH sessions from piling up.</summary>
    private async Task ScanAllAsync()
    {
        if (_securityScanning) return;
        _securityScanning = true;
        try
        {
            List<HostCardViewModel> targets = App.ViewModel.AllHosts.Where(h => h.IsOnline).ToList();
            if (targets.Count == 0) targets = App.ViewModel.AllHosts.ToList();
            for (int i = 0; i < targets.Count; i++)
            {
                _scanProgress = $"Scanning {i + 1}/{targets.Count}…";
                BuildSecurityCard();
                try { await App.Security.ScanAsync(new[] { targets[i] }); }
                catch (Exception ex) { AppLog.Warn("Security", LogEvents.ActionFailed, $"Scan of {targets[i].Name} failed: {ex.Message}"); }
            }
        }
        finally
        {
            _securityScanning = false;
            _scanProgress = null;
            BuildSecurityCard();
        }
    }
}
