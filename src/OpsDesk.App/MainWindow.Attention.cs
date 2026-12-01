using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Navigation;
using OpsDesk.Core.Security;

namespace OpsDesk.App;

/// <summary>Sidebar badges fed by the unified attention model (<see cref="NavAttention"/>). Recomputed on a short timer; badges are only touched when something changed.</summary>
public sealed partial class MainWindow
{
    private const int CertBadgeWarnDays = 14;
    private readonly DispatcherTimer _attentionTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    private string _attentionSignature = "\0";

    private void InitAttention()
    {
        _attentionTimer.Tick += (_, _) => RefreshAttention();
        _attentionTimer.Start();
        App.Alerts.PropertyChanged += OnAlertsChangedForAttention;
    }

    private void DisposeAttention()
    {
        _attentionTimer.Stop();
        App.Alerts.PropertyChanged -= OnAlertsChangedForAttention;
    }

    private void OnAlertsChangedForAttention(object? sender, System.ComponentModel.PropertyChangedEventArgs e) =>
        DispatcherQueue.TryEnqueue(() => RefreshAttention());

    /// <summary>Called after the sidebar is rebuilt so new items get their badges back.</summary>
    private void ReapplyAttention()
    {
        _attentionSignature = "\0";
        RefreshAttention();
    }

    private void RefreshAttention()
    {
        try
        {
            IReadOnlyDictionary<AttentionArea, AreaAttention> summary = NavAttention.Summarize(CollectAttention());
            int alertCount = App.Alerts.ActiveCount;
            bool alertCritical = alertCount > 0 && App.Alerts.HasActiveCritical();
            string signature = $"{alertCount}:{alertCritical}|{NavAttention.Signature(summary)}";
            if (signature == _attentionSignature) return;
            _attentionSignature = signature;

            ApplyAlertBadge(alertCount, alertCritical);
            AreaAttention monitors = NavAttention.For(summary, AttentionArea.Monitors);
            ApplyCountBadge(NavAttention.TagFor(AttentionArea.Monitors), monitors.Count, monitors.Level == AttentionLevel.Critical,
                monitors.IsActive ? monitors.Summary : null);
            foreach (AttentionArea area in new[] { AttentionArea.Fleet, AttentionArea.Containers, AttentionArea.Security, AttentionArea.Certs, AttentionArea.Data })
                ApplyDotBadge(NavAttention.TagFor(area), NavAttention.For(summary, area));
        }
        catch (Exception ex)
        {
            AppLog.Warn("Sidebar", LogEvents.ActionFailed, "Attention badge refresh failed: " + ex.Message);
        }
    }

    private List<AttentionItem> CollectAttention()
    {
        var items = new List<AttentionItem>();
        var hosts = ViewModel.AllHosts.ToList();

        foreach (var host in hosts.Where(h => h.NeedsAttention))
        {
            TriageResult t = host.Triage;
            items.Add(new(AttentionArea.Fleet, t.Level == TriageLevel.Critical ? AttentionLevel.Critical : AttentionLevel.Warning, $"{host.Name}: {t.Reason}"));
        }

        foreach (var host in hosts.Where(h => h.ContainerNeedsElevation))
            items.Add(new(AttentionArea.Containers, AttentionLevel.Warning, $"{host.Name}: containers unreadable (needs docker group or sudo)"));

        foreach (AlertEvent e in App.Alerts.ActiveExternalSnapshot())
            if (NavAttention.AreaForAlertRule(e.RuleName) is { } area)
                items.Add(new(area, e.Severity == AlertSeverity.Critical ? AttentionLevel.Critical : AttentionLevel.Warning, e.Message));

        items.AddRange(NavAttention.Security(hosts
            .Select(h => App.SecurityPosture.GetSummary(h.Id))
            .OfType<SecuritySummary>()
            .Select(s => (s.Issues, s.HighIssues))));

        // One badge unit per unhealthy monitor (incident, slow), exactly once; paused and maintenance never count.
        foreach (var m in App.Monitors.Items.ToList())
        {
            if (m.Health is OpsDesk.Core.Monitoring.MonitorHealth.Down)
                items.Add(new(AttentionArea.Monitors, AttentionLevel.Critical, $"{m.Definition.Name}: down · {m.DiagnosisText}"));
            else if (m.Health is OpsDesk.Core.Monitoring.MonitorHealth.Degraded)
                items.Add(new(AttentionArea.Monitors, AttentionLevel.Warning, $"{m.Definition.Name}: {m.StatusWord.ToLowerInvariant()} · {m.DiagnosisText}"));
        }

        var certDays = new List<int>();
        foreach (var monitor in App.Monitors.Items.ToList())
        {
            if (!monitor.Definition.Enabled) continue;
            int? days = monitor.History.LastOrDefault(r => r.CertDaysLeft is not null)?.CertDaysLeft;
            if (days is { } d) certDays.Add(d);
        }
        items.AddRange(NavAttention.Certificates(certDays, CertBadgeWarnDays));
        return items;
    }

    private void ApplyAlertBadge(int count, bool critical)
    {
        if (FindNavItem(NavAttention.TagFor(AttentionArea.Alerts)) is not { } item) return;
        if (count <= 0)
        {
            item.InfoBadge = null;
            SetAttentionTooltip(item, null);
            return;
        }
        item.InfoBadge = new InfoBadge
        {
            Value = count,
            Style = (Style)Application.Current.Resources[critical ? "CriticalValueInfoBadgeStyle" : "CautionValueInfoBadgeStyle"]
        };
        SetAttentionTooltip(item, $"{count} active alert{(count == 1 ? "" : "s")}{(critical ? ", including critical" : "")}");
    }

    private void ApplyCountBadge(string tag, int count, bool critical, string? summary)
    {
        if (FindNavItem(tag) is not { } item) return;
        if (count <= 0)
        {
            item.InfoBadge = null;
            SetAttentionTooltip(item, null);
            return;
        }
        item.InfoBadge = new InfoBadge
        {
            Value = count,
            Style = (Style)Application.Current.Resources[critical ? "CriticalValueInfoBadgeStyle" : "CautionValueInfoBadgeStyle"]
        };
        SetAttentionTooltip(item, summary);
    }

    private void ApplyDotBadge(string tag, AreaAttention attention)
    {
        if (FindNavItem(tag) is not { } item) return;
        if (!attention.IsActive)
        {
            item.InfoBadge = null;
            SetAttentionTooltip(item, null);
            return;
        }
        item.InfoBadge = new InfoBadge
        {
            Width = 8,
            Height = 8,
            Style = (Style)Application.Current.Resources[attention.Level == AttentionLevel.Critical ? "CriticalDotInfoBadgeStyle" : "CautionDotInfoBadgeStyle"]
        };
        SetAttentionTooltip(item, attention.Summary);
    }

    private static void SetAttentionTooltip(NavigationViewItem item, string? summary)
    {
        string title = item.Content?.ToString() ?? string.Empty;
        string? description = NavModuleCatalog.DescriptionFor(item.Tag?.ToString());
        string text = summary is null ? (description ?? title) : $"{title}\n{summary}";
        ToolTipService.SetToolTip(item, text);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(item, summary ?? description ?? string.Empty);
    }
}
