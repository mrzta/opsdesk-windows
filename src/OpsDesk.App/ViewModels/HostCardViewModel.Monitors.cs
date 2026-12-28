using Microsoft.UI.Xaml;
using OpsDesk.Core.Fleet;

namespace OpsDesk.App.ViewModels;

/// <summary>Linked uptime monitors on the host card and in triage.</summary>
public sealed partial class HostCardViewModel
{
    private AttentionFacts MonitorFacts(AttentionFacts facts)
    {
        if (App.Monitors is null) return facts;
        var m = App.Monitors.FactsFor(Id);
        return facts with { MonitorsDown = m.Down, MonitorDownReason = m.DownReason, MonitorsDegraded = m.Degraded, MonitorDegradedReason = m.DegradedReason };
    }

    public string MonitorSummaryText => App.Monitors?.HostSummary(Id) ?? string.Empty;

    public Visibility MonitorSummaryVisibility => string.IsNullOrEmpty(MonitorSummaryText) ? Visibility.Collapsed : Visibility.Visible;
}
