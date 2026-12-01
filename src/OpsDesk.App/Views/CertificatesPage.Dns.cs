using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Dns;

namespace OpsDesk.App.Views;

public sealed partial class CertificatesPage
{
    private TextBox? _postureDomain;
    private TextBox? _postureMailIp;
    private StackPanel? _postureResults;
    private readonly DnsPostureStore _postureStore = new();
    private TextBox? _propagationDomain;
    private ComboBox? _propagationType;
    private StackPanel? _propagationResults;
    private ComboBox? _containerRuntime;
    private TextBox? _containerName;
    private TextBox? _containerQuery;
    private ComboBox? _containerType;
    private StackPanel? _containerResults;
    private bool _dnsPanelsBuilt;

    private void BuildDnsPanels()
    {
        if (_dnsPanelsBuilt) return;
        _dnsPanelsBuilt = true;

        _postureDomain = new TextBox { Header = "Domain", PlaceholderText = "example.com", Width = 320 };
        _postureMailIp = new TextBox { Header = "Outbound mail IP (optional, for PTR/DNSBL)", PlaceholderText = "192.0.2.25", Width = 320 };
        var audit = new Button { Content = "Run DNS & email audit", VerticalAlignment = VerticalAlignment.Bottom };
        audit.Click += (_, _) => UiSafe.Fire(RunPostureAsync(), "DnsPostureAudit");
        var track = new Button { Content = "Track expiry", VerticalAlignment = VerticalAlignment.Bottom };
        track.Click += (_, _) => UiSafe.Fire(TrackPostureDomainAsync(), "DomainExpiryTrack");
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(_postureDomain);
        row.Children.Add(_postureMailIp);
        row.Children.Add(audit);
        row.Children.Add(track);
        _postureResults = new StackPanel { Spacing = 6 };
        var posture = new StackPanel { Spacing = 8 };
        posture.Children.Add(PageKit.Text("Read-only checks: SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, DNSSEC presence, PTR, DNSBL and RDAP registration expiry. Unknown stays unknown.", 11, fg: PageKit.Muted));
        posture.Children.Add(new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
        posture.Children.Add(_postureResults);
        PosturePanel.Children.Add(PageKit.Card(posture));

        _propagationDomain = new TextBox { Header = "Name", PlaceholderText = "app.example.com", Width = 320 };
        _propagationType = new ComboBox { Header = "Type", Width = 110, HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (string type in new[] { "A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV", "DS", "DNSKEY" })
            _propagationType.Items.Add(type);
        _propagationType.SelectedIndex = 0;
        var compare = new Button { Content = "Compare resolvers", VerticalAlignment = VerticalAlignment.Bottom };
        compare.Click += (_, _) => UiSafe.Fire(RunPropagationAsync(), "DnsPropagationCompare");
        var prow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        prow.Children.Add(_propagationDomain);
        prow.Children.Add(_propagationType);
        prow.Children.Add(compare);
        _propagationResults = new StackPanel { Spacing = 6 };
        var propagation = new StackPanel { Spacing = 8 };
        propagation.Children.Add(PageKit.Text("Queries Cloudflare, Google and Quad9, plus authoritative NS and the selected host when available. TTLs are ignored when comparing answer sets.", 11, fg: PageKit.Muted));
        propagation.Children.Add(new ScrollViewer { Content = prow, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
        propagation.Children.Add(_propagationResults);
        ResolverMatrixPanel.Children.Add(PageKit.Card(propagation));

        _containerRuntime = new ComboBox { Header = "Runtime", Width = 110 };
        _containerRuntime.Items.Add("Docker");
        _containerRuntime.Items.Add("Podman");
        _containerRuntime.SelectedIndex = 0;
        _containerName = new TextBox { Header = "Container", PlaceholderText = "resolver-container", Width = 220 };
        _containerQuery = new TextBox { Header = "DNS name", PlaceholderText = "app.example.com", Width = 260 };
        _containerType = new ComboBox { Header = "Type", Width = 90 };
        _containerType.Items.Add("A");
        _containerType.Items.Add("AAAA");
        _containerType.SelectedIndex = 0;
        var containerCheck = new Button { Content = "Check container DNS", VerticalAlignment = VerticalAlignment.Bottom };
        containerCheck.Click += (_, _) => UiSafe.Fire(RunContainerProbeAsync(), "DnsContainerProbe");
        var containerRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        containerRow.Children.Add(_containerRuntime);
        containerRow.Children.Add(_containerName);
        containerRow.Children.Add(_containerQuery);
        containerRow.Children.Add(_containerType);
        containerRow.Children.Add(containerCheck);
        _containerResults = new StackPanel { Spacing = 6 };
        var containerShell = new StackPanel { Spacing = 8 };
        containerShell.Children.Add(PageKit.Text("CONTAINER DNS VIEWPOINT", 11, true));
        containerShell.Children.Add(PageKit.Text("Reads only nameserver/search/options from the container's resolv.conf, then runs getent and resolvectl inside it. No elevation, environment dump or container mutation.", 11, fg: PageKit.Muted));
        containerShell.Children.Add(new ScrollViewer { Content = containerRow, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
        containerShell.Children.Add(_containerResults);
        ResolverMatrixPanel.Children.Add(PageKit.Card(containerShell));
    }

    private async Task RunPostureAsync()
    {
        string domain = (_postureDomain?.Text ?? "").Trim();
        if (domain.Length == 0) { SetStatus("DNS audit", "Enter a domain first.", InfoBarSeverity.Warning); return; }
        if (_postureResults is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _postureGen, ref _postureCts);
        _postureResults.Children.Clear();
        _postureResults.Children.Add(PageKit.Text("Auditing " + domain + "…", 12, fg: PageKit.Muted));
        try
        {
            using var client = new DohDnsClient();
            using var engine = new DnsAuditEngine(client);
            var options = new DnsAuditOptions
            {
                MailIp = string.IsNullOrWhiteSpace(_postureMailIp?.Text) ? null : _postureMailIp.Text.Trim(),
                IncludeRdap = true
            };
            DnsDomainAudit audit = await engine.AuditDomainAsync(domain, options, ct);
            if (!IsCurrentDnsRequest(generation, _postureGen, ct)) return;
            DnsPostureSummary? previous = _postureStore.Load().Latest.FirstOrDefault(s =>
                string.Equals(s.Domain, domain.TrimEnd('.'), StringComparison.OrdinalIgnoreCase));
            _postureStore.Record(DnsPostureSummaryBuilder.FromAudit(audit));
            RenderPosture(audit, previous?.Score);
            SetStatus("DNS audit", $"{domain}: {audit.Score}/100, {audit.FailCount} fail / {audit.WarnCount} warn / {audit.UnknownCount} unknown.", audit.Score >= 80 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            if (!IsCurrentDnsRequest(generation, _postureGen, ct)) return;
            _postureResults.Children.Clear();
            _postureResults.Children.Add(PageKit.Text("Audit failed: " + ex.Message, 12, fg: PageKit.Bad));
            SetStatus("DNS audit", "Audit failed: " + ex.Message, InfoBarSeverity.Error);
        }
    }

    private void RenderPosture(DnsDomainAudit audit, int? previousScore = null)
    {
        if (_postureResults is null) return;
        _postureResults.Children.Clear();
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        head.Children.Add(PageKit.Text(audit.Score + "/100", 22, true, audit.Score >= 80 ? PageKit.Good : audit.Score >= 50 ? PageKit.Warn : PageKit.Bad, wrap: false));
        head.Children.Add(PageKit.Text($"{audit.PassCount} pass · {audit.WarnCount} warn · {audit.FailCount} fail · {audit.UnknownCount} unknown", 12, fg: PageKit.Muted, wrap: false));
        if (previousScore is { } old)
        {
            int delta = audit.Score - old;
            head.Children.Add(PageKit.Text(delta == 0 ? "unchanged" : $"{delta:+0;-0} vs previous", 11, true,
                delta >= 0 ? PageKit.Good : PageKit.Warn, wrap: false));
        }
        _postureResults.Children.Add(head);
        if (audit.EmailPosture is { } email)
            _postureResults.Children.Add(PageKit.Text(
                $"Email: SPF {(email.SpfPresent ? "present" : "missing")} ({email.SpfLookupCount} lookups, {email.SpfAllPolicy ?? "no all"}) · DMARC {(email.DmarcPolicy ?? "missing")} · DKIM {(email.DkimKeyFound ? "found" : "not found")} · MTA-STS {(email.MtaStsPresent ? "yes" : "no")} · TLS-RPT {(email.TlsRptPresent ? "yes" : "no")}",
                11, fg: PageKit.Muted));
        foreach (DnsCheckResult check in audit.Checks)
        {
            var body = new StackPanel { Spacing = 2 };
            var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            line.Children.Add(PageKit.Text(StatusText(check.Status), 10, true, StatusBrush(check.Status), wrap: false));
            line.Children.Add(PageKit.Text(check.Check, 12, true, wrap: false));
            body.Children.Add(line);
            if (check.Observed.Length > 0) body.Children.Add(PageKit.Text("Observed: " + check.Observed, 11, fg: PageKit.Muted));
            if (check.Expected.Length > 0) body.Children.Add(PageKit.Text("Expected: " + check.Expected, 11, fg: PageKit.Muted));
            if (check.Evidence is { Length: > 0 }) body.Children.Add(PageKit.Text(check.Evidence, 11, fg: PageKit.Muted));
            _postureResults.Children.Add(PageKit.Card(body));
        }
    }

    private async Task RunPropagationAsync()
    {
        string domain = (_propagationDomain?.Text ?? "").Trim();
        string type = (_propagationType?.SelectedItem as string) ?? "A";
        if (domain.Length == 0) { SetStatus("Propagation", "Enter a name first.", InfoBarSeverity.Warning); return; }
        if (_propagationResults is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _propagationGen, ref _propagationCts);
        _propagationResults.Children.Clear();
        _propagationResults.Children.Add(PageKit.Text("Querying resolvers…", 12, fg: PageKit.Muted));
        try
        {
            using var client = new DohDnsClient();
            DnsPropagationReport report = await DnsPropagation.ComparePublicAsync(client, domain, type, ct);
            if (!IsCurrentDnsRequest(generation, _propagationGen, ct)) return;
            var observations = new List<DnsObservation>(report.Observations);
            IReadOnlyList<string> differences = report.Differences.ToList();
            if (Host is { } host)
            {
                CommandExecutionResult result = await Quiet(host, DnsPropagation.BuildHostProbe(domain, type), 30, ct);
                if (!IsCurrentDnsRequest(generation, _propagationGen, ct)) return;
                IReadOnlyList<DnsObservation> hostObservations = DnsPropagation.ParseHostProbe(result.CombinedOutput, domain, type);
                observations.AddRange(hostObservations);
                differences = DnsPropagation.CompareWithPublic(report, hostObservations);
            }
            DnsPropagationReport combined = new(report.Name, report.Type, observations, differences.Count == 0, differences);
            RenderPropagation(combined);
            SetStatus("Propagation", combined.Consistent ? "All resolvers agree." : "Resolver differences found.", combined.Consistent ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            if (!IsCurrentDnsRequest(generation, _propagationGen, ct)) return;
            _propagationResults.Children.Clear();
            _propagationResults.Children.Add(PageKit.Text("Propagation check failed: " + ex.Message, 12, fg: PageKit.Bad));
            SetStatus("Propagation", "Check failed: " + ex.Message, InfoBarSeverity.Error);
        }
    }

    private async Task RunContainerProbeAsync()
    {
        if (Host is null)
        {
            SetStatus("Container DNS", "Select a host first.", InfoBarSeverity.Warning);
            return;
        }
        string container = (_containerName?.Text ?? "").Trim();
        string name = (_containerQuery?.Text ?? "").Trim();
        string type = _containerType?.SelectedItem as string ?? "A";
        DnsResolverRuntime runtime = string.Equals(_containerRuntime?.SelectedItem as string, "Podman", StringComparison.Ordinal)
            ? DnsResolverRuntime.Podman
            : DnsResolverRuntime.Docker;
        if (_containerResults is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _propagationGen, ref _propagationCts);
        _containerResults.Children.Clear();
        _containerResults.Children.Add(PageKit.Text("Inspecting container DNS…", 12, fg: PageKit.Muted));
        try
        {
            string command = DnsContainerProbe.Command(runtime, container, name, type);
            CommandExecutionResult result = await Quiet(Host, command, 45, ct);
            if (!IsCurrentDnsRequest(generation, _propagationGen, ct)) return;
            DnsContainerProbeResult view = DnsContainerProbe.Parse(result.CombinedOutput, runtime, container, name, type);
            RenderContainerProbe(view);
            SetStatus("Container DNS", $"{container}: {view.Status}.", view.Status == DnsResolverStatus.Healthy ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            if (!IsCurrentDnsRequest(generation, _propagationGen, ct)) return;
            _containerResults.Children.Clear();
            _containerResults.Children.Add(PageKit.Text("Container DNS check failed: " + ex.Message, 12, fg: PageKit.Bad));
            SetStatus("Container DNS", "Container DNS check failed: " + ex.Message, InfoBarSeverity.Error);
        }
    }

    private void RenderContainerProbe(DnsContainerProbeResult view)
    {
        if (_containerResults is null) return;
        _containerResults.Children.Clear();
        var body = new StackPanel { Spacing = 3 };
        (string label, Microsoft.UI.Xaml.Media.Brush color) = view.Status switch
        {
            DnsResolverStatus.Healthy => ("HEALTHY", PageKit.Good),
            DnsResolverStatus.Degraded => ("DEGRADED", PageKit.Warn),
            DnsResolverStatus.PermissionDenied => ("PERMISSION", PageKit.Warn),
            DnsResolverStatus.Unreachable => ("UNREACHABLE", PageKit.Bad),
            _ => ("UNKNOWN", PageKit.Muted)
        };
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
        head.Children.Add(PageKit.Text($"{view.Runtime} · {view.Container} · {view.Name} {view.Type}", 12, true, wrap: false));
        body.Children.Add(head);
        body.Children.Add(PageKit.Text("Nameservers: " + (view.Nameservers.Count == 0 ? "unknown" : string.Join(", ", view.Nameservers)), 11, fg: PageKit.Muted));
        if (view.SearchDomains.Count > 0) body.Children.Add(PageKit.Text("Search: " + string.Join(", ", view.SearchDomains), 11, fg: PageKit.Muted));
        if (view.Options.Count > 0) body.Children.Add(PageKit.Text("Options: " + string.Join(", ", view.Options), 11, fg: PageKit.Muted));
        body.Children.Add(PageKit.Text($"resolv.conf {view.ResolvConf.State} · getent {view.Getent.State} · resolvectl {view.Resolvectl.State}", 11, fg: PageKit.Muted));
        foreach (DnsContainerAddress answer in view.Answers)
            body.Children.Add(PageKit.Text(answer.Type + "  " + answer.Address, 11, fg: PageKit.Muted));
        if (view.Error is { Length: > 0 }) body.Children.Add(PageKit.Text(view.Error, 11, fg: PageKit.Bad));
        _containerResults.Children.Add(PageKit.Card(body));
    }

    private void RenderPropagation(DnsPropagationReport report)
    {
        if (_propagationResults is null) return;
        _propagationResults.Children.Clear();
        _propagationResults.Children.Add(PageKit.Text($"{report.Name} {report.Type}: {(report.Consistent ? "consistent" : "differences found")}", 13, true, report.Consistent ? PageKit.Good : PageKit.Warn));
        foreach (DnsObservation observation in report.Observations)
        {
            DnsQueryResult result = observation.QueryResult;
            var body = new StackPanel { Spacing = 2 };
            var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            line.Children.Add(PageKit.Text(result.Success ? "MATCH" : "NO DATA", 10, true, result.Success ? PageKit.Good : PageKit.Warn, wrap: false));
            line.Children.Add(PageKit.Text(observation.Resolver + " · " + observation.Role, 12, true, wrap: false));
            body.Children.Add(line);
            if (result.Error is { Length: > 0 }) body.Children.Add(PageKit.Text(result.Error, 11, fg: PageKit.Bad));
            foreach (DnsAnswer answer in result.Answers.Take(20))
                body.Children.Add(PageKit.Text(answer.Type + "  " + answer.Data, 11, fg: PageKit.Muted));
            _propagationResults.Children.Add(PageKit.Card(body));
        }
        foreach (string difference in report.Differences)
            _propagationResults.Children.Add(PageKit.Text("! " + difference, 11, fg: PageKit.Warn));
    }

    private static string StatusText(DnsCheckStatus status) => status switch
    {
        DnsCheckStatus.Pass => "PASS",
        DnsCheckStatus.Warn => "WARN",
        DnsCheckStatus.Fail => "FAIL",
        _ => "UNKNOWN"
    };

    private static Microsoft.UI.Xaml.Media.Brush StatusBrush(DnsCheckStatus status) => status switch
    {
        DnsCheckStatus.Pass => PageKit.Good,
        DnsCheckStatus.Warn => PageKit.Warn,
        DnsCheckStatus.Fail => PageKit.Bad,
        _ => PageKit.Muted
    };
}
