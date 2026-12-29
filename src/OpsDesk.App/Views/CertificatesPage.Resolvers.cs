using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

public sealed partial class CertificatesPage
{
    private readonly DdnsSettingsStore _ddnsStore = new();
    private readonly DomainExpiryStore _domainExpiryStore = new();
    private readonly Dictionary<string, DnsResolverProbeResult> _resolverResults = [];
    private readonly Dictionary<Guid, DdnsEvaluation> _ddnsResults = [];
    private readonly Dictionary<string, DomainExpirySnapshot> _domainSnapshots = [];
    private IReadOnlyList<DnsResolverTarget> _resolverTargets = [];
    private IReadOnlyList<DnsRelatedService> _resolverRelated = [];
    private AcmeInventory? _acmeInventory;
    private StackPanel? _resolverList;
    private StackPanel? _acmeResults;
    private StackPanel? _ddnsList;
    private StackPanel? _trackedDomainList;
    private ComboBox? _ddnsType;
    private TextBox? _ddnsHostname;
    private TextBox? _ddnsEndpoint;
    private bool _operationsBuilt;

    private void BuildOperationsPanels()
    {
        if (_operationsBuilt) return;
        _operationsBuilt = true;

        var resolverShell = new StackPanel { Spacing = 8 };
        resolverShell.Children.Add(PageKit.Text(
            "Read-only inventory of Unbound, dnsmasq, CoreDNS, Technitium, AdGuard Home and Pi-hole on the selected host, including containerised instances. Reload and cache flush are guarded and never run automatically.",
            11, fg: PageKit.Muted));
        var resolverRefresh = new Button { Content = "Refresh resolvers" };
        resolverRefresh.Click += (_, _) => UiSafe.Fire(LoadResolversAsync(), "DnsResolversRefresh");
        resolverShell.Children.Add(resolverRefresh);
        _resolverList = new StackPanel { Spacing = 6 };
        resolverShell.Children.Add(_resolverList);
        DnsResolverPanel.Children.Add(PageKit.Card(resolverShell));

        var acmeShell = new StackPanel { Spacing = 8 };
        acmeShell.Children.Add(PageKit.Text(
            "Certbot, acme.sh, Caddy and Traefik renewal evidence from timer, cron and certificate metadata. Private-key storage such as acme.json is never read. Only certbot has a guarded staging dry-run; it is never run automatically.",
            11, fg: PageKit.Muted));
        var acmeRefresh = new Button { Content = "Refresh ACME status" };
        acmeRefresh.Click += (_, _) => UiSafe.Fire(LoadAcmeAsync(), "AcmeRefresh");
        acmeShell.Children.Add(acmeRefresh);
        _acmeResults = new StackPanel { Spacing = 6 };
        acmeShell.Children.Add(_acmeResults);
        AcmePanel.Children.Add(PageKit.Card(acmeShell));

        var ddnsShell = new StackPanel { Spacing = 8 };
        ddnsShell.Children.Add(PageKit.Text(
            "Compares a DDNS hostname with the WAN address from an endpoint you configure. There is no built-in third-party IP lookup: leave the endpoint empty and checks stay unknown.",
            11, fg: PageKit.Muted));
        _ddnsHostname = new TextBox { Header = "DDNS hostname", PlaceholderText = "home.example.com", Width = 260 };
        _ddnsType = new ComboBox { Header = "Type", Width = 100 };
        _ddnsType.Items.Add("A");
        _ddnsType.Items.Add("AAAA");
        _ddnsType.SelectedIndex = 0;
        _ddnsEndpoint = new TextBox { Header = "WAN IP endpoint (optional, HTTPS)", PlaceholderText = "https://example.com/ip", Width = 360 };
        var add = new Button { Content = "Add watch", VerticalAlignment = VerticalAlignment.Bottom };
        add.Click += (_, _) => UiSafe.Fire(AddDdnsWatchAsync(), "DdnsAddWatch");
        var check = new Button { Content = "Check now", VerticalAlignment = VerticalAlignment.Bottom };
        check.Click += (_, _) => UiSafe.Fire(CheckDdnsAsync(), "DdnsCheckNow");
        var form = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        form.Children.Add(_ddnsHostname);
        form.Children.Add(_ddnsType);
        form.Children.Add(_ddnsEndpoint);
        form.Children.Add(add);
        form.Children.Add(check);
        ddnsShell.Children.Add(new ScrollViewer
        {
            Content = form,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollMode = ScrollMode.Auto,
            VerticalScrollMode = ScrollMode.Disabled
        });
        _ddnsList = new StackPanel { Spacing = 6 };
        ddnsShell.Children.Add(_ddnsList);
        DdnsPanel.Children.Add(PageKit.Card(ddnsShell));
    }

    private async Task RefreshOperationsAsync()
    {
        if (Host is null)
        {
            RenderNoHost();
            return;
        }

        await Task.WhenAll(LoadResolversAsync(), LoadAcmeAsync());
        await RenderDdnsAsync();
    }

    private void RenderNoHost()
    {
        _resolverTargets = [];
        _resolverResults.Clear();
        _acmeInventory = null;
        if (_resolverList is not null)
        {
            _resolverList.Children.Clear();
            _resolverList.Children.Add(PageKit.Text("Select a host to inspect its resolvers.", 12, fg: PageKit.Muted));
        }
        if (_acmeResults is not null)
        {
            _acmeResults.Children.Clear();
            _acmeResults.Children.Add(PageKit.Text("Select a host to inspect ACME renewal.", 12, fg: PageKit.Muted));
        }
        if (_ddnsList is not null)
        {
            _ddnsList.Children.Clear();
            _ddnsList.Children.Add(PageKit.Text("DDNS watches are optional and do not need a host.", 12, fg: PageKit.Muted));
        }
    }

    // ---------------------------------------------------------------- resolvers

    private async Task LoadResolversAsync()
    {
        HostCardViewModel? host = Host;
        if (host is null || _resolverList is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _resolverGen, ref _resolverCts);
        _resolverList.Children.Clear();
        _resolverList.Children.Add(PageKit.Text("Detecting DNS daemons…", 12, fg: PageKit.Muted));
        try
        {
            CommandExecutionResult discovery = await Quiet(host, DnsDiscovery.Command(host.Config.ElevationMode), 60, ct);
            if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
            DnsDiscoveryResult found = DnsDiscovery.Parse(discovery.CombinedOutput);
            _resolverTargets = found.Targets;
            _resolverRelated = found.Related;
            _resolverResults.Clear();

            using SemaphoreSlim gate = new(3);
            await Task.WhenAll(_resolverTargets.Select(async target =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    string command = ProbeCommand(target);
                    CommandExecutionResult result = await Quiet(host, command, 30, ct);
                    if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
                    lock (_resolverResults) _resolverResults[target.Id] = ParseProbe(target, result.CombinedOutput);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
                    AppLog.Warn("Certificates", LogEvents.ActionFailed, $"Resolver probe failed for {target.Name}: {ex.Message}");
                }
                finally
                {
                    gate.Release();
                }
            }));

            if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
            RenderResolvers();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
            _resolverList.Children.Clear();
            _resolverList.Children.Add(PageKit.Text("Resolver discovery failed: " + PageKit.Why(ex), 12, fg: PageKit.Bad));
            SetStatus("LAN resolvers", "Discovery failed: " + PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    private static string ProbeCommand(DnsResolverTarget target) => target.Kind switch
    {
        DnsResolverKind.Unbound => UnboundProbe.Command(target),
        DnsResolverKind.Dnsmasq => DnsmasqProbe.Command(target),
        DnsResolverKind.CoreDns => CoreDnsProbe.Command(target),
        DnsResolverKind.Technitium => TechnitiumProbe.Command(target),
        DnsResolverKind.AdGuardHome => AdGuardHomeProbe.Command(target),
        DnsResolverKind.PiHole => PiHoleProbe.Command(target),
        _ => throw new ArgumentOutOfRangeException(nameof(target), "Unsupported resolver kind.")
    };

    private static DnsResolverProbeResult ParseProbe(DnsResolverTarget target, string output) => target.Kind switch
    {
        DnsResolverKind.Unbound => UnboundProbe.Parse(output, target),
        DnsResolverKind.Dnsmasq => DnsmasqProbe.Parse(output, target),
        DnsResolverKind.CoreDns => CoreDnsProbe.Parse(output, target),
        DnsResolverKind.Technitium => TechnitiumProbe.Parse(output, target),
        DnsResolverKind.AdGuardHome => AdGuardHomeProbe.Parse(output, target),
        DnsResolverKind.PiHole => PiHoleProbe.Parse(output, target),
        _ => new DnsResolverProbeResult(target, DnsResolverStatus.Unknown, DateTimeOffset.UtcNow)
    };

    private void RenderResolvers()
    {
        if (_resolverList is null) return;
        _resolverList.Children.Clear();
        if (_resolverTargets.Count == 0)
        {
            _resolverList.Children.Add(PageKit.Text("No supported DNS daemon was detected on this host. Containerised resolvers need docker/podman access for discovery.", 12, fg: PageKit.Muted));
            return;
        }

        _resolverList.Children.Add(PageKit.Text(
            $"{_resolverTargets.Count} resolver(s) · {_resolverResults.Count} probed" + (_resolverRelated.Count > 0
                ? " · related: " + string.Join(", ", _resolverRelated.Select(r => r.Name).Distinct(StringComparer.OrdinalIgnoreCase))
                : ""),
            11, fg: PageKit.Muted));

        foreach (DnsResolverTarget target in _resolverTargets)
        {
            _resolverResults.TryGetValue(target.Id, out DnsResolverProbeResult? probe);
            var body = new StackPanel { Spacing = 4 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            (string label, Microsoft.UI.Xaml.Media.Brush color) = ResolverStatus(probe?.Status);
            head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
            head.Children.Add(PageKit.Text(target.Name, 13, true, wrap: false));
            head.Children.Add(PageKit.Text(TargetKindText(target), 11, fg: PageKit.Muted, wrap: false));
            body.Children.Add(head);

            DnsResolverHealth health = probe?.Health ?? new DnsResolverHealth();
            if (health.Version is { Length: > 0 }) body.Children.Add(PageKit.Text("Version " + health.Version, 11, fg: PageKit.Muted));
            if (health.Uptime is { } uptime) body.Children.Add(PageKit.Text("Uptime " + PageKit.Duration((long)uptime.TotalSeconds), 11, fg: PageKit.Muted));
            string counters = string.Join(" · ", new[]
            {
                health.Queries is { } q ? $"{q} queries" : null,
                health.QueriesPerMinute is { } qpm ? $"{qpm:0.#}/min" : null,
                health.CacheHitPercent is { } hit ? $"{hit:0.#}% cache hit" : null,
                health.BlockedPercent is { } blocked ? $"{blocked:0.#}% blocked" : null
            }.Where(v => v is not null));
            if (counters.Length > 0) body.Children.Add(PageKit.Text(counters, 11, fg: PageKit.Muted));
            if (health.Upstreams.Count > 0)
                body.Children.Add(PageKit.Text("Upstreams: " + string.Join(", ", health.Upstreams.Select(u => u.Address).Take(8)), 11, fg: PageKit.Muted));
            if (health.Rewrites.Count > 0)
                body.Children.Add(PageKit.Text("Local rewrites: " + string.Join(", ", health.Rewrites.Select(r => $"{r.Name} {r.Type} {r.Value}").Take(6)), 11, fg: PageKit.Muted));
            if (health.Error is { Length: > 0 }) body.Children.Add(PageKit.Text(health.Error, 11, fg: PageKit.Bad));

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            AddResolverAction(actions, target, DnsActionKind.Validate, "Validate", risky: false);
            AddResolverAction(actions, target, DnsActionKind.Reload, "Reload", risky: true);
            AddResolverAction(actions, target, DnsActionKind.FlushCache, "Flush cache", risky: true);
            body.Children.Add(actions);
            _resolverList.Children.Add(PageKit.Card(body));
        }
    }

    private void AddResolverAction(StackPanel actions, DnsResolverTarget target, DnsActionKind kind, string text, bool risky)
    {
        DnsActionPlan plan;
        try
        {
            plan = DnsActions.ForResolver(kind, target, Host?.Config.ElevationMode ?? PrivilegeEscalationMode.None);
        }
        catch (ArgumentException)
        {
            return;
        }
        var button = new Button { Content = text, IsEnabled = plan.Supported };
        if (!plan.Supported && plan.UnsupportedReason is { Length: > 0 } reason)
            ToolTipService.SetToolTip(button, reason);
        button.Click += (_, _) => UiSafe.Fire(RunDnsActionAsync(target, plan), "DnsResolverAction");
        actions.Children.Add(button);
    }

    private async Task RunDnsActionAsync(DnsResolverTarget target, DnsActionPlan plan)
    {
        HostCardViewModel? host = Host;
        if (host is null || !plan.Supported) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _resolverGen, ref _resolverCts);
        try
        {
            if (plan.Action is DnsActionKind.Reload or DnsActionKind.FlushCache)
            {
                DnsActionPlan validation = DnsActions.ForResolver(
                    DnsActionKind.Validate, target, host.Config.ElevationMode);
                if (!validation.Supported)
                {
                    SetStatus("LAN resolvers", validation.UnsupportedReason ?? "No safe validation command is available; the action was not run.", InfoBarSeverity.Warning);
                    return;
                }

                SetStatus("LAN resolvers", $"Validating {target.Name} before {plan.Action}…", InfoBarSeverity.Informational);
                CommandExecutionResult validated = await Quiet(host, validation.Command, 60, ct);
                if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
                if (!validated.Success)
                {
                    string detail = (validated.StdErr.Length > 0 ? validated.StdErr : validated.StdOut).Trim();
                    SetStatus("LAN resolvers", $"Validation failed; {plan.Action} was not run." + (detail.Length > 0 ? " " + detail : ""), InfoBarSeverity.Error);
                    return;
                }
            }

            // A validation only reads, so it runs without asking.
            string button = plan.Action == DnsActionKind.FlushCache ? "Flush cache" : plan.Action.ToString();
            if (plan.Action != DnsActionKind.Validate
                && !await PageKit.ConfirmScriptAsync(XamlRoot, $"{button} on {target.Name}?", plan.Summary, plan.Command, button, risky: true)) return;

            CommandExecutionResult result = await Quiet(host, plan.Command, 60, ct);
            if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
            string summary = result.Success ? $"{plan.Action} completed." : $"{plan.Action} failed (exit {result.ExitCode}).";
            SetStatus("LAN resolvers", summary, result.Success ? InfoBarSeverity.Success : InfoBarSeverity.Error);
            string firstError = (result.StdErr.Length > 0 ? result.StdErr : result.StdOut).Trim();
            if (firstError.Length > 0)
                _resolverList?.Children.Insert(0, PageKit.Text(firstError.Length > 600 ? firstError[..600] : firstError, 11, fg: result.Success ? PageKit.Muted : PageKit.Bad));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!IsCurrentDnsRequest(generation, _resolverGen, ct)) return;
            SetStatus("LAN resolvers", plan.Action + " failed: " + PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    // ---------------------------------------------------------------- ACME

    private async Task LoadAcmeAsync()
    {
        HostCardViewModel? host = Host;
        if (host is null || _acmeResults is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _acmeGen, ref _acmeCts);
        _acmeResults.Children.Clear();
        _acmeResults.Children.Add(PageKit.Text("Reading ACME renewal evidence…", 12, fg: PageKit.Muted));
        try
        {
            CommandExecutionResult result = await Quiet(host, AcmeRenewalCommands.BuildInventoryCommand(host.Config.ElevationMode), 60, ct);
            if (!IsCurrentDnsRequest(generation, _acmeGen, ct)) return;
            AcmeInventory inventory = AcmeInventoryParser.ParseInventory(result.CombinedOutput, result.Success);
            _acmeInventory = inventory;
            RenderAcme(inventory);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!IsCurrentDnsRequest(generation, _acmeGen, ct)) return;
            _acmeResults.Children.Clear();
            _acmeResults.Children.Add(PageKit.Text("ACME inventory failed: " + PageKit.Why(ex), 12, fg: PageKit.Bad));
        }
    }

    private void RenderAcme(AcmeInventory inventory)
    {
        if (_acmeResults is null) return;
        _acmeResults.Children.Clear();
        if (inventory.Agents.Count == 0 && inventory.Certificates.Count == 0 && inventory.Timers.Count == 0)
        {
            _acmeResults.Children.Add(PageKit.Text(
                inventory.PollSucceeded
                    ? "No certbot, acme.sh, Caddy or Traefik renewal evidence was found."
                    : "ACME inventory is unknown: " + (inventory.Error ?? "the poll failed."),
                12, fg: PageKit.Muted));
            return;
        }

        foreach (AcmeAgentKind agent in inventory.Agents)
        {
            AcmeHealthAssessment health = AcmeHealthLogic.Classify(hostId: Host?.Id.ToString("D") ?? "unknown", agent, inventory, DateTimeOffset.UtcNow);
            var body = new StackPanel { Spacing = 3 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            (string label, Microsoft.UI.Xaml.Media.Brush color) = AcmeStatus(health.Health);
            head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
            head.Children.Add(PageKit.Text(AgentName(agent), 13, true, wrap: false));
            head.Children.Add(PageKit.Text(health.Mode.ToString(), 11, fg: PageKit.Muted, wrap: false));
            body.Children.Add(head);
            body.Children.Add(PageKit.Text(health.Message, 11, fg: PageKit.Muted));

            foreach (AcmeTimerInfo timer in inventory.Timers.Where(t => t.Agent == agent).Take(4))
                body.Children.Add(PageKit.Text(
                    $"Timer {timer.Timer}: next {Format(timer.Next)} · last {Format(timer.LastRun)} · {timer.ResultText}",
                    11, fg: PageKit.Muted));
            foreach (AcmeCertificate cert in inventory.Certificates.Where(c => c.Agent == agent).Take(6))
                body.Children.Add(PageKit.Text(
                    $"Certificate {cert.Name}: {string.Join(", ", cert.Domains.Take(4))} · expires {Format(cert.ExpiresAt)}",
                    11, fg: PageKit.Muted));
            foreach (AcmeCronEntry cron in inventory.Cron.Where(c => c.Agent == agent).Take(3))
                body.Children.Add(PageKit.Text("Cron " + cron.Schedule, 11, fg: PageKit.Muted));

            AcmeRenewalCheck check = AcmeRenewalCommands.BuildRenewalCheck(agent, null, Host?.Config.ElevationMode ?? PrivilegeEscalationMode.None);
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            if (check.Supported)
            {
                var dryRun = new Button { Content = "Dry-run (staging)" };
                ToolTipService.SetToolTip(dryRun, check.Explanation);
                dryRun.Click += (_, _) => UiSafe.Fire(RunAcmeDryRunAsync(agent), "AcmeDryRun");
                actions.Children.Add(dryRun);
            }
            else
            {
                actions.Children.Add(PageKit.Text(check.Explanation, 11, fg: PageKit.Muted));
            }
            body.Children.Add(actions);
            _acmeResults.Children.Add(PageKit.Card(body));
        }
    }

    private async Task RunAcmeDryRunAsync(AcmeAgentKind agent)
    {
        HostCardViewModel? host = Host;
        if (host is null) return;
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _acmeGen, ref _acmeCts);
        AcmeRenewalCheck check = AcmeRenewalCommands.BuildRenewalCheck(agent, null, host.Config.ElevationMode);
        if (!check.Supported || check.Command.Length == 0) return;
        bool confirmed = await PageKit.ConfirmScriptAsync(
            XamlRoot,
            "ACME renewal dry-run",
            "This contacts the ACME staging service and can write logs/locks. It never replaces a production certificate.",
            check.Command,
            "Run dry-run",
            risky: true);
        if (!confirmed) return;
        try
        {
            CommandExecutionResult result = await Quiet(host, check.Command, 300, ct);
            if (!IsCurrentDnsRequest(generation, _acmeGen, ct)) return;
            AcmeDryRunResult dryRun = AcmeDryRunParser.Parse(agent, result.CombinedOutput, result.ExitCode);
            SetStatus("ACME renewal",
                (dryRun.Success ? "Dry-run passed. " : "Dry-run failed. ") + dryRun.Summary,
                dryRun.Success ? InfoBarSeverity.Success : InfoBarSeverity.Error);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!IsCurrentDnsRequest(generation, _acmeGen, ct)) return;
            SetStatus("ACME renewal", "Dry-run failed: " + PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    // ---------------------------------------------------------------- DDNS

    private async Task RenderDdnsAsync()
    {
        if (_ddnsList is null) return;
        DdnsSettings settings = _ddnsStore.Load();
        _ddnsList.Children.Clear();
        if (_ddnsEndpoint is not null && _ddnsEndpoint.Text.Length == 0 && settings.WanIpEndpoint is { Length: > 0 })
            _ddnsEndpoint.Text = settings.WanIpEndpoint;
        if (settings.Watches.Count == 0)
        {
            _ddnsList.Children.Add(PageKit.Text("No DDNS watches yet. Add a hostname above; the WAN endpoint stays optional.", 11, fg: PageKit.Muted));
            return;
        }

        foreach (DdnsWatch watch in settings.Watches)
        {
            _ddnsResults.TryGetValue(watch.Id, out DdnsEvaluation? evaluation);
            var body = new StackPanel { Spacing = 3 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            (string label, Microsoft.UI.Xaml.Media.Brush color) = evaluation is null
                ? ("Not checked", PageKit.Muted)
                : DdnsStatus(evaluation.Health);
            head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
            head.Children.Add(PageKit.Text(watch.Hostname + $" ({watch.RecordType})", 13, true, wrap: false));
            body.Children.Add(head);
            if (evaluation is { } e)
            {
                body.Children.Add(PageKit.Text(e.Message, 11, fg: PageKit.Muted));
                if (e.Comparison.DnsAddresses.Count > 0)
                    body.Children.Add(PageKit.Text("DNS: " + string.Join(", ", e.Comparison.DnsAddresses), 11, fg: PageKit.Muted));
            }
            var remove = new Button { Content = "Remove" };
            remove.Click += (_, _) => UiSafe.Fire(RemoveDdnsWatchAsync(watch), "DdnsRemoveWatch");
            body.Children.Add(remove);
            _ddnsList.Children.Add(PageKit.Card(body));
        }
    }

    private async Task AddDdnsWatchAsync()
    {
        string hostname = (_ddnsHostname?.Text ?? "").Trim();
        if (hostname.Length == 0) { SetStatus("DDNS", "Enter a DDNS hostname first.", InfoBarSeverity.Warning); return; }
        try
        {
            hostname = DnsNames.ValidateDomain(hostname);
        }
        catch (ArgumentException ex)
        {
            SetStatus("DDNS", PageKit.Why(ex), InfoBarSeverity.Warning);
            return;
        }

        DdnsSettings settings = _ddnsStore.Load();
        if (settings.Watches.Any(w => string.Equals(w.Hostname, hostname, StringComparison.OrdinalIgnoreCase)))
        {
            SetStatus("DDNS", hostname + " is already watched.", InfoBarSeverity.Warning);
            return;
        }
        if (_ddnsEndpoint is { Text.Length: > 0 } endpoint)
        {
            string value = endpoint.Text.Trim();
            if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                SetStatus("DDNS", "The WAN IP endpoint must be an absolute HTTPS URL.", InfoBarSeverity.Warning);
                return;
            }
            settings.WanIpEndpoint = value;
        }
        settings.Watches.Add(new DdnsWatch
        {
            Host = Host?.Name ?? "",
            Hostname = hostname,
            RecordType = string.Equals(_ddnsType?.SelectedItem as string, "AAAA", StringComparison.Ordinal)
                ? DdnsRecordType.AAAA
                : DdnsRecordType.A
        });
        _ddnsStore.Save(settings);
        if (_ddnsHostname is not null) _ddnsHostname.Text = "";
        await RenderDdnsAsync();
        SetStatus("DDNS", $"Watching {hostname}. Add a WAN endpoint to compare addresses.", InfoBarSeverity.Success);
    }

    private async Task RemoveDdnsWatchAsync(DdnsWatch watch)
    {
        DdnsSettings settings = _ddnsStore.Load();
        settings.Watches.RemoveAll(w => w.Id == watch.Id);
        settings.States.Remove(watch.Id);
        _ddnsStore.Save(settings);
        _ddnsResults.Remove(watch.Id);
        await RenderDdnsAsync();
    }

    private async Task CheckDdnsAsync()
    {
        DdnsSettings settings = _ddnsStore.Load();
        if (settings.Watches.Count == 0) { SetStatus("DDNS", "Add a DDNS watch first.", InfoBarSeverity.Warning); return; }
        if (string.IsNullOrWhiteSpace(settings.WanIpEndpoint))
        {
            SetStatus("DDNS", "No WAN IP endpoint is configured, so the comparison stays unknown. Paste an HTTPS endpoint you trust.", InfoBarSeverity.Warning);
        }
        (int generation, CancellationToken ct) = BeginDnsRequest(ref _ddnsGen, ref _ddnsCts);
        try
        {
            using var dns = new DohDnsClient();
            using var monitor = new DdnsMonitor(dns);
            using SemaphoreSlim gate = new(3);
            await Task.WhenAll(settings.Watches.Select(async watch =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    DdnsEvaluation evaluation = await monitor.PollAsync(watch, settings.WanIpEndpoint, ct: ct);
                    if (!IsCurrentDnsRequest(generation, _ddnsGen, ct)) return;
                    lock (_ddnsResults) _ddnsResults[watch.Id] = evaluation;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                finally
                {
                    gate.Release();
                }
            }));
            if (!IsCurrentDnsRequest(generation, _ddnsGen, ct)) return;
            _ddnsStore.Update(latest =>
            {
                foreach (DdnsWatch watch in latest.Watches)
                    if (_ddnsResults.TryGetValue(watch.Id, out DdnsEvaluation? evaluation))
                        latest.States[watch.Id] = evaluation.State;
            });
            await RenderDdnsAsync();
            int mismatches = _ddnsResults.Values.Count(e => e.Health == DdnsHealth.Mismatch);
            SetStatus("DDNS", mismatches == 0 ? "DDNS checks completed." : $"{mismatches} hostname(s) do not match the WAN address.",
                mismatches == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (!IsCurrentDnsRequest(generation, _ddnsGen, ct)) return;
            SetStatus("DDNS", "DDNS check failed: " + PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    // ---------------------------------------------------------------- domain expiry

    private void BuildDomainExpiryPanel()
    {
        if (PosturePanel.Children.Count == 0) return;
        var shell = new StackPanel { Spacing = 8 };
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        head.Children.Add(PageKit.Text("Registration expiry", 11, true));
        var check = new Button { Content = "Check now" };
        check.Click += (_, _) => UiSafe.Fire(CheckDomainExpiryAsync(), "DomainExpiryCheck");
        head.Children.Add(check);
        shell.Children.Add(head);
        shell.Children.Add(PageKit.Text(
            "When a domain registration runs out is checked in the background, and Alerts warns you in time. An unclear answer never clears a warning.",
            11, fg: PageKit.Muted));
        _trackedDomainList = new StackPanel { Spacing = 6 };
        shell.Children.Add(_trackedDomainList);
        PosturePanel.Children.Add(PageKit.Card(shell));
        RenderTrackedDomains();
    }

    private void RenderTrackedDomains()
    {
        if (_trackedDomainList is null) return;
        DomainExpirySettings settings = _domainExpiryStore.Load();
        _domainSnapshots.Clear();
        foreach (DomainExpirySnapshot snapshot in settings.Snapshots)
            _domainSnapshots[DomainExpiryLogic.Normalize(snapshot.Domain)] = snapshot;

        _trackedDomainList.Children.Clear();
        if (settings.Domains.Count == 0)
        {
            _trackedDomainList.Children.Add(PageKit.Text("No registration watches yet. Run a posture audit and choose “Track expiry”.", 11, fg: PageKit.Muted));
            return;
        }

        foreach (TrackedDomain tracked in settings.Domains)
        {
            _domainSnapshots.TryGetValue(DomainExpiryLogic.Normalize(tracked.Domain), out DomainExpirySnapshot? snapshot);
            var body = new StackPanel { Spacing = 2 };
            var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            (string label, Microsoft.UI.Xaml.Media.Brush color) = DomainStatus(snapshot?.State);
            line.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
            line.Children.Add(PageKit.Text(tracked.Domain, 12, true, wrap: false));
            if (snapshot?.DaysLeft is { } days)
                line.Children.Add(PageKit.Text(days < 0 ? $"expired {-days}d ago" : $"{days}d left", 11, fg: color, wrap: false));
            body.Children.Add(line);
            if (snapshot is not null)
                body.Children.Add(PageKit.Text(
                    (snapshot.Registrar is { Length: > 0 } registrar ? registrar + " · " : "")
                    + snapshot.Message
                    + (snapshot.Statuses.Count > 0 ? " · " + string.Join(", ", snapshot.Statuses.Take(3)) : "")
                    + (snapshot.RetryAt is { } retry && retry > DateTimeOffset.UtcNow ? $" · retry after {retry.ToLocalTime():HH:mm}" : "")
                    + (snapshot.BootstrapError is { Length: > 0 } bootstrapError ? $" · RDAP bootstrap: {bootstrapError}" : ""),
                    11, fg: PageKit.Muted));
            var remove = new Button { Content = "Remove" };
            remove.Click += (_, _) => UiSafe.Fire(RemoveTrackedDomainAsync(tracked), "DomainExpiryRemove");
            body.Children.Add(remove);
            _trackedDomainList.Children.Add(PageKit.Card(body));
        }
    }

    private async Task TrackPostureDomainAsync()
    {
        string domain = (_postureDomain?.Text ?? "").Trim();
        if (domain.Length == 0) { SetStatus("Domain expiry", "Enter a domain first.", InfoBarSeverity.Warning); return; }
        try
        {
            domain = DnsNames.ValidateDomain(domain);
        }
        catch (ArgumentException ex)
        {
            SetStatus("Domain expiry", PageKit.Why(ex), InfoBarSeverity.Warning);
            return;
        }

        DomainExpirySettings settings = _domainExpiryStore.Load();
        if (!settings.Domains.Any(d => string.Equals(d.Domain, domain, StringComparison.OrdinalIgnoreCase)))
        {
            settings.Domains.Add(new TrackedDomain { Domain = domain, Source = "posture audit" });
            _domainExpiryStore.Save(settings);
        }
        RenderTrackedDomains();
        await CheckDomainExpiryAsync();
    }

    private async Task RemoveTrackedDomainAsync(TrackedDomain tracked)
    {
        DomainExpirySettings settings = _domainExpiryStore.Load();
        settings.Domains.RemoveAll(d => d.Id == tracked.Id);
        settings.Snapshots.RemoveAll(s => string.Equals(s.Domain, tracked.Domain, StringComparison.OrdinalIgnoreCase));
        _domainExpiryStore.Save(settings);
        App.Alerts.ClearExternal(tracked.Id);
        RenderTrackedDomains();
    }

    private async Task CheckDomainExpiryAsync()
    {
        int generation = ++_domainGen;
        await App.DomainExpiry.PollAsync();
        if (generation != _domainGen) return;
        RenderTrackedDomains();
        int alerting = _domainSnapshots.Values.Count(s => s.Alerting);
        SetStatus("Domain expiry", alerting == 0 ? "Registration checks completed." : $"{alerting} domain(s) need attention.",
            alerting == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
    }

    // ---------------------------------------------------------------- helpers

    private static (string Label, Microsoft.UI.Xaml.Media.Brush Color) ResolverStatus(DnsResolverStatus? status) => status switch
    {
        DnsResolverStatus.Healthy => ("Healthy", PageKit.Good),
        DnsResolverStatus.Degraded => ("Degraded", PageKit.Warn),
        DnsResolverStatus.Unreachable => ("Unreachable", PageKit.Bad),
        DnsResolverStatus.PermissionDenied => ("No permission", PageKit.Warn),
        DnsResolverStatus.Unsupported => ("Unsupported", PageKit.Muted),
        DnsResolverStatus.Unknown => ("Unknown", PageKit.Muted),
        _ => ("Unknown", PageKit.Muted)
    };

    private static (string Label, Microsoft.UI.Xaml.Media.Brush Color) AcmeStatus(AcmeHealth health) => health switch
    {
        AcmeHealth.Healthy => ("Healthy", PageKit.Good),
        AcmeHealth.Running => ("Running", PageKit.Good),
        AcmeHealth.Stale => ("Stale", PageKit.Warn),
        AcmeHealth.Failed => ("Failed", PageKit.Bad),
        AcmeHealth.Disabled => ("Disabled", PageKit.Muted),
        AcmeHealth.NeverRun => ("Never run", PageKit.Warn),
        _ => ("Unknown", PageKit.Muted)
    };

    private static (string Label, Microsoft.UI.Xaml.Media.Brush Color) DdnsStatus(DdnsHealth health) => health switch
    {
        DdnsHealth.Healthy => ("Same", PageKit.Good),
        DdnsHealth.Pending => ("Pending", PageKit.Muted),
        DdnsHealth.Mismatch => ("Mismatch", PageKit.Warn),
        DdnsHealth.Cgnat => ("Shared address (CGNAT)", PageKit.Warn),
        DdnsHealth.Private => ("Private", PageKit.Warn),
        DdnsHealth.Disabled => ("Disabled", PageKit.Muted),
        DdnsHealth.Error => ("Error", PageKit.Bad),
        _ => ("Unknown", PageKit.Muted)
    };

    private static (string Label, Microsoft.UI.Xaml.Media.Brush Color) DomainStatus(DomainExpiryState? state) => state switch
    {
        DomainExpiryState.Ok => ("OK", PageKit.Good),
        DomainExpiryState.Warning => ("Warning", PageKit.Warn),
        DomainExpiryState.Critical => ("Critical", PageKit.Bad),
        DomainExpiryState.Expired => ("Expired", PageKit.Bad),
        DomainExpiryState.Invalid => ("Registry hold", PageKit.Bad),
        _ => ("Unknown", PageKit.Muted)
    };

    private static string TargetKindText(DnsResolverTarget target) =>
        target.Source == DnsResolverSourceKind.Container
            ? $"{target.Runtime} container"
            : target.ServiceUnit ?? "host";

    private static string AgentName(AcmeAgentKind agent) => agent switch
    {
        AcmeAgentKind.Certbot => "certbot",
        AcmeAgentKind.AcmeSh => "acme.sh",
        AcmeAgentKind.Caddy => "Caddy",
        AcmeAgentKind.Traefik => "Traefik",
        _ => "unknown"
    };

    private static string Format(DateTimeOffset? value) =>
        value is { } v ? v.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "unknown";
}
