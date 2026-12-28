using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Security;
using OpsDesk.Core.Tunnels;

namespace OpsDesk.App.Views;

public sealed partial class KubernetesPage
{
    private void RenderNetworking(
        HostCardViewModel host,
        string ns,
        CommandExecutionResult core,
        CommandExecutionResult gatewayApi,
        CommandExecutionResult gatewayRoutes,
        CommandExecutionResult gatewayClasses,
        CommandExecutionResult certificates,
        CommandExecutionResult certificateRequests,
        CommandExecutionResult challenges)
    {
        NetworkingPanel.Children.Clear();
        NetworkingPanel.Children.Add(PageKit.Text(
            "Read-only network inventory. Monitor and certificate imports change OpsDesk only; wildcard and loopback targets are skipped.",
            11, fg: PageKit.Muted));

        K8sNetworkingCore coreParsed = K8sParser.ParseNetworkingCore(core.StdOut);
        if (!core.Success && coreParsed.Services.Count == 0 && coreParsed.Ingresses.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Card(PageKit.Text(
                "Could not read Services/Ingresses: " + TrimCommandOutput(core.CombinedOutput), 12, fg: PageKit.Bad)));
        }
        else
        {
            RenderServices(host, coreParsed.Services, coreParsed.Endpoints);
            RenderIngresses(host, coreParsed.Ingresses);
        }

        bool gatewayMissing = IsMissingResource(gatewayApi.CombinedOutput) || IsMissingResource(gatewayClasses.CombinedOutput);
        if (gatewayMissing)
        {
            AddNetworkingSection("Gateway API");
            NetworkingPanel.Children.Add(PageKit.Text("Gateway API CRDs are not installed on this cluster.", 12, fg: PageKit.Muted));
        }
        else if (!gatewayApi.Success || !gatewayClasses.Success)
        {
            AddNetworkingSection("Gateway API");
            NetworkingPanel.Children.Add(PageKit.Text(
                "Could not read Gateway API: " + TrimCommandOutput(gatewayApi.Success ? gatewayClasses.CombinedOutput : gatewayApi.CombinedOutput),
                12, fg: PageKit.Warn));
        }
        else
        {
            K8sGatewayApi parsed = K8sParser.ParseGatewayApi(gatewayApi.StdOut);
            RenderGatewayApi(host, parsed, K8sParser.ParseGatewayClasses(gatewayClasses.StdOut));
            RenderOtherGatewayRoutes(host, gatewayRoutes);
        }

        bool certMissing = IsMissingResource(certificates.CombinedOutput)
            || IsMissingResource(certificateRequests.CombinedOutput)
            || IsMissingResource(challenges.CombinedOutput);
        if (certMissing)
        {
            AddNetworkingSection("cert-manager");
            NetworkingPanel.Children.Add(PageKit.Text("cert-manager CRDs are not installed on this cluster.", 12, fg: PageKit.Muted));
        }
        else if (!certificates.Success || !certificateRequests.Success || !challenges.Success)
        {
            AddNetworkingSection("cert-manager");
            CommandExecutionResult failed = !certificates.Success ? certificates : !certificateRequests.Success ? certificateRequests : challenges;
            NetworkingPanel.Children.Add(PageKit.Text(
                "Could not read cert-manager: " + TrimCommandOutput(failed.CombinedOutput), 12, fg: PageKit.Warn));
        }
        else
        {
            RenderCertManager(host, new K8sCertManager(
                K8sParser.ParseCertificatesTable(certificates.StdOut),
                K8sParser.ParseCertificateRequestsTable(certificateRequests.StdOut),
                K8sParser.ParseAcmeChallengesTable(challenges.StdOut)));
        }
    }

    private void RenderServices(HostCardViewModel host, IReadOnlyList<K8sService> services, IReadOnlyList<K8sEndpoint> endpoints)
    {
        AddNetworkingSection("Services");
        if (services.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Text("No services in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        var endpointMap = endpoints.ToDictionary(e => $"{e.Ns}\0{e.Name}", StringComparer.Ordinal);
        foreach (K8sService service in services.Take(150))
        {
            var body = new StackPanel { Spacing = 4 };
            var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            title.Children.Add(PageKit.Text($"{service.Ns}/{service.Name}", 13, true, wrap: false));
            title.Children.Add(PageKit.Text(service.Type, 11, fg: PageKit.Muted, wrap: false));
            body.Children.Add(title);

            string addresses = service.ClusterIp.Length > 0 ? service.ClusterIp : "(no cluster IP)";
            if (service.ExternalIps.Count > 0) addresses += " · external " + string.Join(", ", service.ExternalIps);
            body.Children.Add(PageKit.Text(addresses, 12));
            if (service.Ports.Count > 0)
                body.Children.Add(PageKit.Text("Ports: " + string.Join(" · ", service.Ports.Select(ServicePortText)), 12, fg: PageKit.Muted));
            if (service.Selectors.Count > 0)
                body.Children.Add(PageKit.Text("Selector: " + string.Join(", ", service.Selectors), 11, fg: PageKit.Muted));

            if (endpointMap.TryGetValue($"{service.Ns}\0{service.Name}", out K8sEndpoint? endpoint))
            {
                string health = $"{endpoint.Ready.Count} ready";
                if (endpoint.NotReady.Count > 0) health += $" · {endpoint.NotReady.Count} not ready";
                body.Children.Add(PageKit.Text("Endpoints: " + health, 11, fg: endpoint.NotReady.Count > 0 ? PageKit.Warn : PageKit.Good));
            }

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "service", service.Ns, service.Name), "K8sDescribeService");
            actions.Children.Add(describe);
            K8sServicePort? firstPort = service.Ports.FirstOrDefault();
            if (firstPort is not null)
            {
                var forward = SmallAction("Port-forward");
                int remote = firstPort.Port;
                forward.Click += (_, _) => UiSafe.Fire(PortForwardServiceAsync(host, service, remote), "K8sForwardService");
                actions.Children.Add(forward);
            }
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderIngresses(HostCardViewModel host, IReadOnlyList<K8sIngress> ingresses)
    {
        AddNetworkingSection("Ingresses");
        if (ingresses.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Text("No Ingresses in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sIngress ingress in ingresses.Take(150))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{ingress.Ns}/{ingress.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text($"Class: {(ingress.Class.Length > 0 ? ingress.Class : "(default)")}", 11, fg: PageKit.Muted));
            foreach (K8sIngressHost hostEntry in ingress.Hosts)
            {
                string routes = string.Join(" · ", hostEntry.Paths.Select(p => $"{p.Path} -> {p.BackendService}:{p.BackendPort}"));
                body.Children.Add(PageKit.Text($"{hostEntry.Host}  {routes}", 12));
            }
            if (ingress.Tls.Count > 0)
                body.Children.Add(PageKit.Text("TLS: " + string.Join(" · ", ingress.Tls.Select(t => $"{t.SecretName} ({string.Join(", ", t.Hosts)})")), 11, fg: PageKit.Good));

            string[] hosts = ingress.Hosts.Select(h => h.Host).ToArray();
            int port = ingress.Tls.Count > 0 ? 443 : 80;
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "ingress", ingress.Ns, ingress.Name), "K8sDescribeIngress");
            actions.Children.Add(describe);
            var monitor = SmallAction("HTTP monitor");
            monitor.Click += (_, _) => ImportRouteMonitors(hosts, port);
            actions.Children.Add(monitor);
            var tls = SmallAction("Watch TLS");
            tls.Click += (_, _) => ImportRouteCertificates(hosts, 443);
            actions.Children.Add(tls);
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderGatewayApi(HostCardViewModel host, K8sGatewayApi api, IReadOnlyList<K8sGatewayClass> classes)
    {
        AddNetworkingSection("Gateway API");
        if (classes.Count > 0)
            NetworkingPanel.Children.Add(PageKit.Text("Controllers: " + string.Join(" · ", classes.Select(c => $"{c.Name} ({c.Controller})")), 11, fg: PageKit.Muted));
        if (api.Gateways.Count == 0 && api.HttpRoutes.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Text("No Gateways or HTTPRoutes in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sGateway gateway in api.Gateways.Take(100))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"Gateway {gateway.Ns}/{gateway.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{(gateway.Ready ? "Ready" : "Not ready")} · class {gateway.Class} · {(gateway.Addresses.Count > 0 ? string.Join(", ", gateway.Addresses) : "no address")}",
                11, fg: gateway.Ready ? PageKit.Good : PageKit.Warn));
            foreach (K8sGatewayListener listener in gateway.Listeners)
                body.Children.Add(PageKit.Text(
                    $"{listener.Name}: {listener.Hostname}:{listener.Port} {listener.Protocol} · {listener.Routes} route(s)", 12));
            string[] hosts = gateway.Listeners.Select(l => l.Hostname).Where(h => h.Length > 0).ToArray();
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "gateway", gateway.Ns, gateway.Name), "K8sDescribeGateway");
            actions.Children.Add(describe);
            if (hosts.Length > 0)
            {
                var monitor = SmallAction("HTTP monitor");
                monitor.Click += (_, _) => ImportRouteMonitors(hosts, 443);
                actions.Children.Add(monitor);
                var tls = SmallAction("Watch TLS");
                tls.Click += (_, _) => ImportRouteCertificates(hosts, 443);
                actions.Children.Add(tls);
            }
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
        foreach (K8sHttpRoute route in api.HttpRoutes.Take(150))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"HTTPRoute {route.Ns}/{route.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{(route.Ready ? "Accepted" : "Not accepted")} · {(route.Hostnames.Count > 0 ? string.Join(", ", route.Hostnames) : "no hostname")} · parents {string.Join(", ", route.ParentRefs)}",
                11, fg: route.Ready ? PageKit.Good : PageKit.Warn));
            foreach (K8sHttpRouteRule rule in route.Rules)
                body.Children.Add(PageKit.Text(
                    $"{rule.Path} -> {(rule.Backends.Count > 0 ? string.Join(", ", rule.Backends.Select(b => $"{b.Name}:{b.Port} ({b.Weight}%)")) : "(no backend)")}",
                    12));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "httproute", route.Ns, route.Name), "K8sDescribeHttpRoute");
            actions.Children.Add(describe);
            if (route.Hostnames.Count > 0)
            {
                var monitor = SmallAction("HTTP monitor");
                monitor.Click += (_, _) => ImportRouteMonitors(route.Hostnames, 443);
                actions.Children.Add(monitor);
            }
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderOtherGatewayRoutes(HostCardViewModel host, CommandExecutionResult result)
    {
        if (IsMissingResource(result.CombinedOutput)) return;
        AddNetworkingSection("Other gateway routes");
        if (!result.Success)
        {
            NetworkingPanel.Children.Add(PageKit.Text(
                "Could not read optional Gateway routes: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sGatewayRoute> routes = K8sParser.ParseGatewayRoutes(result.StdOut);
        if (routes.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Text("No GRPC/TLS/TCP/UDP routes in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sGatewayRoute route in routes.Take(200))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{route.Kind} {route.Ns}/{route.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{(route.Ready ? "Accepted" : "Not accepted")} · parents {string.Join(",", route.ParentRefs)} · {(route.Hostnames.Count > 0 ? string.Join(",", route.Hostnames) : "no hostname")}",
                11, fg: route.Ready ? PageKit.Good : PageKit.Warn));
            foreach (string rule in route.Rules) body.Children.Add(PageKit.Text(rule, 12));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, route.Kind.ToLowerInvariant(), route.Ns, route.Name), "K8sDescribeGatewayRoute");
            actions.Children.Add(describe);
            if (route.Hostnames.Count > 0)
            {
                var monitor = SmallAction("HTTP monitor");
                monitor.Click += (_, _) => ImportRouteMonitors(route.Hostnames, 443);
                actions.Children.Add(monitor);
            }
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderCertManager(HostCardViewModel host, K8sCertManager manager)
    {
        AddNetworkingSection("cert-manager");
        if (manager.Certificates.Count == 0 && manager.Requests.Count == 0 && manager.Challenges.Count == 0)
        {
            NetworkingPanel.Children.Add(PageKit.Text("No cert-manager resources in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sCertificate certificate in manager.Certificates.Take(150))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{certificate.Ns}/{certificate.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{(certificate.Ready ? "Ready" : "Not ready")} · issuer {certificate.Issuer} · secret {certificate.SecretName}",
                11, fg: certificate.Ready ? PageKit.Good : PageKit.Warn));
            if (certificate.NotAfter is { } expiry)
                body.Children.Add(PageKit.Text($"Expires {expiry.ToLocalTime():yyyy-MM-dd HH:mm}", 12));
            if (certificate.RenewalTime is { } renewal)
                body.Children.Add(PageKit.Text($"Renew after {renewal.ToLocalTime():yyyy-MM-dd HH:mm}", 11, fg: PageKit.Muted));
            K8sCertificateCondition? problem = certificate.Conditions.FirstOrDefault(c => c.Type == "Ready" && c.Status != "True");
            if (problem is not null)
                body.Children.Add(PageKit.Text($"{problem.Reason}: {problem.Message}", 11, fg: PageKit.Warn));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var describe = SmallAction("Describe");
            describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "certificate", certificate.Ns, certificate.Name), "K8sDescribeCertificate");
            actions.Children.Add(describe);
            body.Children.Add(HorizontalActions(actions));
            NetworkingPanel.Children.Add(PageKit.Card(body));
        }
        if (manager.Requests.Count > 0)
        {
            int notReady = manager.Requests.Count(r => !r.Ready);
            NetworkingPanel.Children.Add(PageKit.Text(
                $"CertificateRequests: {manager.Requests.Count} total · {notReady} not ready · {manager.Requests.Count(r => r.Issued)} issued", 12,
                fg: notReady > 0 ? PageKit.Warn : PageKit.Muted));
            foreach (K8sCertificateRequest request in manager.Requests.Where(r => !r.Ready).Take(50))
            {
                var body = new StackPanel { Spacing = 3 };
                body.Children.Add(PageKit.Text($"CertificateRequest {request.Ns}/{request.Name}", 12, true, wrap: false));
                body.Children.Add(PageKit.Text($"Not ready · issuer {request.Issuer}", 11, fg: PageKit.Warn));
                K8sCertificateCondition? problem = request.Conditions.FirstOrDefault(c => c.Type == "Ready" && c.Status != "True");
                if (problem is not null) body.Children.Add(PageKit.Text($"{problem.Reason}: {problem.Message}", 11, fg: PageKit.Muted));
                var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                var describe = SmallAction("Describe");
                describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "certificaterequest", request.Ns, request.Name), "K8sDescribeCertificateRequest");
                actions.Children.Add(describe);
                body.Children.Add(HorizontalActions(actions));
                NetworkingPanel.Children.Add(PageKit.Card(body));
            }
        }
        if (manager.Challenges.Count > 0)
        {
            int processing = manager.Challenges.Count(c => c.Processing);
            NetworkingPanel.Children.Add(PageKit.Text(
                $"ACME challenges: {manager.Challenges.Count} total · {processing} processing · {manager.Challenges.Count(c => c.Presented)} presented", 12,
                fg: processing > 0 ? PageKit.Warn : PageKit.Muted));
            foreach (K8sAcmeChallenge challenge in manager.Challenges.Where(c => c.Processing || !c.Ready).Take(50))
            {
                var body = new StackPanel { Spacing = 3 };
                body.Children.Add(PageKit.Text($"Challenge {challenge.Ns}/{challenge.Name}", 12, true, wrap: false));
                body.Children.Add(PageKit.Text(
                    $"{challenge.DnsName} · {challenge.State} · issuer {challenge.Issuer} · presented {challenge.Presented} · processing {challenge.Processing}",
                    11, fg: challenge.Ready ? PageKit.Good : PageKit.Warn));
                var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                var describe = SmallAction("Describe");
                describe.Click += (_, _) => UiSafe.Fire(DescribeResourceAsync(host, "challenge", challenge.Ns, challenge.Name), "K8sDescribeChallenge");
                actions.Children.Add(describe);
                body.Children.Add(HorizontalActions(actions));
                NetworkingPanel.Children.Add(PageKit.Card(body));
            }
        }
    }

    private async Task DescribeResourceAsync(HostCardViewModel host, string kind, string ns, string name)
    {
        string raw = Kubectl.Describe(kind, ns, name);
        await ShowQuietOutputAsync($"{kind} {ns}/{name}", host, raw, 45);
    }

    private async Task PortForwardServiceAsync(HostCardViewModel host, K8sService service, int remotePort)
    {
        if (service.Ports.Count == 0) { ShowStatus("This service has no ports.", InfoBarSeverity.Warning); return; }
        int localPort = remotePort;
        string raw = Kubectl.PortForward("service", service.Ns, service.Name, localPort, remotePort);
        string elevated = Kubectl.PortForward("service", service.Ns, service.Name, localPort, remotePort, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Port-forward {service.Ns}/{service.Name}?",
                $"Forwards 127.0.0.1:{localPort} via SSH to service {service.Name} port {remotePort}, then opens the browser.",
                elevated, "Forward & open", false))
            return;
        var tunnel = new TunnelConfig
        {
            Name = $"k8s-{service.Name}-{localPort}",
            HostId = host.Id,
            Direction = TunnelDirection.Local,
            BindAddress = "127.0.0.1",
            LocalPort = localPort,
            RemoteHost = "127.0.0.1",
            RemotePort = remotePort,
            AutoReconnect = true,
            LaunchUrlScheme = remotePort is 443 or 8443 ? "https" : "http",
            LaunchPath = "/"
        };
        TunnelRuntimeState state;
        try { state = await App.Tunnels.StartAsync(tunnel, host.Config); }
        catch (Exception ex) { ShowStatus("Tunnel failed: " + PageKit.Why(ex), InfoBarSeverity.Error); return; }
        if (state.Status != TunnelStatus.Active || state.BoundPort <= 0)
        {
            ShowStatus("Tunnel failed: " + (state.LastError ?? "unknown error"), InfoBarSeverity.Error);
            return;
        }
        string? url = SshTunnelManager.BuildBrowserUrl(tunnel, state.BoundPort);
        if (!string.IsNullOrEmpty(url)) SafeLauncher.TryOpenBrowser(url, out _);
        var stream = new StreamViewerDialog($"Port-forward {service.Name} (:{state.BoundPort})", host, raw, isJob: false) { XamlRoot = XamlRoot };
        await stream.ShowAsync();
    }

    private void ImportRouteMonitors(IEnumerable<string> hosts, int port)
    {
        int added = KubernetesRouteImporter.AddHttpMonitors(hosts, port);
        ShowStatus(added > 0 ? $"Added {added} HTTP monitor(s)." : "No new monitor targets (wildcards/internal targets are skipped).", InfoBarSeverity.Success);
    }

    private void ImportRouteCertificates(IEnumerable<string> hosts, int port)
    {
        int added = KubernetesRouteImporter.AddCertificateTargets(hosts, port);
        ShowStatus(added > 0 ? $"Added {added} certificate target(s) and hourly expiry monitor(s)." : "No new certificate targets (wildcards/internal targets are skipped).", InfoBarSeverity.Success);
    }

    private void AddNetworkingSection(string title) =>
        NetworkingPanel.Children.Add(PageKit.Text(title, 11, true, PageKit.Muted, wrap: false));

    private static Button SmallAction(string text) =>
        new() { Content = text, Padding = new Thickness(8, 2, 8, 2), FontSize = 11 };

    private static UIElement HorizontalActions(StackPanel actions) => new ScrollViewer
    {
        Content = actions,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollMode = ScrollMode.Auto,
        VerticalScrollMode = ScrollMode.Disabled,
        VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
    };

    private static string ServicePortText(K8sServicePort port)
    {
        string text = $"{port.Port}/{port.Protocol}";
        if (port.TargetPort.Length > 0 && port.TargetPort != port.Port.ToString(System.Globalization.CultureInfo.InvariantCulture))
            text += $" -> {port.TargetPort}";
        if (port.NodePort > 0) text += $" (node {port.NodePort})";
        if (port.Name.Length > 0) text += $" {port.Name}";
        return text;
    }

    private static bool IsMissingResource(string output) =>
        output.Contains("doesn't have a resource type", StringComparison.OrdinalIgnoreCase)
        || output.Contains("no matches for kind", StringComparison.OrdinalIgnoreCase)
        || output.Contains("unable to recognize", StringComparison.OrdinalIgnoreCase)
        || output.Contains("no kind is registered", StringComparison.OrdinalIgnoreCase)
        || output.Contains("resource type not found", StringComparison.OrdinalIgnoreCase);

    private static string TrimCommandOutput(string output, int max = 500)
    {
        string text = (output ?? "").Trim();
        return text.Length <= max ? text : text[..max] + "...";
    }
}
