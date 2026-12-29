using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using OpsDesk.Core.Tunnels;

namespace OpsDesk.App.Views;

public sealed partial class KubernetesPage : Page
{
    private static Guid? _lastHost;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(30) };
    private bool _filling;
    private bool _refreshing;
    private int _gen;
    private bool _controlsBuilt;

    private ComboBox _workKindCombo = null!;
    private TextBox _workNameBox = null!;
    private NumberBox _replicasBox = null!;
    private TextBox _cronBox = null!;
    private TextBox _jobBox = null!;
    private ComboBox _pfKindCombo = null!;
    private TextBox _pfNameBox = null!;
    private NumberBox _pfLocalBox = null!;
    private NumberBox _pfRemoteBox = null!;

    public KubernetesPage()
    {
        InitializeComponent();
        Results.Progress = Busy;
        _timer.Tick += (_, _) => UiSafe.Fire(RefreshAsync(silent: true), "KubernetesTimer");
        Loaded += (_, _) =>
        {
            _filling = true;
            PageKit.FillHostPicker(HostCombo);
            if (!HostNav.Select(HostCombo, _navHostId)) PreferK8sHost();
            _filling = false;
            FillNamespaces();
            BuildStaticControls();
            PageKit.PopulateContextNav(ContextNavHost, "k8s", XamlRoot, Host?.Id);
            _timer.Start();
            UiSafe.Fire(RefreshAsync(), "KubernetesLoaded");
        };
        Unloaded += (_, _) => _timer.Stop();
    }

    private Guid? _navHostId;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
        if (_navHostId is { } id) _lastHost = id;
    }

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void PreferK8sHost()
    {
        for (int i = 0; i < HostCombo.Items.Count; i++)
        {
            if (HostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } &&
                (h.Id == _lastHost || (_lastHost is null && (h.Name.Contains("k8s", StringComparison.OrdinalIgnoreCase) || h.Name.Contains("k3s", StringComparison.OrdinalIgnoreCase) || h.Name.Contains("kube", StringComparison.OrdinalIgnoreCase)))))
            {
                HostCombo.SelectedIndex = i;
                return;
            }
        }
        if (_lastHost is null && HostCombo.Items.Count > 0) HostCombo.SelectedIndex = 0;
    }

    private void FillNamespaces()
    {
        NamespaceCombo.Items.Clear();
        foreach (string ns in new[] { "all", "default", "kube-system", "kube-public", "kube-node-lease" })
            NamespaceCombo.Items.Add(new ComboBoxItem { Content = ns });
        NamespaceCombo.SelectedIndex = 0;
    }

    private string SelectedNamespace()
    {
        string ns = (NamespaceCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? NamespaceCombo.Text.Trim();
        if (string.IsNullOrWhiteSpace(ns)) ns = "all";
        return ns;
    }

    private void OnHostChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _lastHost = Host?.Id;
        PageKit.PopulateContextNav(ContextNavHost, "k8s", XamlRoot, Host?.Id);
        UiSafe.Fire(RefreshAsync(), nameof(OnHostChanged));
    }

    private void OnNamespaceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        UiSafe.Fire(RefreshAsync(), nameof(OnNamespaceChanged));
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(force: true), nameof(OnRefreshClick));

    private Task<CommandExecutionResult> Quiet(HostCardViewModel host, string command, int seconds = 45, CancellationToken ct = default) =>
        App.Ssh.ExecuteCommandAsync(host.Config.Clone(), RemoteActionCommands.Elevate(command, host.Config.ElevationMode), TimeSpan.FromSeconds(seconds), ct);

    private void ShowStatus(string message, InfoBarSeverity severity)
    {
        StatusBar.Title = severity == InfoBarSeverity.Error ? "Kubernetes error" : "Kubernetes";
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private void OnTabChanged(object? sender, EventArgs e)
    {
        if (_filling || !IsLoaded) return;
        UiSafe.Fire(RefreshAsync(), nameof(OnTabChanged));
    }

    private async Task RefreshAsync(bool silent = false, bool force = false)
    {
        if (Host is not { } host) return;
        if (_refreshing && silent) return;
        if (!force && host.OfflineReason is { } offline)
        {
            Results.ShowProblem(host.Name, offline, () => RefreshAsync(force: true));
            return;
        }
        int gen = ++_gen;
        _refreshing = true;
        string ns;
        try { ns = Kubectl.ValidateNamespace(SelectedNamespace()); }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); _refreshing = false; return; }
        if (!silent) Busy.Visibility = Visibility.Visible;
        Results.ShowReading(host, () => RefreshAsync(force: true));
        try
        {
            SubText.Text = $"{host.Name} · {(ns is "all" or "" ? "all namespaces" : "namespace " + ns)}";
            int tab = PageTabs.SelectedIndex;
            var tasks = new List<Task<CommandExecutionResult>>();
            Task<CommandExecutionResult>? version = null;
            Task<CommandExecutionResult>? nodes = null;
            Task<CommandExecutionResult>? pods = null;
            Task<CommandExecutionResult>? events = null;
            Task<CommandExecutionResult>? top = null;
            Task<CommandExecutionResult>? netCore = null;
            Task<CommandExecutionResult>? gatewayApi = null;
            Task<CommandExecutionResult>? gatewayRoutes = null;
            Task<CommandExecutionResult>? gatewayClasses = null;
            Task<CommandExecutionResult>? certificates = null;
            Task<CommandExecutionResult>? certificateRequests = null;
            Task<CommandExecutionResult>? challenges = null;
            Task<CommandExecutionResult>? persistentVolumes = null;
            Task<CommandExecutionResult>? persistentVolumeClaims = null;
            Task<CommandExecutionResult>? storageClasses = null;
            Task<CommandExecutionResult>? helmReleases = null;
            Task<CommandExecutionResult>? etcdSnapshots = null;
            Task<CommandExecutionResult>? configMaps = null;
            Task<CommandExecutionResult>? secretsMetadata = null;
            Task<CommandExecutionResult>? roles = null;
            Task<CommandExecutionResult>? clusterRoles = null;
            Task<CommandExecutionResult>? roleBindings = null;
            Task<CommandExecutionResult>? clusterRoleBindings = null;
            Task<CommandExecutionResult>? podResources = null;
            Task<CommandExecutionResult>? topPods = null;
            Task<CommandExecutionResult>? kubeadmCerts = null;
            Task<CommandExecutionResult>? k3sCerts = null;
            Task<CommandExecutionResult>? fluxKustomizations = null;
            Task<CommandExecutionResult>? fluxHelmReleases = null;
            Task<CommandExecutionResult>? argoApplications = null;

            if (tab == 0)
            {
                version = Quiet(host, Kubectl.Version(host.Config.ElevationMode), 30);
                nodes = Quiet(host, Kubectl.Nodes(host.Config.ElevationMode), 30);
                events = Quiet(host, Kubectl.Events(ns, host.Config.ElevationMode), 30);
                top = Quiet(host, Kubectl.TopNodes(host.Config.ElevationMode), 60);
                tasks.AddRange(new[] { version!, nodes!, events!, top! });
            }
            else if (tab == 1)
            {
                pods = Quiet(host, Kubectl.Pods(ns, elevation: host.Config.ElevationMode), 60);
                events = Quiet(host, Kubectl.Events(ns, host.Config.ElevationMode), 30);
                tasks.AddRange(new[] { pods!, events! });
            }
            else if (tab == 2)
            {
                netCore = Quiet(host, Kubectl.NetworkingCore(ns, host.Config.ElevationMode), 45);
                gatewayApi = Quiet(host, Kubectl.GatewayApi(ns, host.Config.ElevationMode), 45);
                gatewayRoutes = Quiet(host, Kubectl.GatewayRoutes(ns, host.Config.ElevationMode), 45);
                gatewayClasses = Quiet(host, Kubectl.GatewayClasses(host.Config.ElevationMode), 30);
                certificates = Quiet(host, Kubectl.Certificates(ns, host.Config.ElevationMode), 45);
                certificateRequests = Quiet(host, Kubectl.CertificateRequests(ns, host.Config.ElevationMode), 45);
                challenges = Quiet(host, Kubectl.AcmeChallenges(ns, host.Config.ElevationMode), 45);
                tasks.AddRange(new[] { netCore!, gatewayApi!, gatewayRoutes!, gatewayClasses!, certificates!, certificateRequests!, challenges! });
            }
            else if (tab == 3)
            {
                persistentVolumes = Quiet(host, Kubectl.PersistentVolumes(host.Config.ElevationMode), 45);
                persistentVolumeClaims = Quiet(host, Kubectl.PersistentVolumeClaims(ns, host.Config.ElevationMode), 45);
                storageClasses = Quiet(host, Kubectl.StorageClasses(host.Config.ElevationMode), 30);
                helmReleases = Quiet(host, Kubectl.Releases(host.Config.ElevationMode), 45);
                etcdSnapshots = Quiet(host, Kubectl.EtcdSnapshots(host.Config.ElevationMode), 45);
                tasks.AddRange(new[] { persistentVolumes!, persistentVolumeClaims!, storageClasses!, helmReleases!, etcdSnapshots! });
            }
            else if (tab == 4)
            {
                configMaps = Quiet(host, Kubectl.ConfigMaps(ns, host.Config.ElevationMode), 45);
                secretsMetadata = Quiet(host, Kubectl.SecretsMetadata(ns, host.Config.ElevationMode), 45);
                roles = Quiet(host, Kubectl.Roles(ns, host.Config.ElevationMode), 45);
                clusterRoles = Quiet(host, Kubectl.ClusterRoles(host.Config.ElevationMode), 45);
                roleBindings = Quiet(host, Kubectl.RoleBindings(ns, host.Config.ElevationMode), 45);
                clusterRoleBindings = Quiet(host, Kubectl.ClusterRoleBindings(host.Config.ElevationMode), 45);
                podResources = Quiet(host, Kubectl.PodResourceSpecs(ns, host.Config.ElevationMode), 60);
                topPods = Quiet(host, Kubectl.TopPods(ns, host.Config.ElevationMode), 60);
                kubeadmCerts = Quiet(host, Kubectl.KubeadmCertificateExpirations(host.Config.ElevationMode), 45);
                k3sCerts = Quiet(host, Kubectl.K3sCertificateExpirations(host.Config.ElevationMode), 45);
                fluxKustomizations = Quiet(host, Kubectl.FluxKustomizations(ns, host.Config.ElevationMode), 45);
                fluxHelmReleases = Quiet(host, Kubectl.FluxHelmReleases(ns, host.Config.ElevationMode), 45);
                argoApplications = Quiet(host, Kubectl.ArgoCDApplications(ns, host.Config.ElevationMode), 45);
                tasks.AddRange(new[]
                {
                    configMaps!, secretsMetadata!, roles!, clusterRoles!, roleBindings!, clusterRoleBindings!,
                    podResources!, topPods!, kubeadmCerts!, k3sCerts!, fluxKustomizations!, fluxHelmReleases!, argoApplications!
                });
            }

            CommandExecutionResult[] answers = await Task.WhenAll(tasks);
            if (gen != _gen) return;
            if (answers.Length > 0 && answers.All(answer => answer.NotReached))
            {
                Results.ShowProblem(host.Name, answers[0].StdErr, () => RefreshAsync(force: true));
                return;
            }
            // Without this an unreachable cluster would look like one without any warnings.
            // The other tabs say per part what could not be read, because a user may see some kinds and not others.
            CommandExecutionResult main = await (tab switch { 0 => nodes!, 1 => pods!, 2 => netCore!, 3 => persistentVolumeClaims!, _ => configMaps! });
            if (tab <= 1 ? !main.Success : answers.All(answer => !answer.Success || answer.CombinedOutput.Contains("not installed", StringComparison.Ordinal)))
            {
                Results.ShowProblem(host.Name, WhyNoCluster(main.CombinedOutput), () => RefreshAsync(force: true));
                return;
            }
            Results.ShowResults();
            if (tab == 0)
            {
                RenderCluster(await version!, await top!);
                RenderNodes(host, K8sParser.ParseNodes((await nodes!).StdOut));
                RenderEvents(K8sParser.ParseEvents((await events!).StdOut));
            }
            else if (tab == 1)
            {
                RenderPods(host, K8sParser.ParsePods((await pods!).StdOut));
                RenderEvents(K8sParser.ParseEvents((await events!).StdOut));
            }
            else if (tab == 2)
            {
                RenderNetworking(host, ns, await netCore!, await gatewayApi!, await gatewayRoutes!, await gatewayClasses!, await certificates!, await certificateRequests!, await challenges!);
            }
            else if (tab == 3)
            {
                RenderStorage(host, ns, await persistentVolumes!, await persistentVolumeClaims!, await storageClasses!, await helmReleases!, await etcdSnapshots!);
            }
            else if (tab == 4)
            {
                RenderConfig(host, ns,
                    await configMaps!, await secretsMetadata!, await roles!, await clusterRoles!, await roleBindings!, await clusterRoleBindings!,
                    await podResources!, await topPods!, await kubeadmCerts!, await k3sCerts!,
                    await fluxKustomizations!, await fluxHelmReleases!, await argoApplications!);
            }
        }
        catch (Exception ex)
        {
            if (gen == _gen) Results.ShowProblem(host.Name, PageKit.Why(ex), () => RefreshAsync(force: true));
        }
        finally
        {
            if (gen == _gen)
            {
                Busy.Visibility = Visibility.Collapsed;
                _refreshing = false;
            }
        }
    }

    private static string WhyNoCluster(string output)
    {
        if (output.Contains("no kubectl found", StringComparison.Ordinal)) return "There is no Kubernetes on this server: kubectl, k3s and microk8s are not installed.";
        string first = output.Split('\n').Select(line => line.Trim()).LastOrDefault(line => line.Length > 0) ?? "";
        return "Its Kubernetes cluster did not answer" + (first.Length > 0 ? ": " + first[..Math.Min(300, first.Length)] : ".");
    }

    private void RenderCluster(CommandExecutionResult version, CommandExecutionResult top)
    {
        ClusterPanel.Children.Clear();
        string ver = string.Join('\n', version.CombinedOutput.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Take(3));
        if (ver.Length == 0) ver = "kubectl did not report a version (is it installed on this host?).";
        ClusterPanel.Children.Add(PageKit.Text(ver, 12, true, wrap: false));
        string topText = top.StdOut.Trim();
        ClusterPanel.Children.Add(PageKit.Text(topText.Length > 0 ? topText : "kubectl top unavailable (metrics-server may be missing).", 11, fg: PageKit.Muted, wrap: false));
    }

    private void RenderNodes(HostCardViewModel host, IReadOnlyList<K8sNode> nodes)
    {
        NodesPanel.Children.Clear();
        if (nodes.Count == 0)
        {
            NodesPanel.Children.Add(PageKit.Text("No nodes reported.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sNode n in nodes)
        {
            var grid = new Grid { ColumnSpacing = 12 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 120 });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            title.Children.Add(PageKit.Text(n.Ready ? "●" : "○", 12, fg: !n.Ready ? PageKit.Bad : n.Cordoned ? PageKit.Warn : PageKit.Good));
            TextBlock name = PageKit.Text(n.Name, 12, true, wrap: false);
            name.TextTrimming = TextTrimming.CharacterEllipsis;
            title.Children.Add(name);
            if (!n.Ready) title.Children.Add(PageKit.Text("Not ready", 12, true, PageKit.Bad, wrap: false));
            if (n.Cordoned) title.Children.Add(PageKit.Text("Cordoned: gets no new pods", 12, true, PageKit.Warn, wrap: false));
            string detail = n.Roles.Length > 0 ? n.Roles : "worker";
            detail += $" · {n.KubeletVersion}";
            if (n.CpuPressure) detail += " · too many processes";
            if (n.MemoryPressure) detail += " · low on memory";
            title.Children.Add(PageKit.Text(detail, 11, fg: (n.CpuPressure || n.MemoryPressure) ? PageKit.Warn : PageKit.Muted, wrap: true));
            grid.Children.Add(title);
            var uncordon = new Button { Content = "Uncordon", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            uncordon.Click += (_, _) => UiSafe.Fire(UncordonAsync(host, n), "K8sUncordon");
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            var cordon = new Button { Content = "Cordon", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            cordon.Click += (_, _) => UiSafe.Fire(CordonAsync(host, n), "K8sCordon");
            var drain = new Button { Content = "Drain", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            drain.Click += (_, _) => UiSafe.Fire(DrainAsync(host, n), "K8sDrain");
            actions.Children.Add(n.Cordoned ? uncordon : cordon);
            actions.Children.Add(drain);
            Grid.SetColumn(actions, 2);
            grid.Children.Add(actions);
            NodesPanel.Children.Add(grid);
        }
    }

    private void RenderPods(HostCardViewModel host, IReadOnlyList<K8sPod> pods)
    {
        PodsPanel.Children.Clear();
        if (pods.Count == 0)
        {
            PodsPanel.Children.Add(PageKit.Text("No pods in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sPod p in pods.Take(200))
        {
            var grid = new Grid { ColumnSpacing = 12 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 140 });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            title.Children.Add(PageKit.Text(p.Unhealthy ? "●" : "○", 12, fg: p.Unhealthy ? PageKit.Bad : PageKit.Good));
            TextBlock name = PageKit.Text($"{p.Ns}/{p.Name}", 12, true, wrap: false);
            name.TextTrimming = TextTrimming.CharacterEllipsis;
            ToolTipService.SetToolTip(name, $"{p.Ns}/{p.Name}");
            title.Children.Add(name);
            string detail = p.Phase;
            if (p.Reason.Length > 0) detail += $" · {p.Reason}";
            if (p.Restarts > 0) detail += $" · restarts: {p.Restarts}";
            title.Children.Add(PageKit.Text(detail, 11, fg: p.Unhealthy ? PageKit.Warn : PageKit.Muted, wrap: true));
            grid.Children.Add(title);
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            K8sPod pod = p;
            void Add(string label, string tip, Func<Task> run)
            {
                var b = new Button { Content = label, Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                ToolTipService.SetToolTip(b, tip);
                b.Click += (_, _) => UiSafe.Fire(run(), "K8sPod");
                actions.Children.Add(b);
            }
            Add("Logs", $"Show last log lines for {p.Name}", () => PodLogsDialogAsync(host, pod, follow: false));
            Add("Live", $"Follow live logs for {p.Name}", () => PodLogsDialogAsync(host, pod, follow: true));
            Add("Shell", $"Open kubectl exec shell for {p.Name} in the embedded terminal", () => PodShellAsync(host, pod));
            Add("Describe", $"Describe {p.Name} (includes Warning events)", () => PodDescribeAsync(host, pod));
            Add("Delete", $"Delete stuck pod {p.Name}", () => DeletePodAsync(host, pod));
            Grid.SetColumn(actions, 1);
            grid.Children.Add(actions);
            var scroller = new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = grid };
            PodsPanel.Children.Add(scroller);
        }
        if (pods.Count > 200) PodsPanel.Children.Add(PageKit.Text($"+ {pods.Count - 200} more pods (narrow the namespace).", 11, fg: PageKit.Muted));
    }

    private void RenderEvents(IReadOnlyList<K8sEvent> events)
    {
        EventsPanel.Children.Clear();
        if (events.Count == 0)
        {
            EventsPanel.Children.Add(PageKit.Text("No warning events.", 12, fg: PageKit.Good));
            return;
        }
        foreach (K8sEvent e in events.Take(20))
        {
            var row = new StackPanel { Spacing = 2 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            head.Children.Add(PageKit.Text("▲", 11, fg: PageKit.Warn));
            TextBlock title = PageKit.Text($"{e.Kind} {(e.Namespace.Length > 0 ? e.Namespace + "/" : "")}{e.Name}: {e.Reason}", 12, true, wrap: false);
            title.TextTrimming = TextTrimming.CharacterEllipsis;
            head.Children.Add(title);
            string often = e.Count > 1 ? $"{e.Count} times" : "";
            string last = e.LastSeen is { } seen ? "last " + PageKit.Duration((long)(DateTimeOffset.UtcNow - seen).TotalSeconds) + " ago" : "";
            head.Children.Add(PageKit.Text(string.Join(" · ", new[] { often, last }.Where(part => part.Length > 0)), 11, fg: PageKit.Muted, wrap: false));
            row.Children.Add(head);
            if (e.Message.Length > 0) row.Children.Add(PageKit.Text(e.Message, 11, fg: PageKit.Muted, wrap: true));
            EventsPanel.Children.Add(row);
        }
    }

    private string PodNamespace(K8sPod pod, out bool usable)
    {
        usable = true;
        if (!string.IsNullOrEmpty(pod.Ns)) return pod.Ns;
        string selected;
        try { selected = Kubectl.ValidateNamespace(SelectedNamespace()); }
        catch { usable = false; return "default"; }
        if (selected == "all") { usable = false; return "default"; }
        return selected;
    }

    private async Task PodLogsDialogAsync(HostCardViewModel host, K8sPod pod, bool follow)
    {
        string ns = PodNamespace(pod, out bool usable);
        if (!usable) { ShowStatus("Pod namespace is unknown — narrow the namespace filter first.", InfoBarSeverity.Warning); return; }
        var containerBox = new ComboBox { Header = "Container (blank = default)", IsEditable = true, HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (string c in pod.Containers) containerBox.Items.Add(new ComboBoxItem { Content = c });
        if (pod.Containers.Count > 0) containerBox.SelectedIndex = 0;
        var previousBox = new CheckBox { Content = "Show previous container (--previous crash log)" };
        var panel = new StackPanel { Spacing = 8, MinWidth = 380 };
        panel.Children.Add(containerBox);
        panel.Children.Add(previousBox);
        var dlg = new ContentDialog
        {
            Title = $"Logs — {pod.Name}",
            Content = panel,
            PrimaryButtonText = follow ? "Follow live" : "Show",
            CloseButtonText = "Cancel",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string container = (containerBox.SelectedItem as ComboBoxItem)?.Content?.ToString()?.Trim() ?? containerBox.Text.Trim();
        if (container.Length == 0) containerBox.Text = string.Empty;
        string rawCmd;
        try { rawCmd = Kubectl.PodLogs(ns, pod.Name, string.IsNullOrEmpty(container) ? null : container, previousBox.IsChecked == true, 200, follow, host.Config.ElevationMode); }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        if (follow)
        {
            var stream = new StreamViewerDialog($"Logs — {pod.Name} (live)", host, rawCmd, isJob: false) { XamlRoot = XamlRoot };
            await stream.ShowAsync();
        }
        else
        {
            await ShowOutputAsync($"Logs — {pod.Name}", ct => Quiet(host, rawCmd, 60, ct));
        }
    }

    private async Task PodDescribeAsync(HostCardViewModel host, K8sPod pod)
    {
        string ns = PodNamespace(pod, out bool usable);
        if (!usable) { ShowStatus("Pod namespace is unknown — narrow the namespace filter first.", InfoBarSeverity.Warning); return; }
        string rawCmd;
        try { rawCmd = Kubectl.Describe("pod", ns, pod.Name, host.Config.ElevationMode); }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        await ShowQuietOutputAsync($"Describe — {pod.Name}", host, rawCmd, 60);
    }

    private async Task DeletePodAsync(HostCardViewModel host, K8sPod pod)
    {
        string ns = PodNamespace(pod, out bool usable);
        if (!usable) { ShowStatus("Pod namespace is unknown — narrow the namespace filter first.", InfoBarSeverity.Warning); return; }
        string rawCmd, cmd;
        try
        {
            rawCmd = Kubectl.DeletePod(ns, pod.Name);
            cmd = Kubectl.DeletePod(ns, pod.Name, host.Config.ElevationMode);
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Delete pod — {pod.Name}?",
            $"Deletes pod {pod.Ns}/{pod.Name} on {host.Name}. A controller will recreate it if one manages it.", cmd, "Delete pod", true)) return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: delete pod {pod.Ns}/{pod.Name}");
        await ShowQuietOutputAsync($"Delete — {pod.Name}", host, rawCmd, 60);
        await RefreshAsync();
    }

    private async Task PodShellAsync(HostCardViewModel host, K8sPod pod)
    {
        string ns = PodNamespace(pod, out bool usable);
        if (!usable) { ShowStatus("Pod namespace is unknown — narrow the namespace filter first.", InfoBarSeverity.Warning); return; }
        string shellCmd;
        try { shellCmd = Kubectl.ExecPod(ns, pod.Name, host.Config.ElevationMode); }
        catch (NotSupportedException)
        {
            ShowStatus("Pod shells need passwordless sudo (or run as root): stdin belongs to the terminal, so sudo password prompts are unsupported here.", InfoBarSeverity.Warning);
            return;
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        App.MainWindowInstance?.NavigateToTerminal(host.Id);
        bool sent = false;
        for (int i = 0; i < 20 && !sent; i++)
        {
            await Task.Delay(500);
            sent = TerminalPage.TrySendToHost(host.Id, shellCmd + "\n");
        }
        if (!sent) ShowStatus("Opened the terminal but the session was not ready — paste the exec command manually (see Activity log).", InfoBarSeverity.Warning);
        else AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: opened pod shell for {pod.Ns}/{pod.Name}");
    }

    private async Task CordonAsync(HostCardViewModel host, K8sNode node)
    {
        string rawCmd, cmd;
        try
        {
            rawCmd = Kubectl.Cordon(node.Name);
            cmd = Kubectl.Cordon(node.Name, host.Config.ElevationMode);
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        await NodePowerActionAsync(host, node, "Cordon", $"Marks {node.Name} unschedulable (existing pods keep running).", rawCmd, cmd, false);
    }

    private async Task UncordonAsync(HostCardViewModel host, K8sNode node)
    {
        string rawCmd, cmd;
        try
        {
            rawCmd = Kubectl.Uncordon(node.Name);
            cmd = Kubectl.Uncordon(node.Name, host.Config.ElevationMode);
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        await NodePowerActionAsync(host, node, "Uncordon", $"Marks {node.Name} schedulable again.", rawCmd, cmd, false);
    }

    private async Task DrainAsync(HostCardViewModel host, K8sNode node)
    {
        string rawCmd, cmd;
        try
        {
            rawCmd = Kubectl.Drain(node.Name);
            cmd = Kubectl.Drain(node.Name, host.Config.ElevationMode);
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        await NodePowerActionAsync(host, node, "Drain", $"Evicts pods from {node.Name} (ignores DaemonSets, deletes emptyDir data).", rawCmd, cmd, true);
    }

    private async Task NodePowerActionAsync(HostCardViewModel host, K8sNode node, string verb, string description, string rawCmd, string cmd, bool risky)
    {
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{verb} node — {node.Name}?", $"{description} Host: {host.Name}.", cmd, verb, risky)) return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: {verb.ToLowerInvariant()} node {node.Name}");
        await ShowQuietOutputAsync($"{verb} — {node.Name}", host, rawCmd, 300);
        await RefreshAsync();
    }

    private void BuildStaticControls()
    {
        if (_controlsBuilt) return;
        _controlsBuilt = true;

        _workKindCombo = new ComboBox { Header = "Kind", Width = 150, SelectedIndex = 0 };
        foreach (string k in new[] { "deployment", "statefulset", "daemonset" })
            _workKindCombo.Items.Add(new ComboBoxItem { Content = k });
        _workNameBox = new TextBox { Header = "Workload name", PlaceholderText = "web", MinWidth = 160 };
        _replicasBox = new NumberBox { Header = "Replicas", Minimum = 0, Maximum = 100, Value = 1, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var restartBtn = new Button { Content = "Rollout restart", VerticalAlignment = VerticalAlignment.Bottom };
        restartBtn.Click += (_, _) => UiSafe.Fire(WorkloadActionAsync("restart"), "K8sWorkload");
        var undoBtn = new Button { Content = "Rollout undo", VerticalAlignment = VerticalAlignment.Bottom };
        undoBtn.Click += (_, _) => UiSafe.Fire(WorkloadActionAsync("undo"), "K8sWorkload");
        var scaleBtn = new Button { Content = "Scale", VerticalAlignment = VerticalAlignment.Bottom };
        scaleBtn.Click += (_, _) => UiSafe.Fire(WorkloadActionAsync("scale"), "K8sWorkload");
        var workRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        workRow.Children.Add(_workKindCombo);
        workRow.Children.Add(_workNameBox);
        workRow.Children.Add(_replicasBox);
        workRow.Children.Add(restartBtn);
        workRow.Children.Add(undoBtn);
        workRow.Children.Add(scaleBtn);
        WorkloadsPanel.Children.Add(new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = workRow });
        WorkloadsPanel.Children.Add(PageKit.Text("Restart and undo roll out a new / previous revision. Scale sets replicas (0–100).", 11, fg: PageKit.Muted, wrap: true));

        _cronBox = new TextBox { Header = "CronJob", PlaceholderText = "nightly", MinWidth = 160 };
        _jobBox = new TextBox { Header = "New job name", PlaceholderText = "nightly-manual-1", MinWidth = 160 };
        var triggerBtn = new Button { Content = "Trigger job", VerticalAlignment = VerticalAlignment.Bottom };
        triggerBtn.Click += (_, _) => UiSafe.Fire(TriggerJobAsync(), "K8sTriggerJob");
        var jobRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        jobRow.Children.Add(_cronBox);
        jobRow.Children.Add(_jobBox);
        jobRow.Children.Add(triggerBtn);
        JobsPanel.Children.Add(new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = jobRow });

        _pfKindCombo = new ComboBox { Header = "Kind", Width = 120, SelectedIndex = 0 };
        _pfKindCombo.Items.Add(new ComboBoxItem { Content = "service" });
        _pfKindCombo.Items.Add(new ComboBoxItem { Content = "pod" });
        _pfNameBox = new TextBox { Header = "Name", PlaceholderText = "web", MinWidth = 140 };
        _pfLocalBox = new NumberBox { Header = "Local port", Minimum = 1, Maximum = 65535, Value = 8080, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        _pfRemoteBox = new NumberBox { Header = "Remote port", Minimum = 1, Maximum = 65535, Value = 80, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var pfBtn = new Button { Content = "Forward & open browser", VerticalAlignment = VerticalAlignment.Bottom };
        pfBtn.Click += (_, _) => UiSafe.Fire(PortForwardAsync(), "K8sPortForward");
        var pfRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        pfRow.Children.Add(_pfKindCombo);
        pfRow.Children.Add(_pfNameBox);
        pfRow.Children.Add(_pfLocalBox);
        pfRow.Children.Add(_pfRemoteBox);
        pfRow.Children.Add(pfBtn);
        PortForwardPanel.Children.Add(new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = pfRow });
        PortForwardPanel.Children.Add(PagePanelText());
    }

    private static TextBlock PagePanelText() =>
        PageKit.Text("Opens the service or pod in your browser over SSH. It works as long as the window stays open.", 11, fg: PageKit.Muted, wrap: true);

    private (string kind, string ns, string name) WorkloadTarget()
    {
        string kind = (_workKindCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "deployment";
        string ns = SelectedNamespace();
        if (ns == "all") throw new ArgumentException("Pick a single namespace for workload actions (not 'all').");
        Kubectl.ValidateNamespace(ns);
        string name = Kubectl.ValidateResourceName(_workNameBox.Text.Trim(), "Workload name");
        return (kind, ns, name);
    }

    private async Task WorkloadActionAsync(string verb)
    {
        if (Host is not { } host) return;
        string kind, ns, name;
        try { (kind, ns, name) = WorkloadTarget(); }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        string rawCmd, cmd, activity, title, button;
        int timeout = 300;
        switch (verb)
        {
            case "restart":
                rawCmd = Kubectl.RolloutRestart(kind, ns, name);
                cmd = Kubectl.RolloutRestart(kind, ns, name, host.Config.ElevationMode);
                activity = $"K8s rollout restart {kind}/{name}"; title = $"Restart — {name}"; button = "Restart";
                break;
            case "undo":
                rawCmd = Kubectl.RolloutUndo(kind, ns, name);
                cmd = Kubectl.RolloutUndo(kind, ns, name, host.Config.ElevationMode);
                activity = $"K8s rollout undo {kind}/{name}"; title = $"Undo — {name}"; button = "Undo";
                break;
            default:
                int replicas = (int)Math.Clamp(_replicasBox.Value, 0, 100);
                rawCmd = Kubectl.Scale(kind, ns, name, replicas);
                cmd = Kubectl.Scale(kind, ns, name, replicas, host.Config.ElevationMode);
                activity = $"K8s scale {kind}/{name} to {replicas}"; title = $"Scale — {name}"; button = "Scale";
                break;
        }
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{title} ({ns})?", $"{activity} on {host.Name}.", cmd, button, true)) return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: {activity}");
        await ShowQuietOutputAsync(title, host, rawCmd, timeout);
        await RefreshAsync();
    }

    private async Task TriggerJobAsync()
    {
        if (Host is not { } host) return;
        string ns;
        try
        {
            ns = Kubectl.ValidateNamespace(SelectedNamespace());
            if (ns == "all") throw new ArgumentException("Pick a single namespace for job triggers (not 'all').");
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        string cron, job;
        try
        {
            cron = Kubectl.ValidateResourceName(_cronBox.Text.Trim(), "CronJob name");
            job = Kubectl.ValidateResourceName(_jobBox.Text.Trim(), "Job name");
        }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }
        string rawCmd = Kubectl.TriggerJob(cron, ns, job);
        string cmd = Kubectl.TriggerJob(cron, ns, job, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Trigger job — {job}?", $"Creates one-off job {job} from CronJob {cron} in {ns} on {host.Name}.", cmd, "Trigger", true)) return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: triggered job {job} from {cron}");
        await ShowQuietOutputAsync($"Trigger — {job}", host, rawCmd, 120);
        await RefreshAsync();
    }

    private async Task PortForwardAsync()
    {
        if (Host is not { } host) return;
        string kind = (_pfKindCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "service";
        string ns = SelectedNamespace();
        if (ns == "all") { ShowStatus("Pick a single namespace for port forwarding (not 'all').", InfoBarSeverity.Warning); return; }
        await ForwardAsync(host, kind, ns, _pfNameBox.Text.Trim(), PortOf(_pfLocalBox, 0), PortOf(_pfRemoteBox, 80));
    }

    /// <summary>An emptied number box has no value.</summary>
    private static int PortOf(NumberBox box, int otherwise) => double.IsNaN(box.Value) ? otherwise : (int)Math.Clamp(box.Value, 1, 65535);

    /// <summary>
    /// kubectl listens on a free port of the server. Once it says which one, a tunnel from this PC leads there and the browser opens.
    /// Both end when the window closes. Local port 0 takes a free one.
    /// </summary>
    private async Task ForwardAsync(HostCardViewModel host, string kind, string ns, string name, int localPort, int remotePort)
    {
        string command;
        try { command = Kubectl.PortForward(kind, ns, name, remotePort); }
        catch (Exception ex) { ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning); return; }

        var tunnel = new TunnelConfig
        {
            Name = $"Kubernetes {ns}/{name}",
            HostId = host.Id,
            Direction = TunnelDirection.Local,
            BindAddress = "127.0.0.1",
            LocalPort = localPort,
            RemoteHost = "127.0.0.1",
            AutoReconnect = false,
            LaunchUrlScheme = remotePort is 443 or 8443 ? "https" : "http",
            LaunchPath = "/"
        };
        bool closed = false;
        Task opening = Task.CompletedTask;
        StreamViewerDialog window = null!;
        window = new StreamViewerDialog($"Port-forward — {name}, port {remotePort}", host, command, isJob: false, line =>
        {
            if (tunnel.RemotePort != 0 || K8sParser.PortForwardedFrom(line) is not { } port) return;
            tunnel.RemotePort = port;
            opening = OpenAsync();
        })
        { XamlRoot = XamlRoot };
        try { await window.ShowAsync(); }
        finally
        {
            Volatile.Write(ref closed, true);
            await opening;
            if (tunnel.RemotePort != 0) await App.Tunnels.StopAsync(tunnel.Id);
        }

        async Task OpenAsync()
        {
            try
            {
                TunnelRuntimeState state = await App.Tunnels.StartAsync(tunnel, host.Config);
                if (Volatile.Read(ref closed)) await App.Tunnels.StopAsync(tunnel.Id);
                else if (state.Status != TunnelStatus.Active || state.BoundPort <= 0) window.Add("This PC could not connect: " + (state.LastError ?? "unknown error"));
                else if (SshTunnelManager.BuildBrowserUrl(tunnel, state.BoundPort) is { Length: > 0 } url)
                {
                    window.Add($"Ready: {url}  (until you close this window)");
                    SafeLauncher.TryOpenBrowser(url, out _);
                }
            }
            catch (Exception ex) { window.Add("This PC could not connect: " + PageKit.Why(ex)); }
        }
    }

    private async Task ShowOutputAsync(string title, Func<CancellationToken, Task<CommandExecutionResult>> run)
    {
        var dlg = new OutputViewerDialog(title, run) { XamlRoot = XamlRoot };
        await dlg.ShowAsync();
    }

    private Task ShowQuietOutputAsync(string title, HostCardViewModel host, string rawCmd, int seconds) =>
        ShowOutputAsync(title, ct => Quiet(host, rawCmd, seconds, ct));
}
