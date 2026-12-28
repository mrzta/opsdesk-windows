using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Logging;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class ContainersPage : Page
{
    private static Guid? _lastScope;
    private static string _lastTab = "containers";

    private Guid? _scope;
    private bool _filling;
    private string _tab = "containers";
    private string _quick = "all";
    private int _refreshGen;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(15) };
    private readonly HashSet<string> _collapsed = [];
    private readonly HashSet<Guid> _diskScanned = [];
    private Guid? _navHostId;

    private static readonly (string Tag, string Label)[] Filters =
    [
        ("all", "Status: All"), ("running", "Status: Running"), ("stopped", "Status: Stopped"), ("unhealthy", "Status: Unhealthy"),
        ("restarting", "Status: Restarting"), ("updates", "Status: Updates"), ("problems", "Status: Problems")
    ];

    public ContainersPage()
    {
        InitializeComponent();
        foreach ((string tag, string label) in Filters) FilterCombo.Items.Add(new ComboBoxItem { Content = label, Tag = tag });
        FilterCombo.SelectedIndex = 0;
        foreach ((string tag, string label) in new[] { ("stack", "Group: Stack"), ("none", "Group: None") }) GroupCombo.Items.Add(new ComboBoxItem { Content = label, Tag = tag });
        GroupCombo.SelectedIndex = 0;
        foreach ((string tag, string label) in new[] { ("problems", "Sort: Problems first"), ("name", "Sort: Name"), ("cpu", "Sort: CPU"), ("memory", "Sort: Memory") }) SortCombo.Items.Add(new ComboBoxItem { Content = label, Tag = tag });
        SortCombo.SelectedIndex = 0;
        SetupList();
        KeyDown += OnPageKeyDown;
        var refresh = new KeyboardAccelerator { Key = VirtualKey.R, Modifiers = VirtualKeyModifiers.Control };
        refresh.Invoked += (_, a) => { a.Handled = true; UiSafe.Fire(RefreshScopeAsync(true), "ContainersCtrlR"); };
        KeyboardAccelerators.Add(refresh);

        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        _timer.Tick += (_, _) => UiSafe.Fire(RefreshScopeAsync(false), "ContainersTick");
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
#if DEBUG
        ApplyDemoFromEnvironment();
#endif
        FillScope();
        App.Containers.Changed += OnServiceChanged;
        _timer.Start();
        SelectTab(_lastTab, false);
        Rebuild();
        UiSafe.Fire(RefreshScopeAsync(true), "ContainersLoaded");
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _timer.Stop();
        App.Containers.Changed -= OnServiceChanged;
        StopLogFollow();
        _lastScope = _scope;
        _lastTab = _tab;
    }

    // Coalesces bursts from several hosts finishing together. The timer must be a field: a local DispatcherQueueTimer
    // can be collected before it fires, which left the page never rebuilding again.
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _rebuildTimer;

    private void OnServiceChanged() => DispatcherQueue.TryEnqueue(() =>
    {
        if (_rebuildTimer is null)
        {
            _rebuildTimer = DispatcherQueue.CreateTimer();
            _rebuildTimer.Interval = TimeSpan.FromMilliseconds(250);
            _rebuildTimer.IsRepeating = false;
            _rebuildTimer.Tick += (_, _) => Rebuild();
        }

        if (!_rebuildTimer.IsRunning) _rebuildTimer.Start();
    });

    private void FillScope()
    {
        _filling = true;
        ScopeCombo.Items.Clear();
        ScopeCombo.Items.Add(new ComboBoxItem { Content = "All hosts", Tag = null });
        foreach (HostCardViewModel h in App.ViewModel.AllHosts.Where(h => h.Config.Enabled))
            ScopeCombo.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h });
        Guid? want = _navHostId ?? _scope ?? _lastScope;
        int idx = 0;
        for (int i = 1; i < ScopeCombo.Items.Count; i++)
            if (want is { } w && ((ComboBoxItem)ScopeCombo.Items[i]).Tag is HostCardViewModel { } hv && hv.Id == w) idx = i;
        ScopeCombo.SelectedIndex = idx;
        _scope = idx == 0 ? null : ((HostCardViewModel)((ComboBoxItem)ScopeCombo.Items[idx]).Tag!).Id;
        _filling = false;
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _scope = (ScopeCombo.SelectedItem as ComboBoxItem)?.Tag is HostCardViewModel h ? h.Id : null;
        CloseDetail();
        Rebuild();
        UiSafe.Fire(RefreshScopeAsync(true), "ContainersScope");
    }

    private List<HostCardViewModel> ScopeHosts() =>
        // "Not used on this host" hides a host from All hosts; picking it explicitly still shows it.
        App.ViewModel.AllHosts.Where(h => h.Config.Enabled && (_scope is null ? !h.Config.HideFromContainers : h.Id == _scope)).ToList();

    private static string Engine(HostCardViewModel host) =>
        App.Containers.For(host.Id).Inventory.Runtime == ContainerRuntime.Podman ? "podman" : "docker";

    private static bool IsProduction(HostCardViewModel h) =>
        string.Equals(h.Config.Group, "Production", StringComparison.OrdinalIgnoreCase)
        || h.Config.Tags.Any(t => t.Equals("prod", StringComparison.OrdinalIgnoreCase) || t.Equals("production", StringComparison.OrdinalIgnoreCase));

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshScopeAsync(true), nameof(OnRefreshClick));

    // Servers that do not answer never report containers, so a change in who can be reached draws the page again.
    private string _reachable = "";

    private async Task RefreshScopeAsync(bool showBusy)
    {
        int gen = ++_refreshGen;
        string reachable = string.Concat(ScopeHosts().Select(h => !h.HasMetrics ? '?' : h.IsOnline ? '1' : '0'));
        if (reachable != _reachable)
        {
            _reachable = reachable;
            Rebuild();
        }

        List<HostCardViewModel> hosts = ScopeHosts().Where(h => !h.IsUnverified && h.IsOnline).ToList();
        if (showBusy) SetBusy(true);
        try
        {
            using var gate = new SemaphoreSlim(3);
            await Task.WhenAll(hosts.Select(async h =>
            {
                await gate.WaitAsync();
                try { await App.Containers.RefreshAsync(h); }
                catch (Exception ex) { AppLog.Info("Docker", LogEvents.ActionFailed, $"Container refresh for {h.Name}: {ex.Message}"); }
                finally { gate.Release(); }
            }));
            // Disk usage walks every volume, so it is scanned once per host per page visit and on demand afterwards.
            foreach (HostCardViewModel h in hosts.Where(h => App.Containers.For(h.Id).Inventory.Ok && _diskScanned.Add(h.Id)))
                _ = ScanDiskQuietAsync(h);
        }
        finally
        {
            if (gen == _refreshGen) SetBusy(false);
        }
    }

    private async Task ScanDiskQuietAsync(HostCardViewModel h)
    {
        try { await App.Containers.ScanDiskAsync(h); }
        catch (Exception ex) { AppLog.Info("Docker", LogEvents.ActionFailed, $"Disk scan for {h.Name}: {ex.Message}"); }
    }

    private void SetBusy(bool on)
    {
        Busy.IsActive = on;
        Busy.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnCheckUpdatesClick(object sender, RoutedEventArgs e) => UiSafe.Fire(CheckUpdatesAsync(), nameof(OnCheckUpdatesClick));

    private async Task CheckUpdatesAsync()
    {
        SetBusy(true);
        UpdatesButton.IsEnabled = false;
        try
        {
            foreach (HostCardViewModel h in ScopeHosts().Where(h => App.Containers.For(h.Id).Inventory.Ok))
            {
                try { await App.Containers.CheckUpdatesAsync(h, true); }
                catch (Exception ex) { AppLog.Info("Docker", LogEvents.ActionFailed, $"Update check for {h.Name}: {ex.Message}"); }
            }
        }
        finally
        {
            UpdatesButton.IsEnabled = true;
            SetBusy(false);
        }
    }

    // ---- Tabs ----

    private void OnTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (sender.SelectedItem?.Tag is string tag) SelectTab(tag, true);
    }

    private void SelectTab(string tag, bool fromUser)
    {
        _tab = tag;
        if (!fromUser)
            foreach (SelectorBarItem item in Tabs.Items.Cast<SelectorBarItem>())
                if ((string)item.Tag == tag && Tabs.SelectedItem != item) { Tabs.SelectedItem = item; return; }
        ContainersView.Visibility = tag == "containers" ? Visibility.Visible : Visibility.Collapsed;
        TabScroll.Visibility = tag is "stacks" or "images" or "volumes" or "networks" ? Visibility.Visible : Visibility.Collapsed;
        AdvancedFrame.Visibility = tag == "advanced" ? Visibility.Visible : Visibility.Collapsed;
        if (tag == "advanced")
        {
            if (AdvancedFrame.Content is null)
                AdvancedFrame.Navigate(typeof(DockerPage), _scope ?? ScopeHosts().FirstOrDefault()?.Id);
        }
        else if (tag != "containers") BuildTabBody();
        UpdateTilesLayout();
    }

    private void OnFilterChanged(object sender, object e) => Rebuild();

    private void SetQuickFilter(string tag)
    {
        _quick = tag;
        for (int i = 0; i < FilterCombo.Items.Count; i++)
            if (((ComboBoxItem)FilterCombo.Items[i]).Tag is string t && t == tag) FilterCombo.SelectedIndex = i;
        SelectTab("containers", false);
        Rebuild();
    }

    private string CurrentFilter => (FilterCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "all";

    // ---- Keyboard ----

    private void OnPageKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (FocusManager.GetFocusedElement(XamlRoot) is TextBox or ComboBox or PasswordBox) return;
        if (e.Key == (VirtualKey)191 && _tab == "containers")
        {
            SearchBox.Focus(FocusState.Keyboard);
            e.Handled = true;
        }
    }

    private void UpdateTilesLayout() => TilesGrid.Visibility = Visibility.Visible;

    private static SolidColorBrush Brush(Windows.UI.Color c) => new(c);
}
