using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using System.ComponentModel;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

public sealed partial class FleetPage : Page
{
    public FleetService Fleet => App.Fleet;

    public FleetPage()
    {
        InitializeComponent();

        RefreshTargets();

        foreach (FleetActionKind kind in Enum.GetValues<FleetActionKind>())
            ActionCombo.Items.Add(new ComboBoxItem { Content = FleetCommands.Label(kind), Tag = kind });
        ActionCombo.SelectedIndex = 0;

        RefreshSchedules();
        SyncRunState();
        Loaded += (_, _) =>
        {
            RefreshTargets();
            PageKit.PopulateContextNav(ContextNavHost, "fleet", XamlRoot);
            SyncRunState();
        };
        Unloaded += (_, _) =>
        {
            Fleet.PropertyChanged -= OnFleetChanged;
            Bindings?.StopTracking();
            ResultsRepeater.ItemsSource = null;
        };
    }

    private void RefreshTargets()
    {
        TargetCombo.Items.Clear();
        foreach (string target in Targets())
            TargetCombo.Items.Add(new ComboBoxItem { Content = target == "*" ? "All hosts" : $"Group: {target}", Tag = target });
        TargetCombo.SelectedIndex = 0;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e) => Fleet.PropertyChanged += OnFleetChanged;
    protected override void OnNavigatedFrom(NavigationEventArgs e) => Fleet.PropertyChanged -= OnFleetChanged;

    private void OnFleetChanged(object? sender, PropertyChangedEventArgs e) => DispatcherQueue.TryEnqueue(SyncRunState);

    private void SyncRunState()
    {
        bool hasTargets = Fleet.ResolveTargets(SelectedTarget).Count > 0;
        RunButton.IsEnabled = !Fleet.IsRunning && hasTargets;
        RunRing.IsActive = Fleet.IsRunning;
        RunTitleText.Text = Fleet.RunTitle;
        ResultsCard.Visibility = Fleet.Results.Count > 0 || Fleet.IsRunning ? Visibility.Visible : Visibility.Collapsed;
    }

    private static List<string> Targets() =>
        ["*", .. App.ViewModel.AllHosts.Select(h => h.Group).Distinct(StringComparer.OrdinalIgnoreCase).Order()];

    private string SelectedTarget => (TargetCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "*";
    private FleetActionKind SelectedAction => (ActionCombo.SelectedItem as ComboBoxItem)?.Tag is FleetActionKind k ? k : FleetActionKind.CheckUpdates;

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TargetInfo is null || CustomBox is null) return;
        CustomBox.Visibility = SelectedAction == FleetActionKind.Custom ? Visibility.Visible : Visibility.Collapsed;
        IReadOnlyList<HostCardViewModel> hosts = Fleet.ResolveTargets(SelectedTarget);
        TargetInfo.Text = hosts.Count == 0 ? "No enabled hosts match — discover or add a host first." : $"{hosts.Count} host(s): {string.Join(", ", hosts.Select(h => h.Name))}";
        SyncRunState();
    }

    private void OnRunClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRunClickCore(sender, e), nameof(OnRunClick));

    private async Task OnRunClickCore(object sender, RoutedEventArgs e)
    {
        FleetActionKind kind = SelectedAction;
        IReadOnlyList<HostCardViewModel> hosts = Fleet.ResolveTargets(SelectedTarget);
        if (hosts.Count == 0) return;

        if (kind == FleetActionKind.Custom && string.IsNullOrWhiteSpace(CustomBox.Text))
        {
            TargetInfo.Text = "Enter a command first.";
            return;
        }

        if (FleetCommands.ChangesState(kind))
        {
            HostCardViewModel first = hosts[0];
            string preview = FleetCommands.Build(kind, CustomBox.Text, first.ComposeProjects.ToList(), first.Config.ElevationMode) ?? FleetCommands.Label(kind);
            string note = kind == FleetActionKind.Custom
                ? "This exact command runs on every host listed below."
                : FleetCommands.Label(kind) + ". Each server gets its own script.";
            var rows = hosts.Select(h => BulkConfirmation.Describe(h.Config)).ToList();
            if (!await PageKit.ConfirmBulkAsync(XamlRoot, preview, note, rows, kind == FleetActionKind.Custom)) return;
        }

        SyncRunState();
        Task run = Fleet.RunAsync(hosts, kind, CustomBox.Text, FleetCommands.Label(kind));
        SyncRunState();
        await run;
        SyncRunState();
    }

    private void OnViewOutputClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnViewOutputClickCore(sender, e), nameof(OnViewOutputClick));

    private async Task OnViewOutputClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: FleetResultItem item }) return;
        ContentDialog dialog = new()
        {
            Title = item.Host,
            Content = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"),
                FontSize = 12,
                MinWidth = 720,
                MinHeight = 340,
                MaxHeight = 480,
                Text = string.IsNullOrWhiteSpace(item.Output) ? "(no output)" : item.Output
            },
            CloseButtonText = "Close",
            XamlRoot = XamlRoot
        };
        await DialogGate.ShowAsync(dialog);
    }

    private void RefreshSchedules()
    {
        SchedulesRepeater.ItemsSource = Fleet.Settings.Jobs.ToList();
        NoSchedulesText.Visibility = Fleet.Settings.Jobs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnScheduleToggled(object sender, RoutedEventArgs e) => Fleet.Save();

    private void OnDeleteScheduleClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: ScheduledJob job }) return;
        Fleet.Settings.Jobs.Remove(job);
        Fleet.Save();
        RefreshSchedules();
    }

    private void OnAddScheduleClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddScheduleClickCore(sender, e), nameof(OnAddScheduleClick));

    private async Task OnAddScheduleClickCore(object sender, RoutedEventArgs e)
    {
        TextBox name = new() { Header = "Name", PlaceholderText = "Nightly update check" };
        ComboBox target = new() { Header = "Hosts", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (string t in Targets())
            target.Items.Add(new ComboBoxItem { Content = t == "*" ? "All hosts" : $"Group: {t}", Tag = t });
        target.SelectedIndex = 0;

        ComboBox action = new() { Header = "Action", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (FleetActionKind kind in Enum.GetValues<FleetActionKind>())
            action.Items.Add(new ComboBoxItem { Content = FleetCommands.Label(kind), Tag = kind });
        action.SelectedIndex = 0;

        TextBox custom = new() { Header = "Command", FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"), Visibility = Visibility.Collapsed };
        action.SelectionChanged += (_, _) => custom.Visibility = (action.SelectedItem as ComboBoxItem)?.Tag is FleetActionKind.Custom ? Visibility.Visible : Visibility.Collapsed;

        TimePicker time = new() { Header = "Time of day", Time = new TimeSpan(3, 0, 0), ClockIdentifier = "24HourClock", MinuteIncrement = 5 };
        List<CheckBox> days = Enum.GetValues<DayOfWeek>().Select(d => new CheckBox { Content = d.ToString()[..3], Tag = d, MinWidth = 0, IsChecked = true }).ToList();
        StackPanel dayPanel = new() { Orientation = Orientation.Horizontal, Spacing = 4 };
        foreach (CheckBox c in days) dayPanel.Children.Add(c);

        ContentDialog dialog = new()
        {
            Title = "Add schedule",
            Content = new StackPanel { Spacing = 12, MinWidth = 440, Children = { name, target, action, custom, time, new TextBlock { Text = "Days", Style = (Style)Application.Current.Resources["CaptionTextStyle"] }, dayPanel } },
            PrimaryButtonText = "Add",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        FleetActionKind selected = (action.SelectedItem as ComboBoxItem)?.Tag is FleetActionKind k ? k : FleetActionKind.CheckUpdates;
        List<DayOfWeek> chosen = days.Where(c => c.IsChecked == true).Select(c => (DayOfWeek)c.Tag).ToList();
        if (chosen.Count == 0) return;

        string jobTarget = (target.SelectedItem as ComboBoxItem)?.Tag as string ?? "*";
        IReadOnlyList<HostCardViewModel> targetHosts = Fleet.ResolveTargets(jobTarget);
        string customCmd = custom.Text.Trim();
        if (selected == FleetActionKind.Custom && customCmd.Length == 0) return;
        string preview = selected == FleetActionKind.Custom
            ? customCmd
            : FleetCommands.Build(selected, customCmd, targetHosts.FirstOrDefault()?.ComposeProjects.ToList() ?? [], targetHosts.FirstOrDefault()?.Config.ElevationMode ?? PrivilegeEscalationMode.None) ?? FleetCommands.Label(selected);
        string hostList = targetHosts.Count == 0 ? "(no hosts currently match)" : string.Join(", ", targetHosts.Select(h => h.Name));
        bool mutating = FleetCommands.ChangesState(selected);
        string when = $"{time.Time:hh\\:mm} on " + (chosen.Count == 7 ? "every day" : string.Join(", ", chosen.Select(d => d.ToString()[..3])));
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, "Add scheduled job?",
            $"This runs unattended at {when} on {(jobTarget == "*" ? "all hosts" : $"group '{jobTarget}'")}: {hostList}. Hosts added to the group later are included automatically.",
            preview, "Add schedule", mutating, showScript: selected == FleetActionKind.Custom)) return;

        AppLog.Warn("Fleet", LogEvents.ActionOk, $"Schedule added: '{(string.IsNullOrWhiteSpace(name.Text) ? FleetCommands.Label(selected) : name.Text.Trim())}' ({FleetCommands.Label(selected)}) at {when}, target {jobTarget}");
        Fleet.Settings.Jobs.Add(new ScheduledJob
        {
            Name = string.IsNullOrWhiteSpace(name.Text) ? FleetCommands.Label(selected) : name.Text.Trim(),
            Action = selected,
            CustomCommand = customCmd,
            Target = jobTarget,
            Hour = time.Time.Hours,
            Minute = time.Time.Minutes,
            Days = chosen.Count == 7 ? [] : chosen
        });
        Fleet.Save();
        RefreshSchedules();
    }
}
