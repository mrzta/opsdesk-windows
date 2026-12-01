using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.Core.Activity;

namespace OpsDesk.App.Views;

public sealed partial class ActivityPage : Page
{
    private Action<ActivityEntry>? _handler;

    public ActivityPage()
    {
        InitializeComponent();
        Loaded += (_, _) => PageKit.PopulateContextNav(ContextNavHost, "activity", XamlRoot);
        Reload();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        if (_handler is not null) App.Activity.Added -= _handler;
        _handler = _ => DispatcherQueue.TryEnqueue(Reload);
        App.Activity.Added += _handler;
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        if (_handler is not null) App.Activity.Added -= _handler;
    }

    private CancellationTokenSource? _reloadCts;

    private void OnFilterChanged(object sender, TextChangedEventArgs e) => UiSafe.Fire(ReloadDebouncedAsync(), nameof(OnFilterChanged));

    private async Task ReloadDebouncedAsync()
    {
        _reloadCts?.Cancel();
        var cts = _reloadCts = new CancellationTokenSource();
        try { await Task.Delay(250, cts.Token); }
        catch (OperationCanceledException) { return; }
        string filter = FilterBox.Text.Trim();
        List<ViewModels.ActivityItem> items = await Task.Run(() => Query(filter));
        if (cts.IsCancellationRequested) return;
        Show(items);
    }

    private void Reload() => Show(Query(FilterBox.Text.Trim()));

    private static List<ViewModels.ActivityItem> Query(string filter) => App.Activity.Recent(500)
        .Where(a => filter.Length == 0
            || a.Host.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || a.Action.Contains(filter, StringComparison.OrdinalIgnoreCase))
        .Select(a => new ViewModels.ActivityItem(a))
        .ToList();

    private void Show(List<ViewModels.ActivityItem> items)
    {
        EntriesRepeater.ItemsSource = items;
        EmptyText.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
