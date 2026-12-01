using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;

namespace OpsDesk.App.Views;

public sealed partial class DashboardPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;

    public DashboardPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        Loaded += OnSecurityLoaded;
        Unloaded += OnSecurityUnloaded;
    }

    public bool IsNotRefreshing(bool isRefreshing) => !isRefreshing;

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRefreshClickCore(sender, e), nameof(OnRefreshClick));

    private async Task OnRefreshClickCore(object sender, RoutedEventArgs e)
    {
        await ViewModel.RefreshAllAsync();
    }

    private void OnDiscoverClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToTag("discover");

    private void OnSetupClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToTag("setup");

    private void OnAddHostClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddHostClickCore(sender, e), nameof(OnAddHostClick));

    private async Task OnAddHostClickCore(object sender, RoutedEventArgs e)
    {
        HostEditorDialog dialog = new()
        {
            XamlRoot = XamlRoot
        };

        ContentDialogResult result = await dialog.ShowAsync();
        if (result == ContentDialogResult.Primary)
        {
            await ViewModel.AddOrUpdateHostAsync(dialog.ResultHost, dialog.VerifiedByTest);
        }
    }

    private void OnAcknowledgeJobClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel host }) JobAttention.Acknowledge(host.Id);
    }

    private void OnClearFilterClick(object sender, RoutedEventArgs e)
    {
        ViewModel.SecurityFilterActive = false;
        ViewModel.SearchQuery = string.Empty;
    }

    private void OnSecurityTileTapped(object sender, Microsoft.UI.Xaml.Input.TappedRoutedEventArgs e) =>
        ViewModel.SecurityFilterActive = !ViewModel.SecurityFilterActive;

    private void OnEditHostClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnEditHostClickCore(sender, e), nameof(OnEditHostClick));

    private async Task OnEditHostClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            HostEditorDialog dialog = new(hostVm.Config)
            {
                XamlRoot = XamlRoot
            };

            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                await ViewModel.AddOrUpdateHostAsync(dialog.ResultHost, dialog.VerifiedByTest);
            }
        }
    }

    private void OnRefreshSingleClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRefreshSingleClickCore(sender, e), nameof(OnRefreshSingleClick));

    private async Task OnRefreshSingleClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            await ViewModel.PollSingleHostAsync(hostVm);
        }
    }

    private void OnOpenHostFilesClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            App.MainWindowInstance?.NavigateToFiles(hostVm.Id);
        }
    }

    private void OnAskHostAiClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            App.MainWindowInstance?.NavigateToAi(hostVm.Id);
        }
    }

    private void OnOpenAttentionClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            ViewModel.SelectedHost = hostVm;
            App.MainWindowInstance?.NavigateToHostDetail();
        }
    }

    private void OnHostCardTapped(object sender, TappedRoutedEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && IsInsideButton(source))
            return;

        if (sender is FrameworkElement { Tag: HostCardViewModel hostVm })
        {
            ViewModel.SelectedHost = hostVm;
            App.MainWindowInstance?.NavigateToHostDetail();
        }
    }

    private static bool IsInsideButton(DependencyObject element)
    {
        DependencyObject? current = element;
        while (current is not null)
        {
            if (current is Button) return true;
            current = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(current);
        }

        return false;
    }
}
