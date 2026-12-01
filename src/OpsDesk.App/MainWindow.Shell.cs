using System.ComponentModel;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Navigation;
using Windows.UI;

namespace OpsDesk.App;

/// <summary>Sidebar shell: responsive display mode, remembered pin/collapse choice, docked styling, search box and status dot.</summary>
public sealed partial class MainWindow
{
    private SidebarMode _sidebarMode = SidebarMode.Expanded;
    private SplitView? _splitView;
    private Grid? _paneRoot;
    private bool _layoutApplied;

    private void InitShell()
    {
        SetTitleBar(AppTitleBar);
        AppTitleBar.SizeChanged += (_, _) => UpdateTitleBarPassthrough();
        AppTitleBar.Loaded += (_, _) => UpdateTitleBarPassthrough();
        RootGrid.SizeChanged += (_, _) => ApplySidebarLayout();
        RootGrid.ActualThemeChanged += (_, _) => UpdatePaneSurface();
        NavView.Loaded += (_, _) =>
        {
            DockPaneChrome();
            ApplySidebarLayout();
        };
        NavView.PaneOpening += (_, _) => UpdatePaneSurface(opening: true);
        NavView.PaneClosed += (_, _) => UpdatePaneSurface();
        ViewModel.PropertyChanged += OnShellViewModelChanged;
        UpdateStatusDot();
        SyncPaneMenu();
    }

    private void DisposeShell() => ViewModel.PropertyChanged -= OnShellViewModelChanged;

    private void ApplySidebarLayout()
    {
        double width = RootGrid.ActualWidth;
        if (width <= 0) return;
        var s = App.UiSettings.Settings;
        SidebarMode mode = SidebarLayout.Resolve(width, s.SidebarPinned, s.SidebarCollapsed);
        if (_layoutApplied && mode == _sidebarMode) return;
        _layoutApplied = true;
        _sidebarMode = mode;

        NavView.PaneDisplayMode = mode switch
        {
            SidebarMode.Expanded => NavigationViewPaneDisplayMode.Left,
            SidebarMode.Compact => NavigationViewPaneDisplayMode.LeftCompact,
            _ => NavigationViewPaneDisplayMode.LeftMinimal
        };
        NavView.IsPaneOpen = mode == SidebarMode.Expanded;
        UpdatePaneSurface();
    }

    private void OnPaneToggleClick(object sender, RoutedEventArgs e)
    {
        var s = App.UiSettings.Settings;
        bool wide = RootGrid.ActualWidth >= SidebarLayout.ExpandedMinWidth;
        if (_sidebarMode == SidebarMode.Expanded)
        {
            // Collapsing a docked pane: on a wide window that is a lasting choice; when it was only pinned, unpin.
            s.SidebarPinned = false;
            s.SidebarCollapsed = wide;
            SaveSidebarChoice("collapsed");
        }
        else if (_sidebarMode == SidebarMode.Compact && wide && s.SidebarCollapsed)
        {
            s.SidebarCollapsed = false;
            SaveSidebarChoice("expanded");
        }
        else
        {
            // Rail or minimal: the pane opens as an overlay and closes again on selection.
            NavView.IsPaneOpen = !NavView.IsPaneOpen;
        }
    }

    private void OnPinPaneClick(object sender, RoutedEventArgs e)
    {
        var s = App.UiSettings.Settings;
        s.SidebarPinned = true;
        s.SidebarCollapsed = false;
        SaveSidebarChoice("pinned open");
    }

    private void OnCollapsePaneClick(object sender, RoutedEventArgs e)
    {
        var s = App.UiSettings.Settings;
        s.SidebarPinned = false;
        s.SidebarCollapsed = true;
        SaveSidebarChoice("pinned collapsed");
    }

    private void OnAutoPaneClick(object sender, RoutedEventArgs e)
    {
        var s = App.UiSettings.Settings;
        s.SidebarPinned = false;
        s.SidebarCollapsed = false;
        SaveSidebarChoice("automatic");
    }

    private void SaveSidebarChoice(string what)
    {
        try { App.UiSettings.Save(); }
        catch (Exception ex) { AppLog.Warn("Sidebar", LogEvents.ActionFailed, "Saving sidebar choice failed: " + ex.Message); }
        AppLog.Info("Sidebar", LogEvents.ActionOk, $"Sidebar {what}");
        SyncPaneMenu();
        ApplySidebarLayout();
    }

    private void SyncPaneMenu()
    {
        var s = App.UiSettings.Settings;
        PinPaneMenuItem.IsChecked = s.SidebarPinned;
        CollapsePaneMenuItem.IsChecked = !s.SidebarPinned && s.SidebarCollapsed;
        AutoPaneMenuItem.IsChecked = !s.SidebarPinned && !s.SidebarCollapsed;
    }

    // Square, gap-free pane with a 1 px divider on its right edge in every mode (the stock template rounds the split view and floats the overlay).
    private void DockPaneChrome()
    {
        _splitView ??= FindDescendant<SplitView>(NavView, "RootSplitView");
        if (_splitView is null) return;
        _splitView.CornerRadius = new CornerRadius(0);
        _splitView.BorderThickness = new Thickness(0);
        _paneRoot ??= FindDescendant<Grid>(_splitView, "PaneRoot");
        if (_paneRoot is not null)
        {
            _paneRoot.CornerRadius = new CornerRadius(0);
            _paneRoot.BorderThickness = new Thickness(0, 0, 1, 0);
            _paneRoot.BorderBrush = (Brush)Application.Current.Resources["DividerStrokeColorDefaultBrush"];
            _paneRoot.Translation = default;
            _paneRoot.Shadow = null;
        }
    }

    // Docked pane shows the window's Mica directly (one step darker than the content layer); an overlay needs an opaque surface, tinted like the Mica rather than neutral grey.
    private void UpdatePaneSurface(bool opening = false)
    {
        DockPaneChrome();
        if (_splitView is null) return;
        bool overlay = _sidebarMode != SidebarMode.Expanded && (opening || NavView.IsPaneOpen);
        _splitView.PaneBackground = overlay ? new SolidColorBrush(TintedSurface()) : new SolidColorBrush(Colors.Transparent);
    }

    private Color TintedSurface()
    {
        bool dark = RootGrid.ActualTheme == ElementTheme.Dark;
        Color baseColor = dark ? Color.FromArgb(255, 0x20, 0x1E, 0x24) : Color.FromArgb(255, 0xF3, 0xF1, 0xF5);
        Color accent;
        try { accent = new Windows.UI.ViewManagement.UISettings().GetColorValue(Windows.UI.ViewManagement.UIColorType.Accent); }
        catch { return baseColor; }
        double t = dark ? 0.10 : 0.06;
        byte Mix(byte a, byte b) => (byte)Math.Round(a + (b - a) * t);
        return Color.FromArgb(255, Mix(baseColor.R, accent.R), Mix(baseColor.G, accent.G), Mix(baseColor.B, accent.B));
    }

    private void OnSearchLauncherClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(CommandPalette.ShowAsync(this), nameof(CommandPalette.ShowAsync));

    // The whole title row drags the window; the sidebar toggle and the search launcher stay clickable.
    private void UpdateTitleBarPassthrough()
    {
        try
        {
            if (AppTitleBar.XamlRoot is null) return;
            double scale = AppTitleBar.XamlRoot.RasterizationScale;
            Windows.Graphics.RectInt32 Rect(FrameworkElement el)
            {
                var t = el.TransformToVisual(null).TransformPoint(new Windows.Foundation.Point(0, 0));
                return new Windows.Graphics.RectInt32((int)Math.Round(t.X * scale), (int)Math.Round(t.Y * scale), (int)Math.Round(el.ActualWidth * scale), (int)Math.Round(el.ActualHeight * scale));
            }
            Microsoft.UI.Input.InputNonClientPointerSource.GetForWindowId(AppWindow.Id)
                .SetRegionRects(Microsoft.UI.Input.NonClientRegionKind.Passthrough, [Rect(PaneToggleButton), Rect(SearchLauncher)]);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Sidebar", LogEvents.ActionFailed, "Title bar passthrough update failed: " + ex.Message);
        }
    }

    private void OnShellViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ViewModel.StreamStatusText)) UpdateStatusDot();
    }

    private void UpdateStatusDot()
    {
        string state = ViewModel.StreamStatusText;
        Color color = ViewModel.IsStreamLive ? Color.FromArgb(255, 34, 197, 94)
            : state.StartsWith("Reconnecting", StringComparison.Ordinal) || state.StartsWith("Connecting", StringComparison.Ordinal) ? Color.FromArgb(255, 245, 158, 11)
            : state.StartsWith("Error", StringComparison.Ordinal) ? Color.FromArgb(255, 229, 72, 77)
            : Color.FromArgb(255, 128, 128, 140);
        StatusDot.Fill = new SolidColorBrush(color);
    }

    private static T? FindDescendant<T>(DependencyObject root, string name) where T : FrameworkElement
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T match && match.Name == name) return match;
            if (FindDescendant<T>(child, name) is { } deeper) return deeper;
        }
        return null;
    }
}
