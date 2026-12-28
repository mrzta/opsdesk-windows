using System.Collections.Specialized;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Navigation;

namespace OpsDesk.App;

public sealed partial class MainWindow
{
    private const string AddModuleTag = "__add-module";

    private NavModule? _guest;
    private string _sidebarSignature = string.Empty;
    private bool _addModuleDialogOpen;

    private void InitSidebar()
    {
        ViewModel.AllHosts.CollectionChanged += OnHostsChangedForSidebar;
        App.Sidebar.Changed += QueueSidebarRebuild;
        App.Detection.Changed += QueueSidebarRebuild;
        RebuildSidebar();
    }

    // Runs once: an install that already had hosts before the module sidebar existed keeps every tool, as explicit pins the user can remove.
    private void MigrateLegacySidebar()
    {
        if (App.Sidebar.Settings.LegacyChecked) return;
        bool legacy = ViewModel.AllHosts.Count > 0 && !App.Detection.HasAny;
        App.Sidebar.Update(s =>
        {
            s.LegacyChecked = true;
            if (!legacy) return;
            foreach (NavModule m in NavModuleCatalog.All.Where(m => !m.IsCore && !s.IsHidden(m.Id)))
                s.Pin(m.Id);
        });
    }

    private void DisposeSidebar()
    {
        ViewModel.AllHosts.CollectionChanged -= OnHostsChangedForSidebar;
        App.Sidebar.Changed -= QueueSidebarRebuild;
        App.Detection.Changed -= QueueSidebarRebuild;
    }

    private void OnHostsChangedForSidebar(object? sender, NotifyCollectionChangedEventArgs e) => QueueSidebarRebuild();

    private void QueueSidebarRebuild() => DispatcherQueue.TryEnqueue(RebuildSidebar);

    // Rebuilds only when the set of visible modules changed, so selection and scroll position survive unrelated updates.
    private void RebuildSidebar()
    {
        NavVisibility nav = App.EvaluateNav();
        // The open page is always listed, so the sidebar shows where you are. It leaves the sidebar again with the page, unless the user keeps it.
        _guest = NavModuleCatalog.ForTag(_currentTag) is { } open && !nav.Visible.Contains(open) ? open : null;
        List<NavModule> visible = [.. NavModuleCatalog.All.Where(m => m == _guest || nav.Visible.Contains(m))];
        string signature = string.Join(',', visible.Select(m => m.Id));
        if (signature == _sidebarSignature) return;
        _sidebarSignature = signature;

        _suppressNavSelection = true;
        try
        {
            NavView.MenuItems.Clear();
            NavView.FooterMenuItems.Clear();

            AddSidebarSection("Monitor", NavSection.Watch, visible, withAddItem: false);
            AddSidebarSection("Workloads", NavSection.Workloads, visible, withAddItem: false);
            AddSidebarSection("Security & network", NavSection.SecurityNetwork, visible, withAddItem: false);
            bool canAdd = NavModuleCatalog.All.Any(m => !m.IsCore && !nav.Visible.Contains(m));
            AddSidebarSection("Access", NavSection.Connect, visible, withAddItem: canAdd);

            foreach (NavModule m in visible.Where(m => m.Section == NavSection.Footer && m.Id != "settings"))
                NavView.FooterMenuItems.Add(CreateNavItem(m.Title, m.Glyph, m.Tag, Array.Empty<NavModule>()));
        }
        finally
        {
            _suppressNavSelection = false;
        }

        SyncNavSelection(_currentTag);
        ReapplyAttention();
    }

    private void AddSidebarSection(string header, NavSection section, List<NavModule> visible, bool withAddItem)
    {
        List<NavModule> modules = visible.Where(m => m.Section == section).ToList();
        if (modules.Count == 0 && !withAddItem) return;

        // The first header sits right under the pane top, so it needs less of the 16 px header padding.
        var headerItem = new NavigationViewItemHeader { Content = header };
        if (NavView.MenuItems.Count == 0) headerItem.Margin = new Thickness(0, -10, 0, 0);
        NavView.MenuItems.Add(headerItem);
        var emittedGroups = new HashSet<string>();
        foreach (NavModule m in modules)
        {
            if (m.Group is null)
            {
                NavView.MenuItems.Add(CreateNavItem(m.Title, m.Glyph, m.Tag, m.IsCore ? Array.Empty<NavModule>() : new[] { m }));
            }
            else if (emittedGroups.Add(m.Group))
            {
                NavView.MenuItems.Add(CreateNavItem(m.Group, NavModuleCatalog.GroupGlyph(m.Group), NavModuleCatalog.GroupTag(m.Group) ?? m.Tag, modules.Where(x => x.Group == m.Group).ToList()));
            }
        }

        if (withAddItem)
        {
            var add = new NavigationViewItem { Content = "More pages…", Tag = AddModuleTag, SelectsOnInvoked = false, Icon = new FontIcon { Glyph = "\uE710" } };
            NavView.MenuItems.Add(add);
        }
    }

    private NavigationViewItem CreateNavItem(string title, string glyph, string tag, IReadOnlyList<NavModule> removable)
    {
        var item = new NavigationViewItem { Content = title, Tag = tag, Icon = new FontIcon { Glyph = glyph } };
        if (NavModuleCatalog.DescriptionFor(tag) is { } description)
        {
            ToolTipService.SetToolTip(item, description);
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(item, description);
        }
        if (removable.Count > 0)
        {
            var flyout = new MenuFlyout();
            foreach (NavModule module in removable)
            {
                string id = module.Id;
                if (module == _guest)
                {
                    var keep = new MenuFlyoutItem { Text = "Keep in sidebar" };
                    keep.Click += (_, _) => App.Sidebar.Pin(id);
                    flyout.Items.Add(keep);
                    continue;
                }
                var entry = new MenuFlyoutItem { Text = removable.Count == 1 ? "Remove from sidebar" : $"Remove {module.Title} from sidebar" };
                entry.Click += (_, _) =>
                {
                    AppLog.Info("Sidebar", LogEvents.ActionOk, $"Module removed from sidebar: {id}");
                    App.Sidebar.Hide(id);
                };
                flyout.Items.Add(entry);
            }
            item.ContextFlyout = flyout;
        }
        return item;
    }

    private void OnNavItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (args.InvokedItemContainer?.Tag is AddModuleTag)
            UiSafe.Fire(ShowAddModuleDialogAsync(), nameof(ShowAddModuleDialogAsync));
    }

    private async Task ShowAddModuleDialogAsync()
    {
        if (_addModuleDialogOpen || RootGrid.XamlRoot is null) return;
        _addModuleDialogOpen = true;
        try
        {
            var list = new StackPanel { Spacing = 6, MinWidth = 380, Padding = new Thickness(0, 2, 18, 2) };
            var empty = new TextBlock { Text = "Every page is already in the sidebar.", Opacity = 0.7 };

            ContentDialog? dialog = null;
            void Refill()
            {
                list.Children.Clear();
                List<NavAddable> addable = App.EvaluateNav().Addable.OrderBy(a => a.Reason is "Not detected on any host" or "Removed from the sidebar" ? 1 : 0).ToList();
                if (addable.Count == 0) list.Children.Add(empty);
                foreach (NavAddable a in addable)
                {
                    var row = new Grid { ColumnSpacing = 14 };
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Spacing = 2 };
                    text.Children.Add(new TextBlock { Text = a.Module.Group is null ? a.Module.Title : $"{a.Module.Group}: {a.Module.Title}", TextTrimming = TextTrimming.CharacterEllipsis });
                    string about = a.Reason == "Not detected on any host" ? NavModuleCatalog.DescriptionFor(a.Module.Tag) ?? a.Reason : a.Reason;
                    text.Children.Add(new TextBlock { Text = about, FontSize = 12, Opacity = 0.7, TextTrimming = TextTrimming.CharacterEllipsis });
                    var pin = new Button { Content = "Show in sidebar", VerticalAlignment = VerticalAlignment.Center };
                    string id = a.Module.Id;
                    pin.Click += (_, _) =>
                    {
                        AppLog.Info("Sidebar", LogEvents.ActionOk, $"Module pinned to sidebar: {id}");
                        App.Sidebar.Pin(id);
                        Refill();
                    };
                    var open = new Button { Content = "Open", VerticalAlignment = VerticalAlignment.Center };
                    Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(open, $"Open {a.Module.Title}");
                    open.Click += (_, _) =>
                    {
                        dialog?.Hide();
                        NavigateTo(a.Module.Tag);
                    };
                    var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                    buttons.Children.Add(open);
                    buttons.Children.Add(pin);
                    Grid.SetColumn(buttons, 1);
                    row.Children.Add(text);
                    row.Children.Add(buttons);
                    list.Children.Add(new Border
                    {
                        Style = (Style)Application.Current.Resources["RowBorderStyle"],
                        Child = row
                    });
                }
            }

            Refill();
            dialog = new ContentDialog
            {
                XamlRoot = RootGrid.XamlRoot,
                Title = "More pages",
                CloseButtonText = "Close",
                DefaultButton = ContentDialogButton.Close,
                Content = new ScrollViewer
                {
                    Content = list,
                    MaxHeight = 420,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
                }
            };
            await DialogGate.ShowAsync(dialog);
        }
        finally
        {
            _addModuleDialogOpen = false;
        }
    }

    private NavigationViewItem? FindNavItem(string tag) =>
        NavView.MenuItems.Concat(NavView.FooterMenuItems)
            .OfType<NavigationViewItem>()
            .FirstOrDefault(i => string.Equals(i.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase));

    private static string SidebarTagFor(string tag)
    {
        if (NavModuleCatalog.GroupFor(tag) is { } group && NavModuleCatalog.GroupTag(group) is { } hubTag) return hubTag;
        NavModule? module = NavModuleCatalog.ForTag(tag);
        return module is null ? tag : module.Tag;
    }
}
