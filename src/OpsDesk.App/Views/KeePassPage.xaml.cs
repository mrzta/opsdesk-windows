using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.Core.Secrets;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class KeePassPage : Page
{
    private const string Mask = "••••••••••";
    private const int DefaultRenderLimit = 200;

    private List<KeePassEntrySummary> _allSummaries = [];
    private int _renderLimit = DefaultRenderLimit;
    private bool _loading;
    private bool _suppressFilters;
    private bool _formInitialized;
    private string _loadedDbPath = string.Empty;

    public KeePassPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        InitFilterCombos();

        Loaded += (_, _) => UiSafe.Fire(OnLoadedCore(), "KeePassLoaded");
        Unloaded += (_, _) => App.KeePass.Changed -= OnChanged;
    }

    private async Task OnLoadedCore()
    {
        {
            App.KeePass.Changed -= OnChanged;
            App.KeePass.Changed += OnChanged;
            PageKit.PopulateContextNav(ContextNavHost, "keepass", XamlRoot);
            // PATH/file probes run off the UI thread, and once for the whole Loaded pass.
            KeePassCliStatus env = await Task.Run(() => App.KeePass.CheckEnvironment());

            if (!_formInitialized || !string.Equals(_loadedDbPath, App.KeePass.Settings.DbPath, StringComparison.OrdinalIgnoreCase))
            {
                _allSummaries = [];
                RefreshForm(env);
                _formInitialized = true;
                _loadedDbPath = App.KeePass.Settings.DbPath;
            }
            else
            {
                UpdateStatus();
                UpdateEnvironmentBanner(env);
            }

            if (App.KeePass.IsConfigured
                && env.Found
                && env.DbFileExists
                && env.KeyFileExists
                && (App.KeePass.IsUnlocked || App.KeePass.HasMasterRemembered)
                && _allSummaries.Count == 0)
            {
                await LoadEntriesAsync(forceRefresh: false);
            }
            else if (_allSummaries.Count == 0)
            {
                RenderEntries();
            }
        }
    }

    private void InitFilterCombos()
    {
        _suppressFilters = true;
        PageKit.ShowEmptyCombo(GroupCombo, "All groups");
        RebuildTypeCombo(0, 0, 0, 0);
        _suppressFilters = false;
    }

    private void OnChanged() => DispatcherQueue.TryEnqueue(() =>
    {
        UpdateStatus();
        UpdateEnvironmentBanner();
    });

    private void RefreshForm(KeePassCliStatus? env = null)
    {
        var kp = App.KeePass;
        DbBox.Text = kp.Settings.DbPath;
        KeyBox.Text = kp.Settings.KeyFilePath ?? string.Empty;
        CliBox.Text = kp.Settings.CliPath ?? string.Empty;
        DefaultCheck.IsChecked = kp.Settings.RememberMaster;
        UpdateStatus();
        UpdateEnvironmentBanner(env);
    }

    private void UpdateEnvironmentBanner(KeePassCliStatus? known = null)
    {
        KeePassCliStatus env = known ?? App.KeePass.CheckEnvironment();
        CliBox.PlaceholderText = env.Found
            ? $"Auto-detected: {env.ResolvedPath}"
            : "keepassxc-cli.exe path (not auto-detected)";
        CliHintText.Text = env.Found
            ? $"CLI: {env.ResolvedPath}"
            : "CLI: keepassxc-cli not found";

        if (!env.Found)
        {
            EnvWarningBar.Title = "KeePassXC CLI not found";
            EnvWarningBar.Message = env.IsCustomPath
                ? $"Custom path '{env.ResolvedPath}' does not exist. Update the path below or clear it to auto-detect."
                : "Install KeePassXC (e.g. 'winget install KeePassXCTeam.KeePassXC') or set the path to keepassxc-cli.exe below.";
            EnvWarningBar.Severity = InfoBarSeverity.Warning;
            EnvWarningBar.IsOpen = true;
            SettingsExpander.IsExpanded = true;
        }
        else if (App.KeePass.IsConfigured && !env.DbFileExists)
        {
            EnvWarningBar.Title = "Database file not found";
            EnvWarningBar.Message = $"'{App.KeePass.Settings.DbPath}' does not exist on disk. Upload or link an existing .kdbx file.";
            EnvWarningBar.Severity = InfoBarSeverity.Error;
            EnvWarningBar.IsOpen = true;
            SettingsExpander.IsExpanded = true;
        }
        else if (App.KeePass.IsConfigured && !env.KeyFileExists)
        {
            EnvWarningBar.Title = "Key file not found";
            EnvWarningBar.Message = $"'{App.KeePass.Settings.KeyFilePath}' does not exist on disk. Browse for the key file or clear it.";
            EnvWarningBar.Severity = InfoBarSeverity.Error;
            EnvWarningBar.IsOpen = true;
            SettingsExpander.IsExpanded = true;
        }
        else
        {
            EnvWarningBar.IsOpen = false;
        }
    }

    private void UpdateStatus()
    {
        var kp = App.KeePass;
        (string text, string key) = !kp.IsConfigured ? ("NO DATABASE", "Muted")
            : kp.IsUnlocked ? ("UNLOCKED", "Good")
            : kp.HasMasterRemembered ? ("LOCKED · DEFAULT SAVED", "Warn")
            : ("LOCKED", "Warn");
        StatusChipText.Text = text;
        StatusChipText.Foreground = key switch { "Good" => PageKit.Good, "Warn" => PageKit.Warn, _ => PageKit.Muted };
        StatusChip.Background = (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"];

        VaultBar.Visibility = kp.IsConfigured ? Visibility.Visible : Visibility.Collapsed;
        RefreshBtn.IsEnabled = kp.IsConfigured && !_loading;
        LockBtn.IsEnabled = kp.IsUnlocked;

        if (kp.IsConfigured)
        {
            string fileName = Path.GetFileName(kp.Settings.DbPath);
            VaultTitleText.Text = string.IsNullOrEmpty(fileName) ? kp.Settings.DbPath : fileName;

            if (_allSummaries.Count > 0)
            {
                var active = _allSummaries.Where(e => !e.IsInRecycleBin).ToList();
                int groups = active.Select(e => e.GroupPath).Where(g => g.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                int withPw = active.Count(e => e.HasPassword == true);
                int withAtt = active.Count(e => e.AttachmentCount > 0);
                var parts = new List<string> { $"{active.Count} entries" };
                if (groups > 0) parts.Add($"{groups} groups");
                if (active.Any(e => e.HasPassword.HasValue)) parts.Add($"{withPw} passwords");
                if (withAtt > 0) parts.Add($"{withAtt} with files");
                VaultSubtitleText.Text = string.Join(" · ", parts);
            }
            else if (kp.IsUnlocked)
            {
                VaultSubtitleText.Text = "Unlocked — click Refresh to load entries.";
            }
            else if (kp.HasMasterRemembered)
            {
                VaultSubtitleText.Text = "Saved default password ready — loading automatically.";
            }
            else
            {
                VaultSubtitleText.Text = kp.Settings.KeyFilePath is { Length: > 0 }
                    ? "Locked (key file attached) — enter master password or unlock below."
                    : "Locked — enter master password below to browse entries.";
            }
        }

        bool showQuickUnlock = kp.IsConfigured && !kp.IsUnlocked && !kp.HasMasterRemembered;
        QuickUnlockCard.Visibility = showQuickUnlock ? Visibility.Visible : Visibility.Collapsed;

        if (!kp.IsConfigured)
            SettingsExpander.IsExpanded = true;
    }

    private async Task<string?> PickAsync(params string[] types)
    {
        if (App.MainWindowInstance is null) return null;
        var picker = new FileOpenPicker();
        foreach (string t in types) picker.FileTypeFilter.Add(t);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        return (await picker.PickSingleFileAsync())?.Path;
    }

    private void OnUploadClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadClickCore(sender, e), nameof(OnUploadClick));

    private async Task OnUploadClickCore(object sender, RoutedEventArgs e)
    {
        string? src = await PickAsync(".kdbx");
        if (src is null) return;

        string dir = OpsDesk.Core.AppDataPaths.Combine("keepass");
        Directory.CreateDirectory(dir);
        string dest = Path.Combine(dir, Path.GetFileName(src));
        try
        {
            File.Copy(src, dest, overwrite: true);
            DbBox.Text = dest;
            Message.Text = $"Copied into OpsDesk storage: {dest}";
            UpdateEnvironmentBanner();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message.Text = "Could not copy the database: " + ex.Message;
        }
    }

    private void OnLinkClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnLinkClickCore(sender, e), nameof(OnLinkClick));

    private async Task OnLinkClickCore(object sender, RoutedEventArgs e)
    {
        if (await PickAsync(".kdbx") is { } path)
        {
            DbBox.Text = path;
            UpdateEnvironmentBanner();
        }
    }

    private void OnKeyBrowseClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnKeyBrowseClickCore(sender, e), nameof(OnKeyBrowseClick));

    private async Task OnKeyBrowseClickCore(object sender, RoutedEventArgs e)
    {
        if (await PickAsync("*") is { } path)
        {
            KeyBox.Text = path;
            UpdateEnvironmentBanner();
        }
    }

    private void OnKeyClearClick(object sender, RoutedEventArgs e)
    {
        KeyBox.Text = string.Empty;
        UpdateEnvironmentBanner();
    }

    private void OnCliBrowseClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCliBrowseClickCore(sender, e), nameof(OnCliBrowseClick));

    private async Task OnCliBrowseClickCore(object sender, RoutedEventArgs e)
    {
        if (await PickAsync(".exe", "*") is { } path)
        {
            CliBox.Text = path;
            UpdateEnvironmentBanner();
        }
    }

    private void OnToggleSettingsClick(object sender, RoutedEventArgs e) =>
        SettingsExpander.IsExpanded = !SettingsExpander.IsExpanded;

    private void OnQuickMasterKeyDown(object sender, KeyRoutedEventArgs e) => UiSafe.Fire(OnQuickMasterKeyDownCore(sender, e), nameof(OnQuickMasterKeyDown));

    private async Task OnQuickMasterKeyDownCore(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            await UnlockAndLoadAsync(QuickMasterBox, QuickRememberCheck.IsChecked == true, QuickUnlockError);
        }
    }

    private void OnSettingsMasterKeyDown(object sender, KeyRoutedEventArgs e) => UiSafe.Fire(OnSettingsMasterKeyDownCore(sender, e), nameof(OnSettingsMasterKeyDown));

    private async Task OnSettingsMasterKeyDownCore(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            await SaveAndUnlockAsync(unlockToo: true);
        }
    }

    private void OnQuickUnlockClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(UnlockAndLoadAsync(QuickMasterBox, QuickRememberCheck.IsChecked == true, QuickUnlockError), nameof(OnQuickUnlockClick));

    private void OnSaveClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(SaveAndUnlockAsync(unlockToo: true), nameof(OnSaveClick));

    private void OnSaveOnlyClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(DbBox.Text))
        {
            Message.Text = "Upload or link a database first.";
            return;
        }

        App.KeePass.Configure(DbBox.Text, KeyBox.Text, CliBox.Text);
        _loadedDbPath = App.KeePass.Settings.DbPath;
        _allSummaries = [];
        UpdateEnvironmentBanner();
        UpdateStatus();
        RenderEntries();
        Message.Text = "Database settings saved.";
    }

    private async Task SaveAndUnlockAsync(bool unlockToo)
    {
        var kp = App.KeePass;
        if (string.IsNullOrWhiteSpace(DbBox.Text))
        {
            Message.Text = "Upload or link a database first.";
            return;
        }

        kp.Configure(DbBox.Text, KeyBox.Text, CliBox.Text);
        _loadedDbPath = kp.Settings.DbPath;
        _allSummaries = [];
        EntriesPanel.Children.Clear();
        UpdateEnvironmentBanner();

        if (!unlockToo || (string.IsNullOrEmpty(MasterBox.Password) && string.IsNullOrWhiteSpace(KeyBox.Text)))
        {
            Message.Text = "Saved. Enter the master password (or attach a key file) to unlock.";
            UpdateStatus();
            RenderEntries();
            return;
        }

        await UnlockAndLoadAsync(MasterBox, DefaultCheck.IsChecked == true, Message);
    }

    private async Task UnlockAndLoadAsync(PasswordBox passwordBox, bool remember, TextBlock feedback)
    {
        KeePassCliStatus env = App.KeePass.CheckEnvironment();
        if (!env.Found || !env.DbFileExists || !env.KeyFileExists)
        {
            UpdateEnvironmentBanner();
            feedback.Text = !env.Found ? "keepassxc-cli was not found."
                : !env.DbFileExists ? "Configured database file was not found."
                : "Configured key file was not found.";
            return;
        }

        feedback.Text = "Unlocking…";
        Busy.Visibility = Visibility.Visible;
        try
        {
            var (ok, msg) = await App.KeePass.UnlockAsync(passwordBox.Password, remember);
            feedback.Text = msg;
            if (ok)
            {
                passwordBox.Password = string.Empty;
                DefaultCheck.IsChecked = App.KeePass.Settings.RememberMaster;
                SettingsExpander.IsExpanded = false;
                await LoadEntriesAsync(forceRefresh: false);
            }
        }
        catch (KeePassException ex)
        {
            feedback.Text = ex.Message;
            ShowEntriesBar("Could not unlock KeePass", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
            UpdateStatus();
        }
    }

    private void OnLockClick(object sender, RoutedEventArgs e)
    {
        App.KeePass.Lock();
        _allSummaries = [];
        InitFilterCombos();
        RecycleCheck.Visibility = Visibility.Collapsed;
        Message.Text = "Locked.";
        QuickUnlockError.Text = string.Empty;
        UpdateStatus();
        RenderEntries();
    }

    private void OnForgetClick(object sender, RoutedEventArgs e)
    {
        App.KeePass.Forget();
        _allSummaries = [];
        InitFilterCombos();
        RecycleCheck.Visibility = Visibility.Collapsed;
        DefaultCheck.IsChecked = false;
        Message.Text = "Default password removed and session locked.";
        UpdateStatus();
        RenderEntries();
    }

    private void OnLoadClick(object sender, RoutedEventArgs e) => UiSafe.Fire(LoadEntriesAsync(forceRefresh: true), nameof(OnLoadClick));

    private async Task LoadEntriesAsync(bool forceRefresh)
    {
        if (_loading) return;
        if (!App.KeePass.IsConfigured)
        {
            Message.Text = "Upload or link a database first.";
            return;
        }

        _loading = true;
        _renderLimit = DefaultRenderLimit;
        Busy.Visibility = Visibility.Visible;
        RefreshBtn.IsEnabled = false;
        try
        {
            _allSummaries = (await App.KeePass.ListEntrySummariesAsync(includeRecycleBin: true, forceRefresh: forceRefresh)).ToList();
            EntriesStatusBar.IsOpen = false;
            PopulateFilterCombos();

            int activeCount = _allSummaries.Count(e => !e.IsInRecycleBin);
            Message.Text = $"Loaded {activeCount} entries.";
            QuickUnlockError.Text = string.Empty;
            if (activeCount > 0 || _allSummaries.Count > 0)
                SettingsExpander.IsExpanded = false;

            RenderEntries();
        }
        catch (KeePassException ex)
        {
            Message.Text = ex.Message;
            ShowEntriesBar("Could not load KeePass entries", ex.Message, InfoBarSeverity.Error);
            RenderEntries();
        }
        finally
        {
            _loading = false;
            Busy.Visibility = Visibility.Collapsed;
            UpdateStatus();
        }
    }

    private void PopulateFilterCombos()
    {
        _suppressFilters = true;
        try
        {
            bool includeRecycle = RecycleCheck.IsChecked == true;
            bool hasRecycle = _allSummaries.Any(e => e.IsInRecycleBin);
            RecycleCheck.Visibility = hasRecycle ? Visibility.Visible : Visibility.Collapsed;

            List<KeePassEntrySummary> pool = _allSummaries
                .Where(e => includeRecycle || !e.IsInRecycleBin)
                .ToList();

            string? previousGroup = (GroupCombo.SelectedItem as ComboBoxItem)?.Tag as string;
            GroupCombo.Items.Clear();

            if (pool.Count == 0)
            {
                PageKit.ShowEmptyCombo(GroupCombo, "All groups");
                RebuildTypeCombo(0, 0, 0, 0);
                return;
            }

            GroupCombo.IsEnabled = true;
            ToolTipService.SetToolTip(GroupCombo, null);
            GroupCombo.Items.Add(new ComboBoxItem { Content = $"All groups ({pool.Count})", Tag = "__ALL__" });

            var groups = pool
                .GroupBy(e => e.GroupPath, StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .ToList();

            int selectIdx = 0;
            foreach (var g in groups)
            {
                string label = string.IsNullOrEmpty(g.Key) ? "(Top level)" : g.Key;
                string tag = string.IsNullOrEmpty(g.Key) ? "__ROOT__" : g.Key;
                GroupCombo.Items.Add(new ComboBoxItem { Content = $"{label} ({g.Count()})", Tag = tag });
                if (string.Equals(previousGroup, tag, StringComparison.OrdinalIgnoreCase))
                    selectIdx = GroupCombo.Items.Count - 1;
            }
            GroupCombo.SelectedIndex = selectIdx;

            int pwCount = pool.Count(e => e.HasPassword == true);
            int notesCount = pool.Count(e => e.HasPassword == false || e.HasNotes);
            int attCount = pool.Count(e => e.AttachmentCount > 0);
            RebuildTypeCombo(pool.Count, pwCount, notesCount, attCount);
        }
        finally
        {
            _suppressFilters = false;
        }
    }

    private void RebuildTypeCombo(int total, int pwCount, int notesCount, int attCount)
    {
        string? prevType = (TypeCombo.SelectedItem as ComboBoxItem)?.Tag as string;
        TypeCombo.Items.Clear();

        if (total == 0)
        {
            PageKit.ShowEmptyCombo(TypeCombo, "All types");
            return;
        }

        TypeCombo.IsEnabled = true;
        ToolTipService.SetToolTip(TypeCombo, null);
        TypeCombo.Items.Add(new ComboBoxItem { Content = $"All types ({total})", Tag = "all" });
        TypeCombo.Items.Add(new ComboBoxItem { Content = $"Passwords ({pwCount})", Tag = "password" });
        TypeCombo.Items.Add(new ComboBoxItem { Content = $"Notes / Keys ({notesCount})", Tag = "notes" });
        TypeCombo.Items.Add(new ComboBoxItem { Content = $"Attachments ({attCount})", Tag = "attachments" });

        int idx = 0;
        for (int i = 0; i < TypeCombo.Items.Count; i++)
        {
            if (TypeCombo.Items[i] is ComboBoxItem { Tag: string t } && t == prevType)
            {
                idx = i;
                break;
            }
        }
        TypeCombo.SelectedIndex = idx;
    }

    private void OnFilterChanged(object sender, TextChangedEventArgs e)
    {
        _renderLimit = DefaultRenderLimit;
        RenderEntries();
    }

    private void OnGroupOrTypeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressFilters || EntriesPanel is null) return;
        _renderLimit = DefaultRenderLimit;
        RenderEntries();
    }

    private void OnRecycleToggleChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressFilters || EntriesPanel is null) return;
        _renderLimit = DefaultRenderLimit;
        PopulateFilterCombos();
        RenderEntries();
    }

    private void RenderEntries()
    {
        if (EntriesPanel is null) return;
        EntriesPanel.Children.Clear();

        if (!App.KeePass.IsConfigured)
        {
            EntriesCountText.Text = string.Empty;
            EntriesPanel.Children.Add(PageKit.Card(PageKit.Text("Upload or link a .kdbx database in Settings above to inspect your KeePass entries.", 13, fg: PageKit.Muted)));
            return;
        }

        if (_allSummaries.Count == 0)
        {
            EntriesCountText.Text = string.Empty;
            string hint = App.KeePass.IsUnlocked
                ? "No entries loaded yet — click Refresh above."
                : "Unlock your database above to load entries.";
            EntriesPanel.Children.Add(PageKit.Card(PageKit.Text(hint, 13, fg: PageKit.Muted)));
            return;
        }

        bool includeRecycle = RecycleCheck.IsChecked == true;
        string groupTag = (GroupCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "__ALL__";
        string typeTag = (TypeCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "all";
        string[] words = FilterBox.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        IEnumerable<KeePassEntrySummary> query = _allSummaries;
        if (!includeRecycle)
            query = query.Where(e => !e.IsInRecycleBin);

        if (groupTag == "__ROOT__")
            query = query.Where(e => string.IsNullOrEmpty(e.GroupPath));
        else if (groupTag != "__ALL__")
            query = query.Where(e => string.Equals(e.GroupPath, groupTag, StringComparison.OrdinalIgnoreCase));

        query = typeTag switch
        {
            "password" => query.Where(e => e.HasPassword == true),
            "notes" => query.Where(e => e.HasPassword == false || e.HasNotes),
            "attachments" => query.Where(e => e.AttachmentCount > 0),
            _ => query
        };

        if (words.Length > 0)
        {
            query = query.Where(e => words.All(w =>
                e.Title.Contains(w, StringComparison.OrdinalIgnoreCase)
                || e.GroupPath.Contains(w, StringComparison.OrdinalIgnoreCase)
                || e.FullPath.Contains(w, StringComparison.OrdinalIgnoreCase)
                || e.UserName.Contains(w, StringComparison.OrdinalIgnoreCase)
                || e.Url.Contains(w, StringComparison.OrdinalIgnoreCase)
                || e.AttachmentNames.Any(a => a.Contains(w, StringComparison.OrdinalIgnoreCase))));
        }

        List<KeePassEntrySummary> matching = query.ToList();
        int totalVisiblePool = _allSummaries.Count(e => includeRecycle || !e.IsInRecycleBin);
        int groupCount = matching.Select(e => e.GroupPath).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        EntriesCountText.Text = matching.Count == totalVisiblePool
            ? $"{matching.Count} entries · {groupCount} group(s)"
            : $"Showing {matching.Count} of {totalVisiblePool} entries";

        if (matching.Count == 0)
        {
            EntriesPanel.Children.Add(PageKit.Card(PageKit.Text("No KeePass entries match the current search or filter.", 13, fg: PageKit.Muted)));
            return;
        }

        bool showGroupedHeaders = groupTag == "__ALL__" && groupCount > 1;
        string? lastGroupHeader = null;
        int rendered = 0;

        foreach (KeePassEntrySummary item in matching.Take(_renderLimit))
        {
            if (showGroupedHeaders)
            {
                string groupHeader = item.IsInRecycleBin
                    ? (string.IsNullOrEmpty(item.GroupPath) ? "Recycle Bin" : item.GroupPath)
                    : (string.IsNullOrEmpty(item.GroupPath) ? "Top level" : item.GroupPath);

                if (!string.Equals(lastGroupHeader, groupHeader, StringComparison.OrdinalIgnoreCase))
                {
                    lastGroupHeader = groupHeader;
                    int countInGroup = matching.Count(m =>
                    {
                        string g = m.IsInRecycleBin
                            ? (string.IsNullOrEmpty(m.GroupPath) ? "Recycle Bin" : m.GroupPath)
                            : (string.IsNullOrEmpty(m.GroupPath) ? "Top level" : m.GroupPath);
                        return string.Equals(g, groupHeader, StringComparison.OrdinalIgnoreCase);
                    });

                    var headerRow = new StackPanel
                    {
                        Orientation = Orientation.Horizontal,
                        Spacing = 8,
                        Margin = new Thickness(2, rendered == 0 ? 2 : 10, 0, 2)
                    };
                    headerRow.Children.Add(new FontIcon { Glyph = "\uE8B7", FontSize = 13, Foreground = PageKit.Muted });
                    headerRow.Children.Add(PageKit.Text($"{groupHeader} · {countInGroup}", 12, true, item.IsInRecycleBin ? PageKit.Warn : PageKit.Muted));
                    EntriesPanel.Children.Add(headerRow);
                }
            }

            EntriesPanel.Children.Add(BuildRow(item, showGroupBadge: !showGroupedHeaders && !string.IsNullOrEmpty(item.GroupPath)));
            rendered++;
        }

        if (matching.Count > _renderLimit)
        {
            var showMore = new Button
            {
                Content = $"Show all {matching.Count} matching entries (currently showing {_renderLimit})",
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 8, 0, 4)
            };
            showMore.Click += (_, _) =>
            {
                _renderLimit = int.MaxValue;
                RenderEntries();
            };
            EntriesPanel.Children.Add(showMore);
        }
    }

    private UIElement BuildRow(KeePassEntrySummary item, bool showGroupBadge)
    {
        string entry = item.FullPath;

        var titleText = new TextBlock
        {
            Text = item.Title,
            FontSize = 13,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        ToolTipService.SetToolTip(titleText, entry);

        var titleLine = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        titleLine.Children.Add(titleText);

        if (item.HasPassword == true)
            titleLine.Children.Add(MakePill("Password", PageKit.Good));
        if (item.HasNotes)
            titleLine.Children.Add(MakePill("Notes", PageKit.Muted));
        if (item.AttachmentCount > 0)
        {
            string attTip = string.Join(", ", item.AttachmentNames);
            titleLine.Children.Add(MakePill($"{item.AttachmentCount} file{(item.AttachmentCount == 1 ? "" : "s")}", PageKit.Warn, attTip));
        }
        if (item.CustomAttributeCount > 0)
            titleLine.Children.Add(MakePill($"{item.CustomAttributeCount} field{(item.CustomAttributeCount == 1 ? "" : "s")}", PageKit.Muted));
        if (showGroupBadge)
            titleLine.Children.Add(MakePill(item.GroupPath, PageKit.Muted));
        if (item.IsInRecycleBin)
            titleLine.Children.Add(MakePill("Recycle Bin", PageKit.Warn));

        var leftStack = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
        leftStack.Children.Add(titleLine);

        var subParts = new List<string>();
        if (!string.IsNullOrEmpty(item.UserName)) subParts.Add(item.UserName);
        if (!string.IsNullOrEmpty(item.Url)) subParts.Add(item.Url);
        if (item.AttachmentNames.Count > 0) subParts.Add(string.Join(", ", item.AttachmentNames.Take(2)) + (item.AttachmentNames.Count > 2 ? $" (+{item.AttachmentNames.Count - 2})" : ""));
        if (subParts.Count > 0)
        {
            leftStack.Children.Add(new TextBlock
            {
                Text = string.Join(" · ", subParts),
                FontSize = 11.5,
                Foreground = PageKit.Muted,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
        }

        // Inline reveal strip sits beneath metadata so long tokens never squeeze the entry title.
        var defaultSecretFg = (Brush)Application.Current.Resources["TextFillColorPrimaryBrush"];
        var secretText = new TextBlock
        {
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
            Foreground = defaultSecretFg
        };
        var secretBar = new Border
        {
            Style = (Style)Application.Current.Resources["RowBorderStyle"],
            Visibility = Visibility.Collapsed,
            Margin = new Thickness(0, 2, 0, 0),
            Child = secretText
        };
        leftStack.Children.Add(secretBar);

        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            VerticalAlignment = VerticalAlignment.Center
        };

        if (item.HasPassword != false)
        {
            var eyeLabel = new TextBlock { Text = "Reveal", FontSize = 12 };
            var eye = new Button
            {
                Content = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Spacing = 5,
                    Children = { new FontIcon { Glyph = "\uE7B3", FontSize = 13 }, eyeLabel }
                },
                Padding = new Thickness(9, 4, 9, 4)
            };
            ToolTipService.SetToolTip(eye, "Reveal or hide password inline (auto-hides after 15 s)");

            var copy = new Button
            {
                Content = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Spacing = 5,
                    Children =
                    {
                        new FontIcon { Glyph = "\uE8C8", FontSize = 13 },
                        new TextBlock { Text = "Copy", FontSize = 12 }
                    }
                },
                Padding = new Thickness(9, 4, 9, 4)
            };
            ToolTipService.SetToolTip(copy, "Copy password (auto-clears clipboard in 30 s)");

            bool revealed = false;
            var hideTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };

            void HideSecret()
            {
                hideTimer.Stop();
                revealed = false;
                secretText.Text = string.Empty;
                secretBar.Visibility = Visibility.Collapsed;
                eyeLabel.Text = "Reveal";
            }

            hideTimer.Tick += (_, _) => HideSecret();

            eye.Click += (_, _) => UiSafe.Fire(RevealAsync(), "KeePassReveal");
            async Task RevealAsync()
            {
                if (revealed)
                {
                    HideSecret();
                    return;
                }

                eye.IsEnabled = false;
                secretText.Text = "Loading…";
                secretText.Foreground = PageKit.Muted;
                secretBar.Visibility = Visibility.Visible;
                try
                {
                    KeePassEntryDetails details = await App.KeePass.GetEntryDetailsAsync(entry);
                    revealed = true;
                    eyeLabel.Text = "Hide";

                    if (!string.IsNullOrEmpty(details.Password))
                    {
                        secretText.Text = details.Password;
                        secretText.Foreground = defaultSecretFg;
                        hideTimer.Start();
                    }
                    else
                    {
                        secretText.Text = !string.IsNullOrEmpty(details.Notes) || details.Attachments.Count > 0 || details.CustomAttributes.Count > 0
                            ? "(no Password value — click Details for Notes, custom fields, or attachments)"
                            : "(no password set on this entry)";
                        secretText.Foreground = PageKit.Warn;
                        hideTimer.Start();
                    }
                }
                catch (KeePassException ex)
                {
                    HideSecret();
                    Message.Text = ex.Message;
                    ShowEntriesBar("Could not read KeePass entry", ex.Message, InfoBarSeverity.Error);
                }
                finally
                {
                    eye.IsEnabled = true;
                }
            }

            copy.Click += (_, _) => UiSafe.Fire(CopyPasswordAsync(), "KeePassCopy");
            async Task CopyPasswordAsync()
            {
                try
                {
                    string? pw = await App.KeePass.GetPasswordAsync(entry);
                    if (string.IsNullOrEmpty(pw))
                    {
                        string note = $"'{item.Title}' has no Password value set — click Details to view Notes or attachments.";
                        Message.Text = note;
                        ShowEntriesBar("Nothing to copy", note, InfoBarSeverity.Warning);
                        return;
                    }

                    CopyWithAutoClear(pw);
                    string okMsg = $"Copied '{item.Title}' password. Clipboard clears in 30 s.";
                    Message.Text = okMsg;
                    ShowEntriesBar("Copied", okMsg, InfoBarSeverity.Success);
                }
                catch (KeePassException ex)
                {
                    Message.Text = ex.Message;
                    ShowEntriesBar("Could not copy KeePass secret", ex.Message, InfoBarSeverity.Error);
                }
            }

            actions.Children.Add(eye);
            actions.Children.Add(copy);
        }
        else if (item.HasNotes)
        {
            var copyNotesBtn = new Button
            {
                Content = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Spacing = 5,
                    Children =
                    {
                        new FontIcon { Glyph = "\uE8C8", FontSize = 13 },
                        new TextBlock { Text = "Copy notes", FontSize = 12 }
                    }
                },
                Padding = new Thickness(9, 4, 9, 4)
            };
            ToolTipService.SetToolTip(copyNotesBtn, "Copy Notes content (auto-clears clipboard in 30 s)");
            copyNotesBtn.Click += (_, _) => UiSafe.Fire(CopyNotesAsync(), "KeePassCopyNotes");
            async Task CopyNotesAsync()
            {
                copyNotesBtn.IsEnabled = false;
                try
                {
                    KeePassEntryDetails d = await App.KeePass.GetEntryDetailsAsync(entry);
                    if (string.IsNullOrEmpty(d.Notes))
                    {
                        ShowEntriesBar("No notes", $"'{item.Title}' has empty Notes.", InfoBarSeverity.Informational);
                        return;
                    }
                    CopyWithAutoClear(d.Notes);
                    ShowEntriesBar("Copied Notes", $"Copied '{item.Title}' notes. Clipboard clears in 30 s.", InfoBarSeverity.Success);
                }
                catch (KeePassException ex)
                {
                    ShowEntriesBar("Could not read KeePass notes", ex.Message, InfoBarSeverity.Error);
                }
                finally
                {
                    copyNotesBtn.IsEnabled = true;
                }
            }
            actions.Children.Add(copyNotesBtn);
        }

        var detailsBtn = new Button
        {
            Content = item.AttachmentCount > 0 ? "View / Export" : "Details",
            FontSize = 12,
            Padding = new Thickness(9, 4, 9, 4)
        };
        if (item.HasPassword == false)
            detailsBtn.Style = (Style)Application.Current.Resources["AccentButtonStyle"];
        ToolTipService.SetToolTip(detailsBtn, "Inspect Title, Username, Password, URL, Notes, Custom Fields & Attachments");
        detailsBtn.Click += (_, _) => UiSafe.Fire(ShowEntryDetailsDialogAsync(entry), "KeePassDetails");
        actions.Children.Add(detailsBtn);

        var grid = new Grid { ColumnSpacing = 12, Padding = new Thickness(12, 9, 12, 9) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(leftStack);
        Grid.SetColumn(actions, 1);
        grid.Children.Add(actions);

        return new Border
        {
            Style = (Style)Application.Current.Resources["CardBorderStyle"],
            Padding = new Thickness(0),
            Child = grid
        };
    }

    private static Border MakePill(string text, Brush fg, string? tooltip = null)
    {
        var pill = new Border
        {
            Style = (Style)Application.Current.Resources["PillBorderStyle"],
            Padding = new Thickness(7, 1, 7, 1),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock { Text = text, FontSize = 11, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Foreground = fg }
        };
        if (!string.IsNullOrWhiteSpace(tooltip))
            ToolTipService.SetToolTip(pill, tooltip);
        return pill;
    }

    private void ShowEntriesBar(string title, string message, InfoBarSeverity severity)
    {
        EntriesStatusBar.Title = title;
        EntriesStatusBar.Message = message;
        EntriesStatusBar.Severity = severity;
        EntriesStatusBar.IsOpen = true;
    }

    private void CopyWithAutoClear(string secretValue) => ClipboardHelper.Copy(secretValue);

    private async Task ShowEntryDetailsDialogAsync(string entry)
    {
        KeePassEntryDetails d;
        try
        {
            Busy.Visibility = Visibility.Visible;
            d = await App.KeePass.GetEntryDetailsAsync(entry);
        }
        catch (KeePassException ex)
        {
            Message.Text = ex.Message;
            ShowEntriesBar("Could not open entry", ex.Message, InfoBarSeverity.Error);
            return;
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
        }

        var panel = new StackPanel { Spacing = 10, MinWidth = 480 };
        var dialogStatus = PageKit.Text(string.Empty, 12, false, PageKit.Muted);

        void AddFieldRow(string label, string value, bool isSecret)
        {
            bool hasVal = !string.IsNullOrEmpty(value);
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var box = new TextBox
            {
                Header = label,
                IsReadOnly = true,
                FontFamily = new FontFamily("Consolas"),
                Text = !hasVal ? "(empty)" : (isSecret ? Mask : value)
            };
            row.Children.Add(box);

            if (isSecret && hasVal)
            {
                bool shown = false;
                var rev = new Button { Content = "Reveal", VerticalAlignment = VerticalAlignment.Bottom };
                rev.Click += (_, _) =>
                {
                    shown = !shown;
                    box.Text = shown ? value : Mask;
                    rev.Content = shown ? "Hide" : "Reveal";
                };
                Grid.SetColumn(rev, 1);
                row.Children.Add(rev);
            }

            if (hasVal)
            {
                var cp = new Button { Content = "Copy", VerticalAlignment = VerticalAlignment.Bottom };
                cp.Click += (_, _) =>
                {
                    if (isSecret) CopyWithAutoClear(value);
                    else
                    {
                        var dp = new DataPackage();
                        dp.SetText(value);
                        Clipboard.SetContent(dp);
                    }
                    dialogStatus.Text = isSecret
                        ? $"Copied {label} (clipboard clears in 30 s)."
                        : $"Copied {label}.";
                    dialogStatus.Foreground = PageKit.Good;
                };
                Grid.SetColumn(cp, 2);
                row.Children.Add(cp);
            }

            panel.Children.Add(row);
        }

        AddFieldRow("Title", string.IsNullOrEmpty(d.Title) ? entry : d.Title, isSecret: false);
        AddFieldRow("Username", d.UserName, isSecret: false);
        AddFieldRow("Password", d.Password, isSecret: true);
        if (!string.IsNullOrEmpty(d.Url))
            AddFieldRow("URL", d.Url, isSecret: false);

        if (!string.IsNullOrEmpty(d.Notes))
        {
            var notesBox = new TextBox
            {
                Header = "Notes",
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.NoWrap,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                MinHeight = 90,
                MaxHeight = 200,
                Text = Mask
            };
            ScrollViewer.SetHorizontalScrollBarVisibility(notesBox, ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(notesBox, ScrollBarVisibility.Auto);
            var revealNotes = new Button { Content = "Reveal Notes" };
            bool notesShown = false;
            revealNotes.Click += (_, _) =>
            {
                notesShown = !notesShown;
                notesBox.Text = notesShown ? d.Notes : Mask;
                revealNotes.Content = notesShown ? "Hide Notes" : "Reveal Notes";
            };
            var copyNotes = new Button { Content = "Copy Notes (clears in 30 s)" };
            copyNotes.Click += (_, _) =>
            {
                CopyWithAutoClear(d.Notes);
                dialogStatus.Text = "Copied Notes (clipboard clears in 30 s).";
                dialogStatus.Foreground = PageKit.Good;
            };
            panel.Children.Add(notesBox);
            panel.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { revealNotes, copyNotes } });
        }

        if (d.CustomAttributes.Count > 0)
        {
            panel.Children.Add(PageKit.Text("CUSTOM ATTRIBUTES", 11, true, PageKit.Muted));
            foreach (KeyValuePair<string, string> kv in d.CustomAttributes)
                AddFieldRow(kv.Key, kv.Value, isSecret: true);
        }

        if (d.Attachments.Count > 0)
        {
            panel.Children.Add(PageKit.Text("ATTACHMENTS", 11, true, PageKit.Muted));
            foreach (KeePassAttachmentInfo att in d.Attachments)
            {
                KeePassAttachmentInfo captured = att;
                var attRow = new Grid { ColumnSpacing = 8 };
                attRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                attRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                string label = string.IsNullOrEmpty(captured.SizeDisplay) ? captured.Name : $"{captured.Name} ({captured.SizeDisplay})";
                attRow.Children.Add(PageKit.Text(label, 12, false));
                var exportBtn = new Button { Content = "Export…", FontSize = 11, Padding = new Thickness(9, 4, 9, 4) };
                exportBtn.Click += (_, _) => UiSafe.Fire(ExportAsync(), "KeePassExportAttachment");
                async Task ExportAsync()
                {
                    if (App.MainWindowInstance is null) return;
                    var picker = new FileSavePicker { SuggestedFileName = captured.Name };
                    string ext = Path.GetExtension(captured.Name);
                    picker.FileTypeChoices.Add("Attachment", [string.IsNullOrEmpty(ext) ? ".bin" : ext]);
                    WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
                    Windows.Storage.StorageFile? file = await picker.PickSaveFileAsync();
                    if (file is null) return;

                    try
                    {
                        await App.KeePass.ExportAttachmentAsync(entry, captured.Name, file.Path);
                        dialogStatus.Text = $"Exported '{captured.Name}' to {file.Name}.";
                        dialogStatus.Foreground = PageKit.Good;
                    }
                    catch (KeePassException ex)
                    {
                        dialogStatus.Text = ex.Message;
                        dialogStatus.Foreground = PageKit.Bad;
                    }
                }
                Grid.SetColumn(exportBtn, 1);
                attRow.Children.Add(exportBtn);
                panel.Children.Add(PageKit.Card(attRow));
            }
        }

        panel.Children.Add(dialogStatus);

        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = entry,
            Content = new ScrollViewer { Content = panel, MaxHeight = 520, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
            CloseButtonText = "Close"
        };
        await DialogGate.ShowAsync(dlg);
    }
}
