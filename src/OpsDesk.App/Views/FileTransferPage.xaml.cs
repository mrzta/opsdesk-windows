using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class FileTransferPage : Page
{
    private readonly List<RemoteFileEntry> _allEntries = [];
    private readonly ObservableCollection<RemoteFileEntry> _filteredEntries = [];
    private readonly List<FtpProfile> _allProfiles = [];
    private StorageProfilesDocument _storageDoc = new();
    private CancellationTokenSource? _transferCts;
    private string _currentResolvedPath = ".";
    private Guid? _initialHostId;
    private bool _hasLoadedOnce;
    private bool _suppressSelection;
    private bool _dialogOpen;
    private int _loadGen;
    private FtpProfile? CurrentProfile =>
        (ProfileCombo.SelectedItem as ComboBoxItem)?.Tag as FtpProfile;

    public FileTransferPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        RemoteList.ItemsSource = _filteredEntries;
        InitDualPane();
        Loaded += OnPageLoaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e) => UiSafe.Fire(OnNavigatedToCore(e), nameof(OnNavigatedTo));

    private async Task OnNavigatedToCore(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is Guid hostId)
        {
            _initialHostId = hostId;
            if (_hasLoadedOnce && CurrentProfile?.Id != hostId)
            {
                await ReloadProfilesAsync(hostId);
            }
        }
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPageLoadedCore(sender, e), nameof(OnPageLoaded));

    private async Task OnPageLoadedCore(object sender, RoutedEventArgs e)
    {
        PageKit.PopulateContextNav(ContextNavHost, "files", XamlRoot);
        if (!_hasLoadedOnce)
        {
            _hasLoadedOnce = true;
            await ReloadProfilesAsync();
        }
    }

    private void OnOpenDiscoveryFromEmptyClick(object sender, RoutedEventArgs e) =>
        App.MainWindowInstance?.NavigateTo("discover");

    private async Task ReloadProfilesAsync(Guid? selectId = null)
    {
        _storageDoc = await App.StorageProfileStore.LoadAsync();
        _allProfiles.Clear();

        foreach (HostCardViewModel h in App.ViewModel.AllHosts)
            _allProfiles.Add(FtpProfile.FromHostConfig(h.Config));

        foreach (FtpProfile custom in _storageDoc.FtpProfiles)
            _allProfiles.Add(custom);

        _suppressSelection = true;
        ProfileCombo.Items.Clear();

        if (_allProfiles.Count == 0)
        {
            PageKit.ShowEmptyCombo(ProfileCombo, "No SFTP/FTP profiles or hosts yet");
            _suppressSelection = false;
            UpdateProfileButtons();
            _allEntries.Clear();
            ApplyFilter();
            return;
        }

        ProfileCombo.IsEnabled = true;
        ToolTipService.SetToolTip(ProfileCombo, null);
        int targetIdx = 0;
        Guid? desired = selectId ?? _initialHostId ?? CurrentProfile?.Id;

        for (int i = 0; i < _allProfiles.Count; i++)
        {
            FtpProfile p = _allProfiles[i];
            ProfileCombo.Items.Add(new ComboBoxItem { Content = $"{p.Name} — {p.Host}:{p.Port}", Tag = p });
            if (desired.HasValue && p.Id == desired.Value)
                targetIdx = i;
        }

        ProfileCombo.SelectedIndex = targetIdx;
        _suppressSelection = false;

        UpdateProfileButtons();
        if (CurrentProfile is { } active)
        {
            await LoadDirectoryAsync(active.InitialPath, allowHomeFallback: true);
        }
    }

    private void UpdateProfileButtons()
    {
        FtpProfile? p = CurrentProfile;
        bool hasProfile = p is not null;
        EditProfileButton.IsEnabled = hasProfile;
        DeleteProfileButton.IsEnabled = p is { IsDerivedFromHost: false };
        HomeButton.IsEnabled = hasProfile;
        UpButton.IsEnabled = hasProfile;
        PathBox.IsEnabled = hasProfile;
        UpdateCopyButtons();
        FilterBox.IsEnabled = hasProfile;
        RefreshButton.IsEnabled = hasProfile;
        NewFolderButton.IsEnabled = hasProfile;
        UploadButton.IsEnabled = hasProfile;
    }

    private void OnProfileChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnProfileChangedCore(sender, e), nameof(OnProfileChanged));

    private async Task OnProfileChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection || CurrentProfile is not { } p) return;
        UpdateProfileButtons();
        FilterBox.Text = string.Empty;
        await LoadDirectoryAsync(p.InitialPath, allowHomeFallback: true);
    }

    private async Task LoadDirectoryAsync(string path, bool allowHomeFallback = false)
    {
        if (CurrentProfile is not { } profile) return;

        string requested = string.IsNullOrWhiteSpace(path) ? "." : path.Trim();
        int gen = ++_loadGen;
        if (_listedProfile != profile.Id)
        {
            // The files of another server must not stay on screen: "Delete" on such a row would act on this one.
            _listedProfile = profile.Id;
            _currentResolvedPath = requested;
            PathBox.Text = requested;
            SubtitleText.Text = profile.EndpointBadge;
            _allEntries.Clear();
            _checkedRemote.Clear();
            SetBusy(true);
            ApplyFilter();
        }
        SetBusy(true);
        StatusInfoBar.IsOpen = false;

        try
        {
            DirectoryListingResult res;
            try
            {
                res = await App.FileTransferService.ListDirectoryDetailedAsync(profile, requested);
            }
            catch when (allowHomeFallback && requested == "/")
            {
                // Shared / chrooted SFTP & FTP hosts often disallow "/" while allowing "." (home directory)
                res = await App.FileTransferService.ListDirectoryDetailedAsync(profile, ".");
                if (gen == _loadGen)
                    ShowStatus("Opened home directory", $"Root '/' is restricted on {profile.Host}; opened home directory '{res.ResolvedPath}' instead.", InfoBarSeverity.Informational);
            }

            if (gen != _loadGen) return;
            _currentResolvedPath = res.ResolvedPath;
            PathBox.Text = res.ResolvedPath;
            _loadFailed = false;
            _allEntries.Clear();
            _allEntries.AddRange(res.Entries);
            _checkedRemote.Clear();
            ApplyFilter();

            SubtitleText.Text = $"{profile.EndpointBadge} · {_allEntries.Count} item{(_allEntries.Count == 1 ? "" : "s")}";
            App.ViewModel.SetActivity($"{profile.Name}: {_allEntries.Count} item(s) in {res.ResolvedPath}");
        }
        catch (Exception ex)
        {
            if (gen != _loadGen) return;
            _allEntries.Clear();
            _loadFailed = true;
            ApplyFilter();
            ShowStatus("This folder could not be opened", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            if (gen == _loadGen) SetBusy(false);
        }
    }

    private void OnFilterChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private bool _loadFailed;
    private Guid? _listedProfile;

    private void ApplyFilter()
    {
        string q = FilterBox?.Text.Trim() ?? string.Empty;
        _filling = true;
        _filteredEntries.Clear();
        foreach (RemoteFileEntry entry in _allEntries)
        {
            if (string.IsNullOrEmpty(q) || entry.Name.Contains(q, StringComparison.OrdinalIgnoreCase))
                _filteredEntries.Add(entry);
        }
        foreach (RemoteFileEntry entry in _filteredEntries)
            if (_checkedRemote.Contains(entry.FullPath)) RemoteList.SelectedItems.Add(entry);
        _filling = false;
        UpdateCopyButtons();

        if (EmptyFolderPanel is not null)
        {
            bool empty = _filteredEntries.Count == 0 && !BusyRing.IsActive && !_loadFailed;
            EmptyFolderPanel.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
            EmptyActionsRow.Visibility = CurrentProfile is null ? Visibility.Visible : Visibility.Collapsed;
            EmptyFolderText.Text = CurrentProfile is null
                ? "Add a server to see its files."
                : _allEntries.Count == 0
                    ? "This folder is empty. Drop files here to upload them."
                    : $"No files matching '{q}'";
        }
    }

    private void OnHomeClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnHomeClickCore(sender, e), nameof(OnHomeClick));

    private async Task OnHomeClickCore(object sender, RoutedEventArgs e) => await LoadDirectoryAsync(".");

    private void OnUpClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUpClickCore(sender, e), nameof(OnUpClick));

    private async Task OnUpClickCore(object sender, RoutedEventArgs e) =>
        await LoadDirectoryAsync(UnifiedFileTransferService.GetParentPath(_currentResolvedPath));

    private void OnPathKeyDown(object sender, KeyRoutedEventArgs e) => UiSafe.Fire(OnPathKeyDownCore(sender, e), nameof(OnPathKeyDown));

    private async Task OnPathKeyDownCore(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            await LoadDirectoryAsync(PathBox.Text);
        }
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRefreshClickCore(sender, e), nameof(OnRefreshClick));

    private async Task OnRefreshClickCore(object sender, RoutedEventArgs e) => await LoadDirectoryAsync(_currentResolvedPath);

    private void OnOpenOrPreviewClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnOpenOrPreviewClickCore(sender, e), nameof(OnOpenOrPreviewClick));

    private async Task OnOpenOrPreviewClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: RemoteFileEntry entry })
            await OpenOrEditAsync(entry);
    }

    private async Task OpenOrEditAsync(RemoteFileEntry entry)
    {
        if (CurrentProfile is not { } profile) return;
        if (entry.IsDirectory)
        {
            FilterBox.Text = string.Empty;
            await LoadDirectoryAsync(entry.FullPath);
            return;
        }

        if (_dialogOpen) return;
        _dialogOpen = true;
        SetBusy(true);
        try
        {
            FileTextPreviewResult preview = await App.FileTransferService.ReadTextPreviewResultAsync(profile, entry.FullPath);
            SetBusy(false);

            bool canEdit = !preview.IsBinary && !preview.IsTruncated;
            string title = canEdit
                ? $"Edit Remote File — {entry.FullPath} ({entry.SizeDisplay})"
                : $"Preview — {entry.Name} ({entry.SizeDisplay})";

            // Protected paths on SSH-managed hosts: stage privately, show a diff, then install with a .bak backup.
            HostCardViewModel? host = profile.Protocol == FileTransferProtocol.Sftp && SafeConfigEdit.IsProtectedPath(entry.FullPath)
                ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Config.Id == profile.Id)
                : null;

            FilePreviewDialog dlg = await FilePreviewDialog.ShowAsync(
                XamlRoot,
                title,
                preview,
                allowEdit: canEdit,
                onSaveAsync: async updatedText =>
                {
                    if (host is null)
                    {
                        await App.FileTransferService.WriteTextFileAsync(profile, entry.FullPath, updatedText);
                        return;
                    }
                    await SafeInstallAsync(host, profile, entry.FullPath, updatedText);
                },
                reviewLabel: host is null ? null : entry.FullPath);

            if (dlg.SavedToServer)
            {
                ShowStatus("Saved", $"Saved remote file {entry.FullPath}", InfoBarSeverity.Success);
                await LoadDirectoryAsync(_currentResolvedPath);
            }
        }
        catch (Exception ex)
        {
            ShowStatus("Open / save failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnRenameEntryClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRenameEntryClickCore(sender, e), nameof(OnRenameEntryClick));

    private async Task OnRenameEntryClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || CurrentProfile is not { } profile || sender is not FrameworkElement { Tag: RemoteFileEntry entry })
            return;

        _dialogOpen = true;
        try
        {
            TextBox nameBox = new() { Text = entry.Name, SelectionStart = 0, SelectionLength = entry.Name.Length };
            ContentDialog dlg = new()
            {
                Title = $"Rename '{entry.Name}'",
                Content = nameBox,
                PrimaryButtonText = "Rename",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = XamlRoot
            };

            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
            string newName = nameBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(newName) || newName == entry.Name) return;

            string parent = UnifiedFileTransferService.GetParentPath(entry.FullPath);
            string newPath = newName.StartsWith('/') ? UnifiedFileTransferService.NormalizePath(newName) : UnifiedFileTransferService.CombineRemotePath(parent, newName);

            SetBusy(true);
            await App.FileTransferService.RenameAsync(profile, entry.FullPath, newPath);
            ShowStatus("Renamed", $"Renamed '{entry.Name}' → '{newName}'", InfoBarSeverity.Success);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (Exception ex)
        {
            ShowStatus("Rename failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnDownloadClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDownloadClickCore(sender, e), nameof(OnDownloadClick));

    private async Task OnDownloadClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { } profile || sender is not FrameworkElement { Tag: RemoteFileEntry entry })
            return;
        if (App.MainWindowInstance is null) return;

        if (entry.IsDirectory)
        {
            FolderPicker folderPicker = new() { SuggestedStartLocation = PickerLocationId.Downloads };
            folderPicker.FileTypeFilter.Add("*");
            WinRT.Interop.InitializeWithWindow.Initialize(folderPicker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
            StorageFolder? destFolder = await folderPicker.PickSingleFolderAsync();
            if (destFolder is null) return;

            CancellationTokenSource folderCts = NewTransferCts();
            StartTransferUi($"Downloading folder {entry.Name}…");
            List<string> problems = [];
            try
            {
                Progress<TransferProgressInfo> folderProgress = new(info => UpdateTransferUi(info, string.Empty));
                (int n, _) = await DownloadFolderAsync(profile, entry, destFolder.Path, folderProgress, problems, folderCts.Token);
                if (problems.Count == 0) ShowStatus("Downloaded", $"Saved {n} file(s) from {entry.Name} to {destFolder.Path}", InfoBarSeverity.Success);
                else ShowStatus("Download finished with problems", $"{n} ok. " + string.Join("; ", problems.Take(3)), InfoBarSeverity.Warning);
            }
            catch (OperationCanceledException)
            {
                ShowStatus("Cancelled", $"Download of {entry.Name} was cancelled; partial .part files are kept so a retry resumes.", InfoBarSeverity.Warning);
            }
            catch (Exception ex)
            {
                ShowStatus("Download failed", PageKit.Why(ex), InfoBarSeverity.Error);
            }
            finally
            {
                EndTransferUi(folderCts);
            }
            return;
        }

        FileSavePicker picker = new() { SuggestedFileName = entry.Name };
        string ext = Path.GetExtension(entry.Name);
        picker.FileTypeChoices.Add("File", [string.IsNullOrEmpty(ext) ? ".bin" : ext]);

        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFile? target = await picker.PickSaveFileAsync();
        if (target is null) return;

        CancellationTokenSource myCts = NewTransferCts();
        StartTransferUi($"Downloading {entry.Name}…");

        Progress<TransferProgressInfo> progress = new(info => UpdateTransferUi(info, string.Empty));
        try
        {
            ResumableTransferResult r = await App.FileTransferService.DownloadResumableAsync(profile, entry.FullPath, target.Path, progress, myCts.Token);
            ShowStatus("Downloaded", $"Saved {entry.Name} to {target.Path}" + (r.ResumedFrom > 0 ? $" (resumed from {PageKit.Bytes(r.ResumedFrom)})" : string.Empty), InfoBarSeverity.Success);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", $"Download of {entry.Name} was cancelled; the partial .part file is kept so a retry resumes.", InfoBarSeverity.Warning);
        }
        catch (Exception ex)
        {
            ShowStatus("Download failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            EndTransferUi(myCts);
        }
    }

    private void OnUploadClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadClickCore(sender, e), nameof(OnUploadClick));

    private async Task OnUploadClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is null || App.MainWindowInstance is null) return;

        FileOpenPicker picker = new();
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        IReadOnlyList<StorageFile> files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0) return;

        await UploadLocalItemsAsync(files.Select(f => f.Path).ToList());
    }

    private void OnUploadFolderClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadFolderClickCore(sender, e), nameof(OnUploadFolderClick));

    private async Task OnUploadFolderClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is null || App.MainWindowInstance is null) return;

        FolderPicker picker = new();
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFolder? folder = await picker.PickSingleFolderAsync();
        if (folder is null || string.IsNullOrWhiteSpace(folder.Path)) return;

        await UploadLocalItemsAsync((string[])[folder.Path]);
    }

    private void OnFilesDragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems) && CurrentProfile is not null)
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = $"Upload files/folders to {_currentResolvedPath}";
            e.DragUIOverride.IsCaptionVisible = true;
        }
    }

    private void OnFilesDrop(object sender, DragEventArgs e) => UiSafe.Fire(OnFilesDropCore(sender, e), nameof(OnFilesDrop));

    private async Task OnFilesDropCore(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems) || CurrentProfile is null) return;
        IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
        List<string> paths = items
            .Where(i => i is StorageFile or StorageFolder)
            .Select(i => i.Path)
            .Where(p => !string.IsNullOrEmpty(p))
            .ToList();
        if (paths.Count > 0)
            await UploadLocalItemsAsync(paths);
    }

    private async Task UploadLocalItemsAsync(IReadOnlyList<string> localPaths)
    {
        if (CurrentProfile is not { } profile || localPaths.Count == 0) return;

        CancellationTokenSource myCts = NewTransferCts();
        CancellationToken ct = myCts.Token;

        StartTransferUi("Scanning files and folders…");
        LocalUploadPlan plan;
        try
        {
            plan = await Task.Run(() => LocalUploadPlanner.BuildPlan(localPaths), ct);
        }
        catch (OperationCanceledException)
        {
            EndTransferUi(myCts);
            return;
        }
        catch (Exception ex)
        {
            EndTransferUi(myCts);
            ShowStatus("Upload failed", PageKit.Why(ex), InfoBarSeverity.Error);
            return;
        }

        if (plan.Files.Count == 0 && plan.RelativeDirectories.Count == 0)
        {
            EndTransferUi(myCts);
            ShowStatus("Nothing to upload", "The selected folder contains no uploadable files or subfolders.", InfoBarSeverity.Warning);
            return;
        }

        string summaryLabel = plan.RootFolderCount > 0
            ? $"Uploading {plan.Files.Count} file(s) across {plan.RelativeDirectories.Count} folder(s)…"
            : $"Preparing upload ({plan.Files.Count} file(s))…";
        if (!ReferenceEquals(_transferCts, myCts)) return;
        StartTransferUi(summaryLabel);
        int uploadedCount = 0;

        try
        {
            Progress<TransferProgressInfo> progress = new(info => UpdateTransferUi(info, string.Empty));
            uploadedCount = await App.FileTransferService.UploadPlanAsync(profile, plan, _currentResolvedPath, progress, ct);

            string okMsg = plan.RootFolderCount > 0
                ? $"Uploaded {uploadedCount} file(s) ({plan.RelativeDirectories.Count} folder(s)) to {_currentResolvedPath}"
                : $"Uploaded {uploadedCount} file(s) to {_currentResolvedPath}";
            ShowStatus("Uploaded", okMsg, InfoBarSeverity.Success);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", $"Upload cancelled after {uploadedCount}/{plan.Files.Count} file(s).", InfoBarSeverity.Warning);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (Exception ex)
        {
            ShowStatus("Upload failed", PageKit.Why(ex), InfoBarSeverity.Error);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        finally
        {
            EndTransferUi(myCts);
        }
    }

    private void OnCancelTransferClick(object sender, RoutedEventArgs e) => _transferCts?.Cancel();

    private RunningTask? _runningTask;

    private void StartTransferUi(string initialLabel)
    {
        App.ViewModel.EndTask(_runningTask);
        _runningTask = App.ViewModel.BeginTask("Transfer", $"File transfer · {CurrentProfile?.Name}", initialLabel);
        TransferLabel.Text = initialLabel;
        TransferProgressBar.IsIndeterminate = true;
        TransferProgressBar.Value = 0;
        TransferCard.Visibility = Visibility.Visible;
        StatusInfoBar.IsOpen = false;
    }

    private void UpdateTransferUi(TransferProgressInfo info, string batchPrefix)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            string label = batchPrefix + info.Summary;
            TransferLabel.Text = label;
            TransferProgressBar.IsIndeterminate = info.IsIndeterminate;
            if (!info.IsIndeterminate)
                TransferProgressBar.Value = info.Percent;
            App.ViewModel.SetActivity(label);
            if (_runningTask is not null)
                App.ViewModel.UpdateTask(_runningTask, label, info.IsIndeterminate, info.IsIndeterminate ? null : info.Percent);
        });
    }

    private CancellationTokenSource NewTransferCts()
    {
        _transferCts?.Cancel();
        _transferCts?.Dispose();
        _transferCts = new CancellationTokenSource();
        return _transferCts;
    }

    // Only the transfer that still owns _transferCts may reset the shared transfer UI.
    private void EndTransferUi(CancellationTokenSource owner)
    {
        if (!ReferenceEquals(_transferCts, owner)) return;
        EndTransferUi();
    }

    private void EndTransferUi()
    {
        App.ViewModel.EndTask(_runningTask);
        _runningTask = null;
        TransferCard.Visibility = Visibility.Collapsed;
        TransferProgressBar.IsIndeterminate = false;
    }

    private void OnNewFolderClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnNewFolderClickCore(sender, e), nameof(OnNewFolderClick));

    private async Task OnNewFolderClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || CurrentProfile is not { } profile) return;
        _dialogOpen = true;
        try
        {
            TextBox nameBox = new() { PlaceholderText = "folder-name" };
            ContentDialog dlg = new()
            {
                Title = $"Create Folder in {_currentResolvedPath}",
                Content = nameBox,
                PrimaryButtonText = "Create",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = XamlRoot
            };

            PageKit.Require(dlg, nameBox);
            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(nameBox.Text))
                return;

            string newPath = UnifiedFileTransferService.CombineRemotePath(_currentResolvedPath, nameBox.Text.Trim());
            SetBusy(true);
            await App.FileTransferService.CreateDirectoryAsync(profile, newPath);
            ShowStatus("Folder created", $"Created {newPath}", InfoBarSeverity.Success);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (Exception ex)
        {
            ShowStatus("Create folder failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnDeleteEntryClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDeleteEntryClickCore(sender, e), nameof(OnDeleteEntryClick));

    private async Task OnDeleteEntryClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || CurrentProfile is not { } profile || sender is not FrameworkElement { Tag: RemoteFileEntry entry })
            return;

        _dialogOpen = true;
        try
        {
            ContentDialog confirm = new()
            {
                Title = $"Delete '{entry.Name}'?",
                Content = entry.IsDirectory
                    ? $"Permanently delete folder '{entry.FullPath}' and all of its contents on {profile.Host}?"
                    : $"Permanently delete '{entry.FullPath}' on {profile.Host}?",
                PrimaryButtonText = "Delete",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = XamlRoot
            };

            if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;

            SetBusy(true);
            await App.FileTransferService.DeleteAsync(profile, entry);
            ShowStatus("Deleted", $"Deleted {entry.FullPath}", InfoBarSeverity.Success);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (Exception ex)
        {
            ShowStatus("Delete failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnAddProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddProfileClickCore(sender, e), nameof(OnAddProfileClick));

    private async Task OnAddProfileClickCore(object sender, RoutedEventArgs e) => await ShowFtpProfileDialogAsync(existing: null);

    private void OnEditProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnEditProfileClickCore(sender, e), nameof(OnEditProfileClick));

    private async Task OnEditProfileClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { } p) return;
        if (p.IsDerivedFromHost)
        {
            HostCardViewModel? hostVm = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == p.Id);
            if (hostVm is null) return;
            HostEditorDialog hostDlg = new(hostVm.Config) { XamlRoot = XamlRoot };
            if (await hostDlg.ShowAsync() == ContentDialogResult.Primary)
            {
                await App.ViewModel.AddOrUpdateHostAsync(hostDlg.ResultHost, hostDlg.VerifiedByTest);
                await ReloadProfilesAsync(hostDlg.ResultHost.Id);
            }
            return;
        }

        await ShowFtpProfileDialogAsync(p);
    }

    private async Task ShowFtpProfileDialogAsync(FtpProfile? existing)
    {
        bool isEdit = existing is not null;
        TextBox nameBox = new() { Header = "Profile Name", PlaceholderText = "My SFTP server", Text = existing?.Name ?? string.Empty };

        ComboBox protoCombo = new() { Header = "Protocol", HorizontalAlignment = HorizontalAlignment.Stretch };
        protoCombo.Items.Add("SFTP (SSH)");
        protoCombo.Items.Add("FTPS (Explicit TLS)");
        protoCombo.Items.Add("FTP (Plain)");
        protoCombo.Items.Add("FTPS (Implicit TLS)");
        protoCombo.SelectedIndex = existing?.Protocol switch
        {
            FileTransferProtocol.FtpsExplicit => 1,
            FileTransferProtocol.Ftp => 2,
            FileTransferProtocol.FtpsImplicit => 3,
            _ => 0
        };

        TextBox hostBox = new() { Header = "Host / IP", PlaceholderText = "sftp.example.com", Text = existing?.Host ?? string.Empty };
        NumberBox portBox = new() { Header = "Port", Value = existing?.Port ?? 22, Minimum = 1, Maximum = 65535 };
        TextBox userBox = new() { Header = "Username", PlaceholderText = "username", Text = existing?.Username ?? string.Empty };

        ComboBox sftpAuthCombo = new() { Header = "SFTP Authentication", HorizontalAlignment = HorizontalAlignment.Stretch };
        sftpAuthCombo.Items.Add("Password / Keyboard-Interactive");
        sftpAuthCombo.Items.Add("SSH Private Key");
        sftpAuthCombo.SelectedIndex = existing?.SftpAuthMethod == HostAuthMethod.PrivateKey && isEdit ? 1 : 0;

        TextBox keyPathBox = new()
        {
            Header = "SSH Private Key Path",
            Text = string.IsNullOrWhiteSpace(existing?.PrivateKeyPath) ? @"~/.ssh/id_ed25519" : existing.PrivateKeyPath,
            Visibility = sftpAuthCombo.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed
        };

        PasswordBox passBox = new()
        {
            Header = sftpAuthCombo.SelectedIndex == 1 ? "Key Passphrase (optional)" : "Password (DPAPI-encrypted)",
            PlaceholderText = isEdit && !string.IsNullOrEmpty(existing?.ProtectedSecret) ? "Saved — leave blank to keep" : string.Empty
        };

        TextBox pathBox = new()
        {
            Header = "Initial Directory (use '.' for user/chroot home)",
            Text = string.IsNullOrWhiteSpace(existing?.InitialPath) ? "." : existing.InitialPath
        };

        CheckBox acceptAnyTls = new()
        {
            Content = "Accept any TLS certificate (insecure)",
            IsChecked = existing?.AcceptAnyTlsCertificate == true
        };
        TextBlock acceptAnyTlsWarn = new()
        {
            Text = "Warning: skips certificate validation, so a man-in-the-middle could read your credentials and files. Use only for self-signed servers on networks you trust.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = PageKit.Warn,
            FontSize = 12
        };

        void SyncAuthVisibility()
        {
            bool isSftp = protoCombo.SelectedIndex == 0;
            bool isTls = protoCombo.SelectedIndex is 1 or 3;
            acceptAnyTls.Visibility = isTls ? Visibility.Visible : Visibility.Collapsed;
            acceptAnyTlsWarn.Visibility = isTls && acceptAnyTls.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            sftpAuthCombo.Visibility = isSftp ? Visibility.Visible : Visibility.Collapsed;
            bool useKey = isSftp && sftpAuthCombo.SelectedIndex == 1;
            keyPathBox.Visibility = useKey ? Visibility.Visible : Visibility.Collapsed;
            passBox.Header = useKey ? "Key Passphrase (optional)" : "Password (DPAPI-encrypted)";
        }

        protoCombo.SelectionChanged += (_, _) =>
        {
            if (!isEdit)
            {
                portBox.Value = protoCombo.SelectedIndex switch
                {
                    0 => 22,
                    3 => 990,
                    _ => 21
                };
            }
            SyncAuthVisibility();
        };
        sftpAuthCombo.SelectionChanged += (_, _) => SyncAuthVisibility();
        acceptAnyTls.Click += (_, _) => SyncAuthVisibility();
        SyncAuthVisibility();

        Button testBtn = new() { Content = "Test Connection" };
        ProgressRing testRing = new() { Width = 18, Height = 18, IsActive = false, Visibility = Visibility.Collapsed };
        InfoBar testBar = new() { IsOpen = false, IsClosable = true };

        FtpProfile BuildCandidate()
        {
            FileTransferProtocol proto = protoCombo.SelectedIndex switch
            {
                1 => FileTransferProtocol.FtpsExplicit,
                2 => FileTransferProtocol.Ftp,
                3 => FileTransferProtocol.FtpsImplicit,
                _ => FileTransferProtocol.Sftp
            };

            string? secret = !string.IsNullOrEmpty(passBox.Password)
                ? App.SecretProtector.Protect(passBox.Password)
                : existing?.ProtectedSecret;

            return new FtpProfile
            {
                Id = existing?.Id ?? Guid.NewGuid(),
                Name = string.IsNullOrWhiteSpace(nameBox.Text) ? hostBox.Text.Trim() : nameBox.Text.Trim(),
                Protocol = proto,
                Host = hostBox.Text.Trim(),
                Port = double.IsNaN(portBox.Value) ? (proto == FileTransferProtocol.Sftp ? 22 : 21) : (int)portBox.Value,
                Username = userBox.Text.Trim(),
                SftpAuthMethod = proto == FileTransferProtocol.Sftp && sftpAuthCombo.SelectedIndex == 1
                    ? HostAuthMethod.PrivateKey
                    : HostAuthMethod.Password,
                PrivateKeyPath = keyPathBox.Text.Trim(),
                ProtectedSecret = secret,
                KeePassEntry = existing?.KeePassEntry,
                ProxyJump = existing?.ProxyJump,
                AcceptAnyTlsCertificate = proto is FileTransferProtocol.FtpsExplicit or FileTransferProtocol.FtpsImplicit && acceptAnyTls.IsChecked == true,
                InitialPath = string.IsNullOrWhiteSpace(pathBox.Text) ? "." : pathBox.Text.Trim()
            };
        }

        testBtn.Click += (_, _) => UiSafe.Fire(TestAsync(), "TestConnection");

        async Task TestAsync()
        {
            if (string.IsNullOrWhiteSpace(hostBox.Text)) return;
            testBtn.IsEnabled = false;
            testRing.IsActive = true;
            testRing.Visibility = Visibility.Visible;
            try
            {
                (bool ok, string msg) = await App.FileTransferService.TestConnectionAsync(BuildCandidate());
                testBar.Title = ok ? "Connected" : "Connection Failed";
                testBar.Message = msg;
                testBar.Severity = ok ? InfoBarSeverity.Success : InfoBarSeverity.Error;
                testBar.IsOpen = true;
            }
            finally
            {
                testRing.IsActive = false;
                testRing.Visibility = Visibility.Collapsed;
                testBtn.IsEnabled = true;
            }
        }

        StackPanel testRow = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
        testRow.Children.Add(testBtn);
        testRow.Children.Add(testRing);

        string? postCloseNavigateTag = null;
        StackPanel linksRow = new() { Orientation = Orientation.Horizontal, Spacing = 12 };

        StackPanel panel = new() { Spacing = 10, MinWidth = 440 };
        panel.Children.Add(nameBox);
        panel.Children.Add(protoCombo);
        panel.Children.Add(hostBox);
        panel.Children.Add(portBox);
        panel.Children.Add(userBox);
        panel.Children.Add(sftpAuthCombo);
        panel.Children.Add(keyPathBox);
        panel.Children.Add(passBox);
        panel.Children.Add(pathBox);
        panel.Children.Add(acceptAnyTls);
        panel.Children.Add(acceptAnyTlsWarn);
        panel.Children.Add(linksRow);
        panel.Children.Add(testRow);
        panel.Children.Add(testBar);

        ContentDialog dlg = new()
        {
            Title = isEdit ? $"Edit Profile — {existing!.Name}" : "Add SFTP / FTP / FTPS Profile",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            PrimaryButtonText = "Save Profile",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        linksRow.Children.Add(PageKit.LinkButton("Saved SSH hosts (Fleet) →", () => { postCloseNavigateTag = "dashboard"; dlg.Hide(); }));
        linksRow.Children.Add(PageKit.LinkButton("Configure KeePass →", () => { postCloseNavigateTag = "keepass"; dlg.Hide(); }));

        PageKit.Require(dlg, hostBox, testBtn);
        ContentDialogResult res = await DialogGate.ShowAsync(dlg);
        if (postCloseNavigateTag is { } navTag)
        {
            App.MainWindowInstance?.NavigateTo(navTag);
            return;
        }
        if (res != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(hostBox.Text))
            return;

        FtpProfile saved = BuildCandidate();
        App.FileTransferService.InvalidateProfile(saved.Id);

        int existingIdx = _storageDoc.FtpProfiles.FindIndex(p => p.Id == saved.Id);
        if (existingIdx >= 0)
            _storageDoc.FtpProfiles[existingIdx] = saved;
        else
            _storageDoc.FtpProfiles.Add(saved);

        await App.StorageProfileStore.SaveAsync(_storageDoc);
        await ReloadProfilesAsync(saved.Id);
    }

    private void OnDeleteProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDeleteProfileClickCore(sender, e), nameof(OnDeleteProfileClick));

    private async Task OnDeleteProfileClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { IsDerivedFromHost: false } profile) return;

        ContentDialog confirm = new()
        {
            Title = $"Remove profile '{profile.Name}'?",
            Content = $"Remove saved connection profile for {profile.Host} from OpsDesk?",
            PrimaryButtonText = "Remove",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;

        App.FileTransferService.InvalidateProfile(profile.Id);
        _storageDoc.FtpProfiles.RemoveAll(p => p.Id == profile.Id);
        await App.StorageProfileStore.SaveAsync(_storageDoc);
        await ReloadProfilesAsync();
    }

    private void SetBusy(bool busy)
    {
        BusyRing.IsActive = busy;
        BusyRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        DirProgressBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (!busy) ApplyFilter();
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusInfoBar.Title = title;
        StatusInfoBar.Message = message;
        StatusInfoBar.Severity = severity;
        StatusInfoBar.IsOpen = true;
    }
}
