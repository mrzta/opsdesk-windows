using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Transfers;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class S3BrowserPage : Page
{
    private readonly List<S3ObjectItem> _allObjects = [];
    private readonly ObservableCollection<S3ObjectItem> _filteredObjects = [];
    private StorageProfilesDocument _storageDoc = new();
    private CancellationTokenSource? _transferCts;
    private bool _suppressSelection;
    private bool _dialogOpen;

    private S3Profile? CurrentProfile =>
        S3ProfileCombo.SelectedItem is ComboBoxItem { Tag: S3Profile p }
            ? p
            : null;

    private string? CurrentBucket =>
        (BucketCombo.SelectedItem as ComboBoxItem)?.Tag as string;

    public S3BrowserPage()
    {
        InitializeComponent();
        NavigationCacheMode = Microsoft.UI.Xaml.Navigation.NavigationCacheMode.Required;
        ObjectsRepeater.ItemsSource = _filteredObjects;
        Loaded += OnPageLoaded;
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPageLoadedCore(sender, e), nameof(OnPageLoaded));

    private async Task OnPageLoadedCore(object sender, RoutedEventArgs e)
    {
        Loaded -= OnPageLoaded;
        PageKit.PopulateContextNav(ContextNavHost, "s3", XamlRoot);
        await ReloadProfilesAsync();
    }

    private void UpdateActionButtonsState()
    {
        bool hasProfile = CurrentProfile is not null;
        bool hasBucket = hasProfile && !string.IsNullOrWhiteSpace(CurrentBucket);

        EditProfileButton.IsEnabled = hasProfile;
        RemoveProfileButton.IsEnabled = hasProfile;
        CreateBucketButton.IsEnabled = hasProfile;
        UpPrefixButton.IsEnabled = hasBucket;
        PrefixBox.IsEnabled = hasBucket;
        ObjectFilterBox.IsEnabled = hasBucket;
        RefreshObjectsButton.IsEnabled = hasBucket;
        UploadObjectsButton.IsEnabled = hasBucket;
        EmptyAddProfileButton.Visibility = hasProfile ? Visibility.Collapsed : Visibility.Visible;
        StorageRow.Visibility = BucketRow.Visibility = hasProfile ? Visibility.Visible : Visibility.Collapsed;
    }

    private async Task ReloadProfilesAsync(Guid? selectId = null)
    {
        _storageDoc = await App.StorageProfileStore.LoadAsync();
        _suppressSelection = true;
        S3ProfileCombo.Items.Clear();

        if (_storageDoc.S3Profiles.Count == 0)
        {
            PageKit.ShowEmptyCombo(S3ProfileCombo, "No storage yet");
            PageKit.ShowEmptyCombo(BucketCombo, "No storage yet");
            _suppressSelection = false;
            UpdateActionButtonsState();
            _allObjects.Clear();
            ApplyFilter();
            return;
        }

        S3ProfileCombo.IsEnabled = true;
        ToolTipService.SetToolTip(S3ProfileCombo, null);
        int idx = 0;
        for (int i = 0; i < _storageDoc.S3Profiles.Count; i++)
        {
            S3Profile p = _storageDoc.S3Profiles[i];
            S3ProfileCombo.Items.Add(new ComboBoxItem { Content = $"{p.Name} — {p.EndpointSummary}", Tag = p });
            if (selectId.HasValue && p.Id == selectId.Value) idx = i;
        }

        S3ProfileCombo.SelectedIndex = idx;
        _suppressSelection = false;

        UpdateActionButtonsState();
        await LoadBucketsAsync();
    }

    private void OnProfileChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnProfileChangedCore(sender, e), nameof(OnProfileChanged));

    private async Task OnProfileChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection) return;
        UpdateActionButtonsState();
        await LoadBucketsAsync();
    }

    private async Task LoadBucketsAsync()
    {
        if (CurrentProfile is not { } profile)
        {
            UpdateActionButtonsState();
            return;
        }

        // The files of another storage must not stay on screen: "Delete" on such a row would act on this one.
        int gen = ++_gen;
        SetBusy(true);
        ClearObjects();
        _suppressSelection = true;
        PageKit.ShowEmptyCombo(BucketCombo, "Reading…");
        _suppressSelection = false;
        UpdateActionButtonsState();
        S3StatusBar.IsOpen = false;
        try
        {
            List<string> buckets;
            try { buckets = (await App.S3ClientService.ListBucketsAsync(profile)).Select(bucket => bucket.Name).ToList(); }
            // A key for a single bucket may open that bucket, but not list all of them.
            catch (Exception) when (profile.DefaultBucket.Length > 0) { buckets = [profile.DefaultBucket]; }
            if (gen != _gen) return;
            _suppressSelection = true;
            BucketCombo.Items.Clear();
            if (buckets.Count == 0)
            {
                PageKit.ShowEmptyCombo(BucketCombo, "No buckets yet");
            }
            else
            {
                BucketCombo.IsEnabled = true;
                ToolTipService.SetToolTip(BucketCombo, null);
                int selected = 0;
                for (int i = 0; i < buckets.Count; i++)
                {
                    string name = buckets[i];
                    BucketCombo.Items.Add(new ComboBoxItem { Content = name, Tag = name });
                    if (!string.IsNullOrEmpty(profile.DefaultBucket) && name.Equals(profile.DefaultBucket, StringComparison.OrdinalIgnoreCase))
                        selected = i;
                }
                BucketCombo.SelectedIndex = selected;
            }
            _suppressSelection = false;
            UpdateActionButtonsState();

            if (CurrentBucket is not null)
            {
                PrefixBox.Text = string.Empty;
                await LoadObjectsAsync();
            }
            else
            {
                _allObjects.Clear();
                ApplyFilter();
            }
        }
        catch (Exception ex)
        {
            if (gen != _gen) return;
            _suppressSelection = true;
            PageKit.ShowEmptyCombo(BucketCombo, "No buckets");
            _suppressSelection = false;
            UpdateActionButtonsState();
            ClearObjects(failed: true);
            ShowStatus("The buckets could not be read", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            if (gen == _gen) SetBusy(false);
        }
    }

    private void OnBucketChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnBucketChangedCore(sender, e), nameof(OnBucketChanged));

    private async Task OnBucketChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection || CurrentBucket is null) return;
        PrefixBox.Text = string.Empty;
        ObjectFilterBox.Text = string.Empty;
        await LoadObjectsAsync();
    }

    /// <summary>Every reading gets a number. Only the newest one may fill the page.</summary>
    private int _gen;
    private bool _failed;
    private (Guid Profile, string Bucket, string Prefix) _listed;

    private void ClearObjects(bool failed = false)
    {
        _failed = failed;
        _listed = default;
        _allObjects.Clear();
        ApplyFilter();
    }

    private async Task LoadObjectsAsync()
    {
        if (CurrentProfile is not { } profile || CurrentBucket is not { Length: > 0 } bucket) return;

        int gen = ++_gen;
        string prefix = PrefixBox.Text;
        SetBusy(true);
        if (_listed != (profile.Id, bucket, prefix)) ClearObjects();
        try
        {
            IReadOnlyList<S3ObjectItem> items = await App.S3ClientService.ListObjectsAsync(profile, bucket, prefix);
            if (gen != _gen) return;
            _listed = (profile.Id, bucket, prefix);
            _failed = false;
            _allObjects.Clear();
            _allObjects.AddRange(items);
            ApplyFilter();
            App.ViewModel.SetActivity($"S3 s3://{bucket}/{prefix} · {items.Count} item(s)");
        }
        catch (Exception ex)
        {
            if (gen != _gen) return;
            ClearObjects(failed: true);
            ShowStatus("The files could not be read", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            if (gen == _gen) SetBusy(false);
        }
    }

    private void OnObjectFilterChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void ApplyFilter()
    {
        string q = ObjectFilterBox?.Text.Trim() ?? string.Empty;
        _filteredObjects.Clear();
        foreach (S3ObjectItem item in _allObjects)
        {
            if (string.IsNullOrEmpty(q) || item.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase))
                _filteredObjects.Add(item);
        }

        if (EmptyStatePanel is not null)
        {
            bool empty = _filteredObjects.Count == 0 && !BusyRing.IsActive && !_failed;
            EmptyStatePanel.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
            if (CurrentProfile is null)
                EmptyStateText.Text = "Add your storage to see its files.";
            else if (CurrentBucket is null)
                EmptyStateText.Text = "There are no buckets yet. Choose New bucket in the menu above.";
            else if (_allObjects.Count == 0)
                EmptyStateText.Text = "Nothing in here. Drop files here to upload them.";
            else
                EmptyStateText.Text = $"No files matching '{q}'";
        }
    }

    private void OnPrefixKeyDown(object sender, KeyRoutedEventArgs e) => UiSafe.Fire(OnPrefixKeyDownCore(sender, e), nameof(OnPrefixKeyDown));

    private async Task OnPrefixKeyDownCore(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            await LoadObjectsAsync();
        }
    }

    private void OnUpPrefixClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUpPrefixClickCore(sender, e), nameof(OnUpPrefixClick));

    private async Task OnUpPrefixClickCore(object sender, RoutedEventArgs e)
    {
        PrefixBox.Text = AwsS3ClientService.GetParentPrefix(PrefixBox.Text);
        await LoadObjectsAsync();
    }

    private void OnRefreshObjectsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRefreshObjectsClickCore(sender, e), nameof(OnRefreshObjectsClick));

    private async Task OnRefreshObjectsClickCore(object sender, RoutedEventArgs e) => await LoadObjectsAsync();

    private void OnObjectDoubleTapped(object sender, DoubleTappedRoutedEventArgs e) => UiSafe.Fire(OnObjectDoubleTappedCore(sender, e), nameof(OnObjectDoubleTapped));

    private async Task OnObjectDoubleTappedCore(object sender, DoubleTappedRoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: S3ObjectItem item })
            await OpenOrPreviewObjectAsync(item);
    }

    private void OnPreviewObjectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPreviewObjectClickCore(sender, e), nameof(OnPreviewObjectClick));

    private async Task OnPreviewObjectClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: S3ObjectItem item })
            await OpenOrPreviewObjectAsync(item);
    }

    private async Task OpenOrPreviewObjectAsync(S3ObjectItem item)
    {
        if (item.IsFolder)
        {
            PrefixBox.Text = item.Key;
            ObjectFilterBox.Text = string.Empty;
            await LoadObjectsAsync();
            return;
        }

        if (_dialogOpen || CurrentProfile is not { } profile || string.IsNullOrWhiteSpace(CurrentBucket)) return;
        _dialogOpen = true;
        SetBusy(true);
        try
        {
            FileTextPreviewResult preview = await App.S3ClientService.ReadTextPreviewDetailedAsync(profile, CurrentBucket, item.Key);
            SetBusy(false);
            await FilePreviewDialog.ShowAsync(
                XamlRoot,
                $"S3 Preview — s3://{CurrentBucket}/{item.Key} ({item.SizeDisplay})",
                preview,
                allowEdit: false);
        }
        catch (Exception ex)
        {
            ShowStatus("Preview failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnUploadObjectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadObjectClickCore(sender, e), nameof(OnUploadObjectClick));

    private async Task OnUploadObjectClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is null || string.IsNullOrWhiteSpace(CurrentBucket) || App.MainWindowInstance is null)
            return;

        FileOpenPicker picker = new();
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        IReadOnlyList<StorageFile> files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0) return;

        await UploadLocalItemsToS3Async(files.Select(f => f.Path).ToList());
    }

    private void OnUploadFolderClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadFolderClickCore(sender, e), nameof(OnUploadFolderClick));

    private async Task OnUploadFolderClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is null || string.IsNullOrWhiteSpace(CurrentBucket) || App.MainWindowInstance is null)
            return;

        FolderPicker picker = new();
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFolder? folder = await picker.PickSingleFolderAsync();
        if (folder is null || string.IsNullOrWhiteSpace(folder.Path)) return;

        await UploadLocalItemsToS3Async((string[])[folder.Path]);
    }

    private void OnObjectsDragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems) && CurrentProfile is not null && !string.IsNullOrWhiteSpace(CurrentBucket))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = $"Upload files/folders to s3://{CurrentBucket}/{AwsS3ClientService.NormalizePrefix(PrefixBox.Text)}";
            e.DragUIOverride.IsCaptionVisible = true;
        }
    }

    private void OnObjectsDrop(object sender, DragEventArgs e) => UiSafe.Fire(OnObjectsDropCore(sender, e), nameof(OnObjectsDrop));

    private async Task OnObjectsDropCore(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems) || CurrentProfile is null || string.IsNullOrWhiteSpace(CurrentBucket))
            return;
        IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
        List<string> paths = items
            .Where(i => i is StorageFile or StorageFolder)
            .Select(i => i.Path)
            .Where(p => !string.IsNullOrEmpty(p))
            .ToList();
        if (paths.Count > 0)
            await UploadLocalItemsToS3Async(paths);
    }

    private async Task UploadLocalItemsToS3Async(IReadOnlyList<string> localPaths)
    {
        if (CurrentProfile is not { } profile || string.IsNullOrWhiteSpace(CurrentBucket) || localPaths.Count == 0)
            return;

        string prefix = AwsS3ClientService.NormalizePrefix(PrefixBox.Text);
        _transferCts?.Cancel();
        _transferCts?.Dispose();
        _transferCts = new CancellationTokenSource();
        CancellationToken ct = _transferCts.Token;

        StartS3TransferUi("Scanning files and folders…");
        LocalUploadPlan plan;
        try
        {
            plan = await Task.Run(() => LocalUploadPlanner.BuildPlan(localPaths), ct);
        }
        catch (OperationCanceledException)
        {
            EndS3TransferUi();
            return;
        }

        if (plan.Files.Count == 0 && plan.RelativeDirectories.Count == 0)
        {
            EndS3TransferUi();
            ShowStatus("Nothing to upload", "The selected folder contains no uploadable files or subfolders.", InfoBarSeverity.Warning);
            return;
        }

        string startMsg = plan.RootFolderCount > 0
            ? $"Uploading {plan.Files.Count} file(s) across {plan.RelativeDirectories.Count} folder(s) to s3://{CurrentBucket}/{prefix}…"
            : $"Uploading {plan.Files.Count} object(s) to s3://{CurrentBucket}/{prefix}…";
        StartS3TransferUi(startMsg);
        int uploaded = 0;

        try
        {
            Progress<TransferProgressInfo> progress = new(info => UpdateS3TransferUi(info, string.Empty));
            uploaded = await App.S3ClientService.UploadPlanAsync(profile, CurrentBucket, prefix, plan, progress, ct);

            string doneMsg = plan.RootFolderCount > 0
                ? $"Uploaded {uploaded} object(s) ({plan.RelativeDirectories.Count} folder(s)) to s3://{CurrentBucket}/{prefix}"
                : $"Uploaded {uploaded} object(s) to s3://{CurrentBucket}/{prefix}";
            ShowStatus("Uploaded", doneMsg, InfoBarSeverity.Success);
            await LoadObjectsAsync();
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", $"Upload cancelled after {uploaded}/{plan.Files.Count} object(s).", InfoBarSeverity.Warning);
            await LoadObjectsAsync();
        }
        catch (Exception ex)
        {
            ShowStatus("Upload failed", PageKit.Why(ex), InfoBarSeverity.Error);
            await LoadObjectsAsync();
        }
        finally
        {
            EndS3TransferUi();
        }
    }

    private void OnDownloadObjectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDownloadObjectClickCore(sender, e), nameof(OnDownloadObjectClick));

    private async Task OnDownloadObjectClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { } profile || string.IsNullOrWhiteSpace(CurrentBucket) || App.MainWindowInstance is null)
            return;
        if (sender is not FrameworkElement { Tag: S3ObjectItem item } || item.IsFolder) return;

        FileSavePicker picker = new() { SuggestedFileName = item.DisplayName };
        string ext = Path.GetExtension(item.DisplayName);
        picker.FileTypeChoices.Add("File", [string.IsNullOrEmpty(ext) ? ".bin" : ext]);

        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFile? target = await picker.PickSaveFileAsync();
        if (target is null) return;

        _transferCts?.Cancel();
        _transferCts?.Dispose();
        _transferCts = new CancellationTokenSource();
        StartS3TransferUi($"Downloading {item.DisplayName}…");

        Progress<TransferProgressInfo> progress = new(info => UpdateS3TransferUi(info, string.Empty));
        try
        {
            await App.S3ClientService.DownloadObjectAsync(profile, CurrentBucket, item.Key, target.Path, progress, _transferCts.Token);
            ShowStatus("Downloaded", $"Saved {item.Key} to {target.Path}", InfoBarSeverity.Success);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", $"Download of {item.DisplayName} was cancelled.", InfoBarSeverity.Warning);
        }
        catch (Exception ex)
        {
            ShowStatus("Download failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            EndS3TransferUi();
        }
    }

    private void OnCancelS3TransferClick(object sender, RoutedEventArgs e) => _transferCts?.Cancel();

    private RunningTask? _runningTask;

    private void StartS3TransferUi(string label)
    {
        App.ViewModel.EndTask(_runningTask);
        _runningTask = App.ViewModel.BeginTask("Transfer", $"S3 transfer · {CurrentProfile?.Name}", label);
        S3TransferLabel.Text = label;
        S3TransferProgressBar.IsIndeterminate = true;
        S3TransferProgressBar.Value = 0;
        S3TransferCard.Visibility = Visibility.Visible;
        S3StatusBar.IsOpen = false;
    }

    private void UpdateS3TransferUi(TransferProgressInfo info, string batchTag)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            string label = batchTag + info.Summary;
            S3TransferLabel.Text = label;
            S3TransferProgressBar.IsIndeterminate = info.IsIndeterminate;
            if (!info.IsIndeterminate)
                S3TransferProgressBar.Value = info.Percent;
            App.ViewModel.SetActivity(label);
            if (_runningTask is not null)
                App.ViewModel.UpdateTask(_runningTask, label, info.IsIndeterminate, info.IsIndeterminate ? null : info.Percent);
        });
    }

    private void EndS3TransferUi()
    {
        App.ViewModel.EndTask(_runningTask);
        _runningTask = null;
        S3TransferCard.Visibility = Visibility.Collapsed;
        S3TransferProgressBar.IsIndeterminate = false;
    }

    private void OnPresignObjectClick(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { } profile || string.IsNullOrWhiteSpace(CurrentBucket)) return;
        if (sender is not FrameworkElement { Tag: S3ObjectItem item } || item.IsFolder) return;

        try
        {
            string url = App.S3ClientService.GeneratePresignedUrl(profile, CurrentBucket, item.Key, TimeSpan.FromHours(1));
            ClipboardHelper.Copy(url);
            ShowStatus("Presigned URL copied", $"Copied 1-hour download URL for {item.DisplayName} to clipboard.", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("Presign failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    private void OnDeleteObjectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDeleteObjectClickCore(sender, e), nameof(OnDeleteObjectClick));

    private async Task OnDeleteObjectClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || CurrentProfile is not { } profile || string.IsNullOrWhiteSpace(CurrentBucket)) return;
        if (sender is not FrameworkElement { Tag: S3ObjectItem item } || item.IsFolder) return;

        _dialogOpen = true;
        try
        {
            ContentDialog confirm = new()
            {
                Title = $"Delete '{item.DisplayName}'?",
                Content = $"Permanently delete s3://{CurrentBucket}/{item.Key}?",
                PrimaryButtonText = "Delete",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = XamlRoot
            };

            if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;

            await App.S3ClientService.DeleteObjectAsync(profile, CurrentBucket, item.Key);
            ShowStatus("Deleted", $"Deleted s3://{CurrentBucket}/{item.Key}", InfoBarSeverity.Success);
            await LoadObjectsAsync();
        }
        catch (Exception ex)
        {
            ShowStatus("Delete failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            _dialogOpen = false;
        }
    }

    private void OnCreateBucketClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCreateBucketClickCore(sender, e), nameof(OnCreateBucketClick));

    private async Task OnCreateBucketClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || CurrentProfile is not { } profile) return;
        _dialogOpen = true;
        try
        {
            TextBox nameBox = new() { PlaceholderText = "my-new-bucket" };
            ContentDialog dlg = new()
            {
                Title = "Create S3 Bucket",
                Content = nameBox,
                PrimaryButtonText = "Create",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = XamlRoot
            };

            PageKit.Require(dlg, nameBox);
            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(nameBox.Text))
                return;

            await App.S3ClientService.CreateBucketAsync(profile, nameBox.Text.Trim());
            await LoadBucketsAsync();
        }
        catch (Exception ex)
        {
            ShowStatus("Create bucket failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            _dialogOpen = false;
        }
    }

    private void OnAddProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddProfileClickCore(sender, e), nameof(OnAddProfileClick));

    private async Task OnAddProfileClickCore(object sender, RoutedEventArgs e) => await ShowS3ProfileDialogAsync(existing: null);

    private void OnEditProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnEditProfileClickCore(sender, e), nameof(OnEditProfileClick));

    private async Task OnEditProfileClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is { } profile)
            await ShowS3ProfileDialogAsync(profile);
    }

    private async Task ShowS3ProfileDialogAsync(S3Profile? existing)
    {
        bool isEdit = existing is not null;
        TextBox nameBox = new() { Header = "Profile Name", PlaceholderText = "My S3 storage", Text = existing?.Name ?? string.Empty };
        TextBox endpointBox = new() { Header = "Endpoint URL (leave blank for AWS S3)", PlaceholderText = "https://s3.example.com", Text = existing?.EndpointUrl ?? string.Empty };
        TextBox regionBox = new() { Header = "Region", Text = existing?.Region ?? "us-east-1" };
        TextBox accessKeyBox = new() { Header = "Access Key ID", Text = existing?.AccessKey ?? string.Empty };
        PasswordBox secretKeyBox = new()
        {
            Header = "Secret Access Key (DPAPI-encrypted)",
            PlaceholderText = isEdit && !string.IsNullOrEmpty(existing?.ProtectedSecretKey) ? "Saved — leave blank to keep" : string.Empty
        };
        TextBox defaultBucketBox = new() { Header = "Default Bucket (optional)", Text = existing?.DefaultBucket ?? string.Empty };
        CheckBox pathStyleCheck = new() { Content = "Force Path-Style URLs (recommended for RustFS / MinIO / R2)", IsChecked = existing?.ForcePathStyle ?? true };

        S3Profile BuildCandidate() => new()
        {
            Id = existing?.Id ?? Guid.NewGuid(),
            Name = string.IsNullOrWhiteSpace(nameBox.Text) ? "S3 storage" : nameBox.Text.Trim(),
            EndpointUrl = endpointBox.Text.Trim(),
            Region = string.IsNullOrWhiteSpace(regionBox.Text) ? "us-east-1" : regionBox.Text.Trim(),
            AccessKey = accessKeyBox.Text.Trim(),
            ProtectedSecretKey = !string.IsNullOrEmpty(secretKeyBox.Password)
                ? App.S3Protector.Protect(secretKeyBox.Password)
                : existing?.ProtectedSecretKey,
            DefaultBucket = defaultBucketBox.Text.Trim(),
            ForcePathStyle = pathStyleCheck.IsChecked == true
        };

        Button testBtn = new() { Content = "Test Connection" };
        ProgressRing testRing = new() { Width = 18, Height = 18, IsActive = false, Visibility = Visibility.Collapsed };
        InfoBar testBar = new() { IsOpen = false, IsClosable = true };

        testBtn.Click += (_, _) => UiSafe.Fire(TestAsync(), "TestConnection");

        async Task TestAsync()
        {
            if (string.IsNullOrWhiteSpace(accessKeyBox.Text)) return;
            testBtn.IsEnabled = false;
            testRing.IsActive = true;
            testRing.Visibility = Visibility.Visible;
            try
            {
                (bool ok, string msg) = await App.S3ClientService.TestConnectionAsync(BuildCandidate());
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

        StackPanel panel = new() { Spacing = 10, MinWidth = 440 };
        panel.Children.Add(nameBox);
        panel.Children.Add(endpointBox);
        panel.Children.Add(regionBox);
        panel.Children.Add(accessKeyBox);
        panel.Children.Add(secretKeyBox);
        panel.Children.Add(defaultBucketBox);
        panel.Children.Add(pathStyleCheck);
        panel.Children.Add(testRow);
        panel.Children.Add(testBar);

        ContentDialog dlg = new()
        {
            Title = isEdit ? $"Edit {existing!.Name}" : "Add S3 storage",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            PrimaryButtonText = "Save Profile",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        PageKit.Require(dlg, accessKeyBox, testBtn);
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary || string.IsNullOrWhiteSpace(accessKeyBox.Text))
            return;

        S3Profile saved = BuildCandidate();
        int idx = _storageDoc.S3Profiles.FindIndex(p => p.Id == saved.Id);
        if (idx >= 0)
            _storageDoc.S3Profiles[idx] = saved;
        else
            _storageDoc.S3Profiles.Add(saved);

        await App.StorageProfileStore.SaveAsync(_storageDoc);
        await ReloadProfilesAsync(saved.Id);
    }

    private void OnDeleteProfileClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDeleteProfileClickCore(sender, e), nameof(OnDeleteProfileClick));

    private async Task OnDeleteProfileClickCore(object sender, RoutedEventArgs e)
    {
        if (CurrentProfile is not { } profile) return;
        ContentDialog confirm = new()
        {
            Title = $"Remove {profile.Name} from OpsDesk?",
            Content = "Remove saved S3 credentials from OpsDesk? Your buckets and objects are untouched.",
            PrimaryButtonText = "Remove",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;

        _storageDoc.S3Profiles.RemoveAll(p => p.Id == profile.Id);
        App.S3ClientService.InvalidateProfile(profile.Id);
        await App.StorageProfileStore.SaveAsync(_storageDoc);
        await ReloadProfilesAsync();
    }

    private void SetBusy(bool busy)
    {
        BusyRing.IsActive = busy;
        BusyRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        S3BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (!busy) ApplyFilter();
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        S3StatusBar.Title = title;
        S3StatusBar.Message = message;
        S3StatusBar.Severity = severity;
        S3StatusBar.IsOpen = true;
    }
}
