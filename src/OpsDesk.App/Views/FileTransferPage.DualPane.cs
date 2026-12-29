using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using OpsDesk.App.ViewModels;
using OpsDesk.Core;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Windows.Storage;
using Windows.Storage.Pickers;

namespace OpsDesk.App.Views;

/// <summary>Dual-pane layout: local folder next to the remote listing, with button-driven resumable transfers.</summary>
public sealed partial class FileTransferPage
{
    private static readonly FileBookmarkStore LocalBookmarks =
        new(OpsDesk.Core.AppDataPaths.Combine("local-file-bookmarks.json"), FileBookmarkStore.NormalizeLocalPath);

    private readonly ObservableCollection<LocalFileEntry> _localEntries = [];
    private readonly HashSet<string> _checkedRemote = new(StringComparer.Ordinal);
    private string _localPath = string.Empty;
    private bool _filling;

    private void InitDualPane()
    {
        LocalList.ItemsSource = _localEntries;
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string downloads = Path.Combine(profile, "Downloads");
        LoadLocalFolder(Directory.Exists(downloads) ? downloads : profile);
    }

    private void LoadLocalFolder(string path)
    {
        try
        {
            string full = FileBookmarkStore.NormalizeLocalPath(path);
            IReadOnlyList<LocalFileEntry> list = LocalFolderLister.List(full);
            _localEntries.Clear();
            foreach (LocalFileEntry e in list) _localEntries.Add(e);
            _localPath = full;
            LocalPathBox.Text = full;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "Opening local folder failed: " + ex.Message);
            ShowStatus("Local folder", PageKit.Why(ex), InfoBarSeverity.Warning);
            LocalPathBox.Text = _localPath;
        }
    }

    private void OnLocalRefreshClick(object sender, RoutedEventArgs e) => LoadLocalFolder(_localPath);

    // ---- what is ticked ----

    private void OnRemoteSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // Filtering takes rows away. What was ticked stays ticked.
        if (_filling) return;
        foreach (RemoteFileEntry entry in e.AddedItems.OfType<RemoteFileEntry>()) _checkedRemote.Add(entry.FullPath);
        foreach (RemoteFileEntry entry in e.RemovedItems.OfType<RemoteFileEntry>()) _checkedRemote.Remove(entry.FullPath);
        UpdateCopyButtons();
    }

    private void OnLocalSelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateCopyButtons();

    private void UpdateCopyButtons()
    {
        int down = _checkedRemote.Count, up = LocalList.SelectedItems.Count;
        DownloadSelectedButton.IsEnabled = down > 0;
        DownloadSelectedButton.Content = down > 0 ? $"Copy {down} to this PC →" : "Tick files to copy them to this PC";
        UploadSelectedButton.IsEnabled = up > 0 && CurrentProfile is not null;
        UploadSelectedButton.Content = up > 0 ? $"← Copy {up} to the server" : "Tick files to copy them to the server";
    }

    private void OnRemoteDoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if ((e.OriginalSource as FrameworkElement)?.DataContext is RemoteFileEntry entry) UiSafe.Fire(OpenOrEditAsync(entry), nameof(OnRemoteDoubleTapped));
    }

    private void OnRemoteKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter && e.OriginalSource is ListViewItem { Content: RemoteFileEntry entry })
        {
            e.Handled = true;
            UiSafe.Fire(OpenOrEditAsync(entry), nameof(OnRemoteKeyDown));
        }
        else if (e.Key == Windows.System.VirtualKey.Back)
        {
            e.Handled = true;
            OnUpClick(sender, e);
        }
    }

    private void OnLocalKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter && e.OriginalSource is ListViewItem { Content: LocalFileEntry { IsDirectory: true } dir })
        {
            e.Handled = true;
            LoadLocalFolder(dir.FullPath);
        }
        else if (e.Key == Windows.System.VirtualKey.Back)
        {
            e.Handled = true;
            OnLocalUpClick(sender, e);
        }
    }

    // ---- local pane navigation ----

    private void OnLocalUpClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_localPath)) return;
        string? parent = Directory.GetParent(_localPath)?.FullName;
        if (parent is not null) LoadLocalFolder(parent);
    }

    private void OnLocalPathKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != Windows.System.VirtualKey.Enter) return;
        e.Handled = true;
        LoadLocalFolder(LocalPathBox.Text);
    }

    private void OnLocalDoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        if ((e.OriginalSource as FrameworkElement)?.DataContext is LocalFileEntry { IsDirectory: true } dir)
            LoadLocalFolder(dir.FullPath);
    }

    private void OnLocalBrowseClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnLocalBrowseClickCore(), nameof(OnLocalBrowseClick));

    private async Task OnLocalBrowseClickCore()
    {
        if (App.MainWindowInstance is null) return;
        FolderPicker picker = new();
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFolder? folder = await picker.PickSingleFolderAsync();
        if (folder is not null && !string.IsNullOrWhiteSpace(folder.Path)) LoadLocalFolder(folder.Path);
    }

    private void OnLocalBookmarksOpening(object? sender, object e)
    {
        LocalBookmarksFlyout.Items.Clear();
        if (string.IsNullOrEmpty(_localPath))
        {
            LocalBookmarksFlyout.Items.Add(new MenuFlyoutItem { Text = "No local folder open", IsEnabled = false });
            return;
        }

        IReadOnlyList<string> saved = LocalBookmarks.Get(Guid.Empty);
        bool isSaved = saved.Contains(_localPath);
        string here = _localPath;
        var toggle = new MenuFlyoutItem { Text = isSaved ? $"Remove bookmark: {here}" : $"Bookmark this folder: {here}" };
        toggle.Click += (_, _) =>
        {
            try { LocalBookmarks.Toggle(Guid.Empty, here); }
            catch (Exception ex) { AppLog.Warn("Files", LogEvents.ActionFailed, "Saving local bookmark failed: " + ex.Message); }
        };
        LocalBookmarksFlyout.Items.Add(toggle);

        if (saved.Count > 0) LocalBookmarksFlyout.Items.Add(new MenuFlyoutSeparator());
        foreach (string path in saved)
        {
            var item = new MenuFlyoutItem { Text = path };
            item.Click += (_, _) =>
            {
                if (Directory.Exists(path)) LoadLocalFolder(path);
                else ShowStatus("Bookmark", $"{path} no longer exists.", InfoBarSeverity.Warning);
            };
            LocalBookmarksFlyout.Items.Add(item);
        }
    }

    // ---- button-driven resumable transfers ----

    private CancellationTokenSource BeginBatch(string label)
    {
        CancellationTokenSource cts = NewTransferCts();
        StartTransferUi(label);
        return cts;
    }

    private async Task<string?> VerifyChecksumAsync(FtpProfile profile, string localPath, string remotePath, CancellationToken ct)
    {
        if (profile.Protocol != FileTransferProtocol.Sftp) return "checksum skipped (SFTP only)";
        string local = await LocalFolderLister.Sha256Async(localPath, null, ct);
        string? remote = null;

        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Config.Id == profile.Id);
        if (host is not null)
        {
            try
            {
                CommandExecutionResult res = await App.Ssh.ExecuteCommandAsync(
                    host.Config.Clone(), RemoteFileCommands.BuildSha256Sum(remotePath), TimeSpan.FromMinutes(30), ct);
                if (res.Success && RemoteFileCommands.TryParseSha256Sum(res.StdOut, out string parsed)) remote = parsed;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                AppLog.Warn("Files", LogEvents.ActionFailed, "sha256sum over SSH failed, falling back to SFTP hashing: " + ex.Message);
            }
        }
        remote ??= await App.FileTransferService.Sha256Async(profile, remotePath, null, ct);
        return string.Equals(local, remote, StringComparison.OrdinalIgnoreCase) ? null : "SHA-256 MISMATCH";
    }

    private void OnUploadSelectedClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUploadSelectedClickCore(), nameof(OnUploadSelectedClick));

    private async Task OnUploadSelectedClickCore()
    {
        if (CurrentProfile is not { } profile) { ShowStatus("Upload", "Select a profile first.", InfoBarSeverity.Informational); return; }
        List<LocalFileEntry> items = LocalList.SelectedItems.OfType<LocalFileEntry>().ToList();
        if (items.Count == 0) { ShowStatus("Upload", "Tick the files or folders on this PC first.", InfoBarSeverity.Informational); return; }

        bool verify = VerifyChecksumBox.IsChecked;
        string targetDir = _currentResolvedPath;
        CancellationTokenSource myCts = BeginBatch($"Uploading {items.Count} item(s)…");
        CancellationToken ct = myCts.Token;
        Progress<TransferProgressInfo> progress = new(info => UpdateTransferUi(info, string.Empty));
        int ok = 0, resumed = 0;
        List<string> problems = [];
        try
        {
            foreach (LocalFileEntry file in items.Where(i => !i.IsDirectory))
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    ResumableTransferResult r = await App.FileTransferService.UploadResumableAsync(profile, file.FullPath, targetDir, progress, ct);
                    if (r.ResumedFrom > 0) resumed++;
                    string? bad = verify ? await VerifyChecksumAsync(profile, file.FullPath, r.FinalPath, ct) : null;
                    if (bad is null) ok++;
                    else problems.Add($"{file.Name}: {bad}");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    problems.Add($"{file.Name}: {PageKit.Why(ex)}");
                }
            }

            string[] folders = items.Where(i => i.IsDirectory).Select(i => i.FullPath).ToArray();
            if (folders.Length > 0)
            {
                LocalUploadPlan plan = await Task.Run(() => LocalUploadPlanner.BuildPlan(folders), ct);
                try { ok += await App.FileTransferService.UploadPlanAsync(profile, plan, targetDir, progress, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException) { problems.Add($"Folder upload: {ex.Message}"); }
            }

            string note = resumed > 0 ? $" ({resumed} resumed)" : string.Empty;
            AppLog.Info("Files", LogEvents.ActionOk, $"Uploaded {ok} item(s) to {profile.Name}{note}; {problems.Count} problem(s).");
            if (problems.Count == 0) ShowStatus("Uploaded", $"{ok} file(s) uploaded to {targetDir}{note}.", InfoBarSeverity.Success);
            else ShowStatus("Upload finished with problems", $"{ok} ok. " + string.Join("; ", problems.Take(3)), InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", "Upload cancelled. Partial files (.part) are kept so the next upload resumes.", InfoBarSeverity.Warning);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "Upload failed: " + ex.Message);
            ShowStatus("Upload failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            EndTransferUi(myCts);
        }
        await LoadDirectoryAsync(_currentResolvedPath);
    }

    /// <summary>Downloads a whole remote folder (recursively) into <paramref name="destParent"/>/&lt;folder name&gt;.</summary>
    private async Task<(int Ok, int Resumed)> DownloadFolderAsync(
        FtpProfile profile, RemoteFileEntry dir, string destParent,
        IProgress<TransferProgressInfo> progress, List<string> problems, CancellationToken ct)
    {
        FolderDownloadPlan plan = await App.FileTransferService.PlanFolderDownloadAsync(profile, dir.FullPath, ct: ct);
        string root = TransferPaths.LocalDestination(destParent, dir.Name);
        foreach (string rel in plan.Directories) Directory.CreateDirectory(Path.Combine(root, rel));

        bool verify = VerifyChecksumBox.IsChecked;
        int ok = 0, resumed = 0, i = 0;
        foreach (FolderDownloadItem f in plan.Files)
        {
            ct.ThrowIfCancellationRequested();
            i++;
            string dest = Path.Combine(root, f.LocalRelativePath);
            try
            {
                var tagged = new Progress<TransferProgressInfo>(p => progress.Report(p with { FileName = $"[{i}/{plan.Files.Count}] {f.LocalRelativePath}" }));
                ResumableTransferResult r = await App.FileTransferService.DownloadResumableAsync(profile, f.RemotePath, dest, tagged, ct);
                if (r.ResumedFrom > 0) resumed++;
                string? bad = verify ? await VerifyChecksumAsync(profile, dest, f.RemotePath, ct) : null;
                if (bad is null) ok++;
                else problems.Add($"{f.LocalRelativePath}: {bad}");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                problems.Add($"{f.LocalRelativePath}: {PageKit.Why(ex)}");
            }
        }
        if (plan.SkippedLinks > 0) problems.Add($"{dir.Name}: {plan.SkippedLinks} symbolic link(s) skipped");
        return (ok, resumed);
    }

    private void OnDownloadSelectedClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDownloadSelectedClickCore(), nameof(OnDownloadSelectedClick));

    private async Task OnDownloadSelectedClickCore()
    {
        if (CurrentProfile is not { } profile) { ShowStatus("Download", "Select a profile first.", InfoBarSeverity.Informational); return; }
        List<RemoteFileEntry> items = _allEntries.Where(en => _checkedRemote.Contains(en.FullPath)).ToList();
        if (items.Count == 0) { ShowStatus("Download", "Tick the files or folders on the server first.", InfoBarSeverity.Informational); return; }
        if (!Directory.Exists(_localPath)) { ShowStatus("Download", "Open a local folder first.", InfoBarSeverity.Warning); return; }

        bool verify = VerifyChecksumBox.IsChecked;
        string folder = _localPath;
        CancellationTokenSource myCts = BeginBatch($"Downloading {items.Count} item(s)…");
        CancellationToken ct = myCts.Token;
        Progress<TransferProgressInfo> progress = new(info => UpdateTransferUi(info, string.Empty));
        int ok = 0, resumed = 0;
        List<string> problems = [];
        try
        {
            foreach (RemoteFileEntry entry in items)
            {
                ct.ThrowIfCancellationRequested();
                if (entry.IsDirectory)
                {
                    try
                    {
                        (int n, int r) = await DownloadFolderAsync(profile, entry, folder, progress, problems, ct);
                        ok += n; resumed += r;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        problems.Add($"{entry.Name}: {PageKit.Why(ex)}");
                    }
                    continue;
                }
                try
                {
                    string dest = TransferPaths.LocalDestination(folder, entry.Name);
                    ResumableTransferResult r = await App.FileTransferService.DownloadResumableAsync(profile, entry.FullPath, dest, progress, ct);
                    if (r.ResumedFrom > 0) resumed++;
                    string? bad = verify ? await VerifyChecksumAsync(profile, dest, entry.FullPath, ct) : null;
                    if (bad is null) ok++;
                    else problems.Add($"{entry.Name}: {bad}");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    problems.Add($"{entry.Name}: {PageKit.Why(ex)}");
                }
            }

            string note = resumed > 0 ? $" ({resumed} resumed)" : string.Empty;
            AppLog.Info("Files", LogEvents.ActionOk, $"Downloaded {ok} file(s) from {profile.Name}{note}; {problems.Count} problem(s).");
            if (problems.Count == 0) ShowStatus("Downloaded", $"{ok} file(s) saved to {folder}{note}.", InfoBarSeverity.Success);
            else ShowStatus("Download finished with problems", $"{ok} ok. " + string.Join("; ", problems.Take(3)), InfoBarSeverity.Warning);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", "Download cancelled. Partial files (.part) are kept so the next download resumes.", InfoBarSeverity.Warning);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "Download failed: " + ex.Message);
            ShowStatus("Download failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            EndTransferUi(myCts);
        }
        LoadLocalFolder(_localPath);
    }
}
