using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Windows.ApplicationModel.DataTransfer;

namespace OpsDesk.App.Views;

/// <summary>SFTP studio extras: permissions dialog, checksum, folder size and bookmarks.</summary>
public sealed partial class FileTransferPage
{
    private static readonly FileBookmarkStore Bookmarks = new();

    private bool RequireSftpProfile(out FtpProfile profile)
    {
        profile = CurrentProfile!;
        if (CurrentProfile is { Protocol: FileTransferProtocol.Sftp }) return true;
        ShowStatus("SFTP only", "This action needs an SFTP profile.", InfoBarSeverity.Informational);
        return false;
    }

    /// <summary>Stage privately over SFTP, then install with a .bak backup through the host's elevation mode. The file content never appears in a command line.</summary>
    private async Task SafeInstallAsync(HostCardViewModel host, FtpProfile profile, string path, string content)
    {
        string staged = await App.FileTransferService.StageTextAsync(profile, content);
        HostConfig cfg = host.Config.Clone();
        string script = RemoteActionCommands.Elevate(SafeConfigEdit.BuildInstallScript(staged, path), cfg.ElevationMode);
        CommandExecutionResult res = await App.ConnectorRegistry.ExecuteCommandAsync(cfg, script, TimeSpan.FromSeconds(60));
        if (!res.Success)
        {
            try { await App.ConnectorRegistry.ExecuteCommandAsync(host.Config.Clone(), SafeConfigEdit.BuildCleanupCommand(staged), TimeSpan.FromSeconds(15)); } catch { }
            string why = string.IsNullOrWhiteSpace(res.StdErr) ? res.CombinedOutput : res.StdErr;
            if (PrivilegeElevation.IsSudoAuthFailure(res.ExitCode, res.StdErr))
                why = "Elevation was refused. Set a sudo/doas mode on this host (Edit host › Privilege). " + why;
            throw new IOException(why.Trim().Length == 0 ? $"Install failed (exit {res.ExitCode})." : why.Trim());
        }
        AppLog.Info("Files", 1100, $"Safe-saved {path} on {host.Config.Name} (backup {path}.bak)");
    }

    private void OnPermissionsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPermissionsClickCore(sender, e), nameof(OnPermissionsClick));

    private async Task OnPermissionsClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || sender is not FrameworkElement { Tag: RemoteFileEntry entry } || !RequireSftpProfile(out FtpProfile profile)) return;
        _dialogOpen = true;
        try
        {
            int initial = FilePermissions.TryFromSymbolic(entry.Permissions, out int m) ? m : entry.IsDirectory ? 0b111_101_101 : 0b110_100_100;
            var mode = new TextBox { Header = "Mode (octal)", Text = FilePermissions.ToOctal(initial), MaxLength = 4 };
            var preview = new TextBlock { FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas") };
            var warning = new TextBlock { TextWrapping = TextWrapping.Wrap, Foreground = PageKit.Warn };
            var recursive = new CheckBox { Content = "Apply to everything inside (symlinks are skipped)", Visibility = entry.IsDirectory ? Visibility.Visible : Visibility.Collapsed };
            var fileMode = new TextBox { Header = "Mode for files inside (octal, blank = leave files unchanged)", Text = "644", MaxLength = 4, Visibility = Visibility.Collapsed };
            var owner = new TextBox { Header = "Change owner (optional, user:group)", PlaceholderText = "leave blank to keep the owner", MaxLength = 70 };

            // Checkbox grid (rows: owner/group/other, columns: read/write/execute) kept in sync with the octal box.
            var grid = new Grid { ColumnSpacing = 8, RowSpacing = 2 };
            for (int c = 0; c < 4; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = c == 0 ? new GridLength(70) : GridLength.Auto });
            for (int r = 0; r < 4; r++) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            string[] perms = ["Read", "Write", "Execute"], whos = ["Owner", "Group", "Other"];
            var boxes = new CheckBox[3, 3];
            bool syncing = false;
            for (int p = 0; p < 3; p++)
            {
                var hdr = PageKit.Text(perms[p], 12, fg: PageKit.Muted);
                Grid.SetColumn(hdr, p + 1);
                grid.Children.Add(hdr);
            }
            for (int w = 0; w < 3; w++)
            {
                var label = PageKit.Text(whos[w], 12);
                label.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetRow(label, w + 1);
                grid.Children.Add(label);
                for (int p = 0; p < 3; p++)
                {
                    int who = w, perm = p;
                    var cb = new CheckBox { MinWidth = 0, Content = string.Empty, IsChecked = PermissionGrid.IsSet(initial, who, perm) };
                    cb.Click += (_, _) =>
                    {
                        if (syncing) return;
                        int cur = FilePermissions.TryParseOctal(mode.Text, out int parsedNow) ? parsedNow : 0;
                        int next = PermissionGrid.With(cur & 0xFFF, who, perm, cb.IsChecked == true);
                        syncing = true;
                        mode.Text = FilePermissions.ToOctal(next);
                        syncing = false;
                    };
                    boxes[w, p] = cb;
                    Grid.SetRow(cb, w + 1);
                    Grid.SetColumn(cb, p + 1);
                    grid.Children.Add(cb);
                }
            }

            void Refresh()
            {
                bool ok = FilePermissions.TryParseOctal(mode.Text, out int parsed);
                preview.Text = ok ? $"{(entry.IsDirectory ? 'd' : '-')}{FilePermissions.ToSymbolic(parsed)}" : "Enter 3–4 octal digits, e.g. 755";
                warning.Text = ok ? FilePermissions.Warning(parsed, entry.IsDirectory) ?? string.Empty : string.Empty;
                fileMode.Visibility = recursive.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
                if (ok && !syncing)
                {
                    syncing = true;
                    for (int w = 0; w < 3; w++)
                        for (int p = 0; p < 3; p++)
                            boxes[w, p].IsChecked = PermissionGrid.IsSet(parsed, w, p);
                    syncing = false;
                }
            }
            mode.TextChanged += (_, _) => Refresh();
            recursive.Click += (_, _) => Refresh();
            Refresh();

            var panel = new StackPanel { Spacing = 10, MinWidth = 380 };
            panel.Children.Add(PageKit.Text(entry.FullPath, 12, fg: PageKit.Muted));
            panel.Children.Add(grid);
            panel.Children.Add(mode);
            panel.Children.Add(preview);
            panel.Children.Add(warning);
            panel.Children.Add(recursive);
            panel.Children.Add(fileMode);
            panel.Children.Add(owner);

            var dlg = new ContentDialog
            {
                Title = $"Permissions: {entry.Name}",
                Content = panel,
                PrimaryButtonText = "Apply",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = XamlRoot
            };
            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
            if (!FilePermissions.TryParseOctal(mode.Text, out int newMode)) { ShowStatus("Invalid mode", "Enter 3–4 octal digits.", InfoBarSeverity.Warning); return; }

            int? files = null;
            if (recursive.IsChecked == true && !string.IsNullOrWhiteSpace(fileMode.Text))
            {
                if (!FilePermissions.TryParseOctal(fileMode.Text, out int fm)) { ShowStatus("Invalid file mode", "Enter 3–4 octal digits.", InfoBarSeverity.Warning); return; }
                files = fm;
            }

            string ownerSpec = string.Empty;
            HostCardViewModel? chownHost = null;
            if (!string.IsNullOrWhiteSpace(owner.Text))
            {
                if (!RemoteFileCommands.TryNormalizeOwner(owner.Text, out ownerSpec))
                {
                    ShowStatus("Invalid owner", "Use user, user:group or :group (letters, digits, '.', '_', '-').", InfoBarSeverity.Warning);
                    return;
                }
                chownHost = App.ViewModel.AllHosts.FirstOrDefault(h => h.Config.Id == profile.Id);
                if (chownHost is null)
                {
                    ShowStatus("Owner not changed", "Changing the owner needs an SSH host with its own sudo/doas settings; this profile is not linked to a host.", InfoBarSeverity.Warning);
                    return;
                }
            }

            SetBusy(true);
            int changed = await App.FileTransferService.ChmodAsync(profile, entry.FullPath, entry.IsDirectory, newMode, recursive.IsChecked == true, files);
            AppLog.Info("Files", LogEvents.ActionOk, $"chmod {FilePermissions.ToOctal(newMode)} on {changed} item(s) under '{entry.Name}' ({profile.Name}).");
            string summary = $"{changed} item(s) set to {FilePermissions.ToOctal(newMode)}.";

            if (chownHost is not null)
            {
                SetBusy(false);
                bool recurse = recursive.IsChecked == true && entry.IsDirectory;
                string chown = RemoteFileCommands.BuildChown(ownerSpec, entry.FullPath, recurse);
                HostConfig cfg = chownHost.Config.Clone();
                if (await PageKit.ConfirmScriptAsync(XamlRoot, "Change owner", $"Change the owner of {entry.FullPath} to {ownerSpec}" + (recurse ? " and everything inside it." : "."), chown, "Run chown", risky: true))
                {
                    SetBusy(true);
                    CommandExecutionResult res = await App.ConnectorRegistry.ExecuteCommandAsync(cfg, RemoteFileCommands.Elevated(chown, cfg.ElevationMode), TimeSpan.FromSeconds(120));
                    if (!res.Success)
                    {
                        string why = string.IsNullOrWhiteSpace(res.StdErr) ? res.CombinedOutput : res.StdErr;
                        if (PrivilegeElevation.IsSudoAuthFailure(res.ExitCode, res.StdErr))
                            why = "Elevation was refused. Set a sudo/doas mode on this host (Edit host › Privilege). " + why;
                        throw new IOException(why.Trim().Length == 0 ? $"chown failed (exit {res.ExitCode})." : why.Trim());
                    }
                    AppLog.Info("Files", LogEvents.ActionOk, $"chown {ownerSpec} on '{entry.Name}' ({profile.Name}).");
                    summary += $" Owner set to {ownerSpec}.";
                }
            }

            ShowStatus("Permissions updated", summary, InfoBarSeverity.Success);
            await LoadDirectoryAsync(_currentResolvedPath);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "chmod failed: " + ex.Message);
            ShowStatus("Permissions failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            SetBusy(false);
            _dialogOpen = false;
        }
    }

    private void OnChecksumClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnChecksumClickCore(sender, e), nameof(OnChecksumClick));

    private async Task OnChecksumClickCore(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || sender is not FrameworkElement { Tag: RemoteFileEntry entry } || !RequireSftpProfile(out FtpProfile profile)) return;
        if (entry.IsDirectory) { ShowStatus("Checksum", "Pick a file; folders have no single checksum.", InfoBarSeverity.Informational); return; }

        _dialogOpen = true;
        try
        {
            SetBusy(true);
            TransferLabel.Text = $"Hashing {entry.Name}…";
            TransferCard.Visibility = Visibility.Visible;
            TransferProgressBar.Value = 0;
            var progress = new Progress<long>(b =>
            {
                if (entry.SizeBytes > 0) TransferProgressBar.Value = Math.Min(100, 100.0 * b / entry.SizeBytes);
            });
            string hash;
            try { hash = await App.FileTransferService.Sha256Async(profile, entry.FullPath, progress); }
            finally { TransferCard.Visibility = Visibility.Collapsed; SetBusy(false); }

            var expected = new TextBox { Header = "Compare with expected SHA-256 (optional)", PlaceholderText = "paste the published checksum" };
            var verdict = new TextBlock { TextWrapping = TextWrapping.Wrap };
            expected.TextChanged += (_, _) =>
            {
                string want = expected.Text.Trim().ToLowerInvariant();
                if (want.Length == 0) { verdict.Text = string.Empty; return; }
                bool match = string.Equals(want, hash, StringComparison.Ordinal);
                verdict.Text = match ? "✔ Match" : "✘ Does not match";
                verdict.Foreground = match ? PageKit.Good : PageKit.Bad;
            };
            var hashBox = new TextBox { Text = hash, IsReadOnly = true, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"), TextWrapping = TextWrapping.Wrap };
            var panel = new StackPanel { Spacing = 10, MinWidth = 460 };
            panel.Children.Add(PageKit.Text($"{entry.FullPath}  ·  {entry.SizeDisplay}", 12, fg: PageKit.Muted));
            panel.Children.Add(hashBox);
            panel.Children.Add(expected);
            panel.Children.Add(verdict);

            var dlg = new ContentDialog
            {
                Title = "SHA-256",
                Content = panel,
                PrimaryButtonText = "Copy hash",
                CloseButtonText = "Close",
                XamlRoot = XamlRoot
            };
            if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary)
            {
                ClipboardHelper.Copy(hash, isSecret: false);
            }
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "Checksum failed: " + ex.Message);
            ShowStatus("Checksum failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            _dialogOpen = false;
        }
    }

    private void OnFolderSizeClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnFolderSizeClickCore(sender, e), nameof(OnFolderSizeClick));

    private async Task OnFolderSizeClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: RemoteFileEntry entry } || !RequireSftpProfile(out FtpProfile profile)) return;
        if (!entry.IsDirectory) { ShowStatus("Size", $"{entry.Name} is {entry.SizeDisplay}.", InfoBarSeverity.Informational); return; }

        CancellationTokenSource myCts = NewTransferCts();
        StartTransferUi($"Measuring {entry.Name}…");
        try
        {
            Progress<long> progress = new(b => DispatcherQueue.TryEnqueue(() => TransferLabel.Text = $"Measuring {entry.Name}… {PageKit.Bytes(b)} so far"));
            FolderSizeResult r = await App.FileTransferService.DirectorySizeAsync(profile, entry.FullPath, progress: progress, ct: myCts.Token);
            string partial = r.Truncated ? " (stopped early; at least this much)" : string.Empty;
            ShowStatus($"{entry.Name}: {PageKit.Bytes(r.Bytes)}{partial}", $"{r.Files:N0} files in {r.Folders:N0} folders.", InfoBarSeverity.Informational);
        }
        catch (OperationCanceledException)
        {
            ShowStatus("Cancelled", "Folder size calculation was cancelled.", InfoBarSeverity.Warning);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Files", LogEvents.ActionFailed, "Folder size failed: " + ex.Message);
            ShowStatus("Folder size failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            EndTransferUi(myCts);
        }
    }

    private void OnCopyPathClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: RemoteFileEntry entry }) return;
        ClipboardHelper.Copy(entry.FullPath, isSecret: false);
        ShowStatus("Copied", entry.FullPath, InfoBarSeverity.Success);
    }

    private void OnBookmarksOpening(object? sender, object e)
    {
        BookmarksFlyout.Items.Clear();
        if (CurrentProfile is not { } profile)
        {
            BookmarksFlyout.Items.Add(new MenuFlyoutItem { Text = "Select a profile first", IsEnabled = false });
            return;
        }

        string here = UnifiedFileTransferService.NormalizePath(_currentResolvedPath);
        IReadOnlyList<string> saved = Bookmarks.Get(profile.Id);
        bool isSaved = saved.Contains(here);
        var toggle = new MenuFlyoutItem { Text = isSaved ? $"Remove bookmark: {here}" : $"Bookmark this folder: {here}" };
        toggle.Click += (_, _) =>
        {
            try { Bookmarks.Toggle(profile.Id, here); }
            catch (Exception ex) { AppLog.Warn("Files", LogEvents.ActionFailed, "Saving bookmark failed: " + ex.Message); }
        };
        BookmarksFlyout.Items.Add(toggle);

        if (saved.Count > 0) BookmarksFlyout.Items.Add(new MenuFlyoutSeparator());
        foreach (string path in saved)
        {
            var item = new MenuFlyoutItem { Text = path };
            item.Click += async (_, _) =>
            {
                try { await LoadDirectoryAsync(path); }
                catch (Exception ex) { AppLog.Warn("Files", LogEvents.ActionFailed, "Opening bookmark failed: " + ex.Message); }
            };
            BookmarksFlyout.Items.Add(item);
        }
    }
}
