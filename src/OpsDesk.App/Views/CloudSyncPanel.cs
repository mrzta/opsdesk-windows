using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using OpsDesk.Core.Sync;

namespace OpsDesk.App.Views;

/// <summary>
/// Settings sync card shared by OneDrive and Google Drive: save/restore the passphrase-encrypted profile
/// (<c>.opsdesk-backup</c>) via the provider's desktop sync folder (no login), plus an optional in-app sign-in
/// when the build ships the provider's public app ID.
/// </summary>
public static class CloudSyncPanel
{
    /// <summary>Serialises every local profile export/import (cloud cards and the Settings file backup).</summary>
    public static readonly SemaphoreSlim ProfileGate = new(1, 1);

    private static readonly TimeSpan NetworkTimeout = TimeSpan.FromMinutes(2);

    public static StackPanel Build(XamlRoot xamlRoot, string provider, string? syncRoot, Func<string, string> backupPath, ICloudBackupClient? signIn)
    {
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(PageKit.Text($"Saves one passphrase-encrypted copy of your hosts, monitors, alerts and other settings to {provider}, so it follows you to your other PCs. It is encrypted on this PC before it is written, so {provider} never sees it in the clear.", 12, fg: PageKit.Muted, wrap: true));
        panel.Children.Add(BuildFolder(xamlRoot, provider, syncRoot, backupPath));
        if (signIn is not null) panel.Children.Add(BuildSignIn(xamlRoot, signIn));
        return panel;
    }

    /// <summary>Maps restore/import failures to a message the user can act on.</summary>
    public static string DescribeRestoreError(Exception ex) => ex switch
    {
        OperationCanceledException => "Cancelled. Nothing was changed.",
        BackupPassphraseException => "Wrong backup passphrase. Nothing was changed.",
        InvalidDataException => "This is not a valid OpsDesk backup, or it is damaged: " + ex.Message,
        CloudSyncException or HttpRequestException => "Could not reach the provider: " + ex.Message,
        CryptographicException => "Your local secret store could not be read or written on this account, so the restore was stopped. Nothing was changed.",
        UnauthorizedAccessException => "Windows denied access to the OpsDesk data folder. Nothing was changed: " + ex.Message,
        IOException => "Restore failed (file error), and the previous settings were put back: " + ex.Message,
        _ => "Restore failed: " + ex.Message,
    };

    private static string DescribeSaveError(Exception ex) => ex switch
    {
        OperationCanceledException => "Cancelled.",
        CloudSyncException or HttpRequestException => "Upload failed: " + ex.Message,
        CryptographicException => "Your local secret store could not be read, so the backup was not created.",
        _ => "Save failed: " + ex.Message,
    };

    private static void CopyCode(string code)
    {
        // The code is also shown in the dialog, so a clipboard failure must not stop sign-in.
        try { ClipboardHelper.Copy(code); }
        catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.ActionOk, "Could not copy the sign-in code to the clipboard: " + ex.GetType().Name); }
    }

    private static async Task<(string Pass, bool Secrets)?> AskSavePassphraseAsync(XamlRoot xamlRoot, string provider, Action<string, Microsoft.UI.Xaml.Media.Brush> say)
    {
        var pw = new PasswordBox { Header = "Backup passphrase (at least 8 characters)", PlaceholderText = "Needed to restore on another PC" };
        var pw2 = new PasswordBox { Header = "Confirm passphrase" };
        var secrets = new CheckBox { Content = "Include secrets (passwords, tokens)", IsChecked = false };
        var body = new StackPanel { Spacing = 8, MinWidth = 400 };
        body.Children.Add(pw); body.Children.Add(pw2); body.Children.Add(secrets);
        body.Children.Add(PageKit.Text("Without secrets, passwords, API tokens and saved commands/URLs that could carry them are left out and must be re-entered after restoring. Saving replaces the previous copy.", 11, fg: PageKit.Muted, wrap: true));
        var dlg = new ContentDialog { Title = $"Save settings to {provider}", Content = body, PrimaryButtonText = "Save", CloseButtonText = "Cancel", XamlRoot = xamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return null;
        if (pw.Password != pw2.Password) { say("Passphrases do not match.", PageKit.Bad); return null; }
        if (pw.Password.Length < 8) { say("Passphrase must be at least 8 characters.", PageKit.Bad); return null; }
        string pass = pw.Password;
        pw.Password = pw2.Password = string.Empty;
        return (pass, secrets.IsChecked == true);
    }

    private static async Task<string?> AskRestorePassphraseAsync(XamlRoot xamlRoot, string provider, string found)
    {
        var pw = new PasswordBox { Header = "Backup passphrase" };
        var body = new StackPanel { Spacing = 8, MinWidth = 400 };
        body.Children.Add(PageKit.Text(found, 12, wrap: true));
        body.Children.Add(pw);
        body.Children.Add(PageKit.Text("Restoring overwrites local hosts, monitors, alerts, tunnels, snippets and UI settings. You must restart OpsDesk afterwards.", 11, fg: PageKit.Warn, wrap: true));
        var dlg = new ContentDialog { Title = $"Restore from {provider}", Content = body, PrimaryButtonText = "Restore", CloseButtonText = "Cancel", XamlRoot = xamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return null;
        string pass = pw.Password;
        pw.Password = string.Empty;
        return pass;
    }

    private static void DeleteQuiet(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static StackPanel BuildFolder(XamlRoot xamlRoot, string provider, string? root, Func<string, string> backupPath)
    {
        var panel = new StackPanel { Spacing = 8 };
        var status = PageKit.Text(root is null ? $"{provider} folder not found. Install and sign in to the {provider} app on this PC." : $"{provider} folder: {root}", 12, fg: root is null ? PageKit.Warn : PageKit.Muted, wrap: true);
        var save = new Button { Content = $"Save settings to {provider}", IsEnabled = root is not null };
        var restore = new Button { Content = $"Restore from {provider}", IsEnabled = root is not null };
        var cancel = new Button { Content = "Cancel", Visibility = Visibility.Collapsed };
        CancellationTokenSource? current = null;
        void Say(string t, Microsoft.UI.Xaml.Media.Brush b) { status.Text = t; status.Foreground = b; }
        void SetBusy(bool on)
        {
            save.IsEnabled = restore.IsEnabled = !on && root is not null;
            cancel.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        }
        cancel.Click += (_, _) => { try { current?.Cancel(); } catch (ObjectDisposedException) { } };
        panel.Unloaded += (_, _) => { try { current?.Cancel(); } catch (ObjectDisposedException) { } };

        save.Click += (_, _) => UiSafe.Fire(SaveAsync(), "CloudFolderSave");
        async Task SaveAsync()
        {
            if (!await ProfileGate.WaitAsync(0)) { Say("Another backup or restore is already running.", PageKit.Warn); return; }
            SetBusy(true);
            string? tmp = null;
            using var cts = new CancellationTokenSource();
            current = cts;
            try
            {
                if (await AskSavePassphraseAsync(xamlRoot, provider, Say) is not var (pass, withSecrets)) return;
                string target = backupPath(root!);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                tmp = target + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
                string t = tmp, p = pass;
                var res = await Task.Run(() => ProfileBackup.Export(AppDataPaths.Root, t, p, withSecrets, cts.Token));
                File.Move(tmp, target, overwrite: true);
                AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Saved encrypted profile to {provider} folder ({res.Files} files).");
                Say($"Saved {res.Files} file(s){(res.SecretsIncluded ? " with secrets" : " without secrets")} to {target}. {provider} will sync it.", PageKit.Good);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Say(DescribeSaveError(ex), ex is OperationCanceledException ? PageKit.Warn : PageKit.Bad);
            }
            finally
            {
                if (tmp is not null) DeleteQuiet(tmp);
                current = null;
                SetBusy(false);
                ProfileGate.Release();
            }
        }

        restore.Click += (_, _) => UiSafe.Fire(RestoreAsync(), "CloudFolderRestore");
        async Task RestoreAsync()
        {
            if (!await ProfileGate.WaitAsync(0)) { Say("Another backup or restore is already running.", PageKit.Warn); return; }
            SetBusy(true);
            using var cts = new CancellationTokenSource();
            current = cts;
            try
            {
                string source = backupPath(root!);
                if (!File.Exists(source)) { Say($"No saved settings found in your {provider} folder yet (or it has not synced to this PC).", PageKit.Warn); return; }
                string? pass = await AskRestorePassphraseAsync(xamlRoot, provider, $"Found a copy from {File.GetLastWriteTime(source):g}.");
                if (pass is null) return;
                IReadOnlyList<string> restored = await Task.Run(() => ProfileBackup.Import(source, AppDataPaths.Root, pass, cts.Token));
                AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Restored encrypted profile from {provider} folder ({restored.Count} files).");
                Say($"Restored {restored.Count} file(s). Restart OpsDesk now to load them; until then changes made in the running app are not saved over the restored files.", PageKit.Good);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Say(DescribeRestoreError(ex), ex is OperationCanceledException ? PageKit.Warn : PageKit.Bad);
            }
            finally
            {
                current = null;
                SetBusy(false);
                ProfileGate.Release();
            }
        }

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(save); row.Children.Add(restore); row.Children.Add(cancel);
        panel.Children.Add(new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto });
        panel.Children.Add(status);
        return panel;
    }

    private static StackPanel BuildSignIn(XamlRoot xamlRoot, ICloudBackupClient client)
    {
        string provider = client.ProviderName;
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(PageKit.Text($"Or sign in with your {provider} account to upload directly, without the desktop app.", 12, fg: PageKit.Muted, wrap: true));

        var status = PageKit.Text("", 12, fg: PageKit.Muted, wrap: true);
        var signIn = new Button { Content = $"Sign in to {provider}" };
        var signOut = new Button { Content = "Sign out" };
        var upload = new Button { Content = "Upload settings" };
        var restore = new Button { Content = $"Restore from {provider}" };
        var cancel = new Button { Content = "Cancel", Visibility = Visibility.Collapsed };
        var busy = new ProgressRing { IsActive = false, Width = 18, Height = 18, Visibility = Visibility.Collapsed };
        CancellationTokenSource? current = null;
        bool userCancelled = false;

        void Say(string text, Microsoft.UI.Xaml.Media.Brush? brush = null) { status.Text = text; status.Foreground = brush ?? PageKit.Muted; }

        void Refresh()
        {
            bool linked = client.IsLinked;
            signIn.Visibility = linked ? Visibility.Collapsed : Visibility.Visible;
            signOut.Visibility = upload.Visibility = restore.Visibility = linked ? Visibility.Visible : Visibility.Collapsed;
            if (linked)
            {
                string up = client.LastUploadUtc is { } u ? $" Last upload {u.ToLocalTime():g}." : "";
                Say($"Signed in as {(string.IsNullOrEmpty(client.AccountName) ? provider + " account" : client.AccountName)}.{up}");
            }
        }

        void SetBusy(bool on)
        {
            busy.IsActive = on;
            busy.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
            signIn.IsEnabled = signOut.IsEnabled = upload.IsEnabled = restore.IsEnabled = !on;
            cancel.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        }

        cancel.Click += (_, _) => { userCancelled = true; try { current?.Cancel(); } catch (ObjectDisposedException) { } };
        panel.Unloaded += (_, _) => { userCancelled = true; try { current?.Cancel(); } catch (ObjectDisposedException) { } };

        // Takes the provider gate (and the profile gate for local backup work) and marks the UI busy
        // before any dialog opens, so a second click cannot start a parallel operation.
        async Task<bool> BeginAsync(bool needsProfile)
        {
            if (!await client.OperationGate.WaitAsync(0)) { Say("Another operation is already running.", PageKit.Warn); return false; }
            if (needsProfile && !await ProfileGate.WaitAsync(0))
            {
                client.OperationGate.Release();
                Say("Another backup or restore is already running.", PageKit.Warn);
                return false;
            }
            userCancelled = false;
            SetBusy(true);
            return true;
        }

        void End(bool needsProfile)
        {
            current = null;
            SetBusy(false);
            if (needsProfile) ProfileGate.Release();
            client.OperationGate.Release();
        }

        string Fail(Exception ex, string what) => ex switch
        {
            OperationCanceledException => userCancelled ? what + " cancelled." : what + " timed out. Check your connection and try again.",
            HttpRequestException => what + " failed: could not reach " + provider + ".",
            _ => what + " failed: " + ex.Message,
        };

        signIn.Click += (_, _) => UiSafe.Fire(SignInAsync(), "CloudSignIn");
        async Task SignInAsync()
        {
            if (!await BeginAsync(false)) return;
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            current = cts;
            ContentDialog? codeDlg = null;
            try
            {
                DeviceLogin login = await client.BeginLoginAsync(cts.Token);
                Say($"Enter the code {login.UserCode} at {login.VerificationUri}, then sign in. Waiting...", PageKit.Warn);
                CopyCode(login.UserCode);
                var codeBox = new TextBox { Text = login.UserCode, IsReadOnly = true, FontSize = 32, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"), HorizontalContentAlignment = HorizontalAlignment.Center };
                var codePanel = new StackPanel { Spacing = 10, MinWidth = 380 };
                codePanel.Children.Add(PageKit.Text($"A browser page opens at {login.VerificationUri}. Enter this code there (we tried to copy it to your clipboard; select it above if not), then sign in with your {provider} account.", 12, wrap: true));
                codePanel.Children.Add(codeBox);
                codeDlg = new ContentDialog { Title = $"Sign in to {provider}", Content = codePanel, CloseButtonText = "Cancel", XamlRoot = xamlRoot };
                var dlg = codeDlg;
                _ = DialogGate.ShowAsync(dlg).ContinueWith(_ =>
                {
                    userCancelled = true;
                    try { cts.Cancel(); } catch (ObjectDisposedException) { }
                }, TaskScheduler.Default);
                if (SafeLauncher.TryOpenBrowser(login.VerificationUri, out string? err) == false && err is not null)
                    Say($"Open {login.VerificationUri} and enter {login.UserCode}. ({err})", PageKit.Warn);
                try { await client.CompleteLoginAsync(login, cts.Token); }
                finally { dlg.Hide(); }
                AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Signed in to {provider} for settings sync.");
                Refresh();
            }
            catch (Exception ex) when (ex is CloudSyncException or HttpRequestException or OperationCanceledException)
            {
                Say(ex is OperationCanceledException ? (userCancelled ? "Sign-in cancelled." : "Sign-in timed out. Start again for a new code.") : ex.Message, PageKit.Bad);
            }
            finally { End(false); }
        }

        signOut.Click += (_, _) => UiSafe.Fire(SignOutAsync(), "CloudSignOut");
        async Task SignOutAsync()
        {
            if (!await BeginAsync(false)) return;
            try
            {
                client.SignOut();
                Say($"Signed out. The copy in {provider} was left in place.");
                Refresh();
            }
            finally { End(false); }
        }

        upload.Click += (_, _) => UiSafe.Fire(UploadAsync(), "CloudUpload");
        async Task UploadAsync()
        {
            if (!await BeginAsync(true)) return;
            string tmp = Path.Combine(Path.GetTempPath(), "opsdesk-" + Guid.NewGuid().ToString("N") + ProfileBackup.Extension);
            using var cts = new CancellationTokenSource();
            current = cts;
            try
            {
                if (await AskSavePassphraseAsync(xamlRoot, provider, (t, b) => Say(t, b)) is not var (pass, withSecrets)) return;
                string p = pass;
                var res = await Task.Run(() => ProfileBackup.Export(AppDataPaths.Root, tmp, p, withSecrets, cts.Token));
                byte[] data = await File.ReadAllBytesAsync(tmp, cts.Token);
                cts.CancelAfter(NetworkTimeout);
                await client.UploadBackupAsync(data, cts.Token);
                AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Uploaded encrypted profile to {provider} ({res.Files} files).");
                Say($"Uploaded {res.Files} file(s) ({data.Length / 1024} KB){(res.SecretsIncluded ? " with secrets." : " without secrets.")}", PageKit.Good);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Say(ex is OperationCanceledException or CloudSyncException or HttpRequestException ? Fail(ex, "Upload") : DescribeSaveError(ex), PageKit.Bad);
            }
            finally
            {
                DeleteQuiet(tmp);
                End(true);
            }
        }

        restore.Click += (_, _) => UiSafe.Fire(RestoreAsync(), "CloudRestore");
        async Task RestoreAsync()
        {
            if (!await BeginAsync(true)) return;
            string tmp = Path.Combine(Path.GetTempPath(), "opsdesk-" + Guid.NewGuid().ToString("N") + ProfileBackup.Extension);
            using var cts = new CancellationTokenSource();
            current = cts;
            try
            {
                cts.CancelAfter(NetworkTimeout);
                RemoteFileInfo? info = await client.GetBackupInfoAsync(cts.Token);
                cts.CancelAfter(Timeout.InfiniteTimeSpan);
                if (info is null) { Say($"No OpsDesk settings were found in your {provider} yet. Upload first.", PageKit.Warn); return; }

                string? pass = await AskRestorePassphraseAsync(xamlRoot, provider, $"Found a copy from {info.ModifiedUtc?.ToLocalTime():g} ({info.Size / 1024} KB).");
                if (pass is null) return;
                cts.CancelAfter(NetworkTimeout);
                byte[]? data = await client.DownloadBackupAsync(cts.Token);
                cts.CancelAfter(Timeout.InfiniteTimeSpan);
                if (data is null) { Say($"The copy in {provider} disappeared.", PageKit.Warn); return; }
                await File.WriteAllBytesAsync(tmp, data, cts.Token);
                IReadOnlyList<string> restored = await Task.Run(() => ProfileBackup.Import(tmp, AppDataPaths.Root, pass, cts.Token));
                AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Restored encrypted profile from {provider} ({restored.Count} files).");
                Say($"Restored {restored.Count} file(s). Restart OpsDesk now to load them; until then changes made in the running app are not saved over the restored files.", PageKit.Good);
            }
            catch (OperationCanceledException ex) { Say(Fail(ex, "Restore"), PageKit.Warn); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { Say(DescribeRestoreError(ex), PageKit.Bad); }
            finally
            {
                DeleteQuiet(tmp);
                End(true);
            }
        }

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        row.Children.Add(signIn); row.Children.Add(upload); row.Children.Add(restore); row.Children.Add(signOut); row.Children.Add(cancel); row.Children.Add(busy);
        panel.Children.Add(new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto });
        panel.Children.Add(status);
        Refresh();
        return panel;
    }
}
