using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Mail;
using OpsDesk.Core.Models;
using Windows.ApplicationModel.DataTransfer;

namespace OpsDesk.App.Views;

public sealed partial class MailPage : Page
{
    private static Guid? _lastHost;
    private bool _filling;
    private int _gen;
    private IReadOnlyList<DetectedMailBackend> _detected = [];
    private DetectedMailBackend? _backend;
    private IMailBackend? _adapter;
    private MailServerInventory? _inventory;
    private string _mailboxSearch = string.Empty;
    private string _domainFilter = string.Empty;

    public MailPage()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            _filling = true;
            ResetDetection();
            PageKit.FillHostPicker(HostCombo);
            if (!HostNav.Select(HostCombo, _lastHost)) SelectMailHost();
            _filling = false;
            PageKit.PopulateContextNav(ContextNavHost, "mail", XamlRoot, Host?.Id);
            UiSafe.Fire(RefreshAsync(), "MailLoaded");
        };
        Unloaded += (_, _) => { _gen++; };
    }

    private Guid? _navHostId;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
        if (_navHostId is { } id) _lastHost = id;
    }

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void SelectMailHost()
    {
        for (int i = 0; i < HostCombo.Items.Count; i++)
        {
            if (HostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } &&
                (h.Id == _lastHost || (_lastHost is null && h.Name.Contains("mail", StringComparison.OrdinalIgnoreCase))))
            {
                HostCombo.SelectedIndex = i;
                return;
            }
        }
    }

    private void OnHostChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnHostChangedCore(), nameof(OnHostChanged));

    private void ResetDetection()
    {
        _gen++;
        _backendKey = "\0";
        _detected = [];
        _backend = null;
        _adapter = null;
        _inventory = null;
        bool was = _filling;
        _filling = true;
        try { BackendCombo.Items.Clear(); }
        finally { _filling = was; }
        BackendCombo.Visibility = Visibility.Collapsed;
    }

    private async Task OnHostChangedCore()
    {
        if (_filling) return;
        _lastHost = Host?.Id;
        ResetDetection();
        PageKit.PopulateContextNav(ContextNavHost, "mail", XamlRoot, Host?.Id);
        await RefreshAsync();
    }

    private void OnBackendChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnBackendChangedCore(), nameof(OnBackendChanged));

    private async Task OnBackendChangedCore()
    {
        if (_filling || BackendCombo.SelectedItem is not ComboBoxItem { Tag: DetectedMailBackend b }) return;
        _backend = b;
        await LoadInventoryAsync(requireBackend: true);
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(), nameof(OnRefreshClick));

    private Task<CommandExecutionResult> Quiet(HostCardViewModel host, string command, int seconds = 30, CancellationToken ct = default) =>
        PageKit.Quiet(host, command, seconds, ct, elevate: true);

    private async Task RefreshAsync()
    {
        NoHostBanner.Children.Clear();
        NoHostBanner.Visibility = Visibility.Collapsed;
        if (Host is not { } host)
        {
            NoHostBanner.Children.Add(PageKit.Card(PageKit.Text("Add a Linux host first (Discover & Import), then return here to manage its mail stack.", 12, fg: PageKit.Muted)));
            NoHostBanner.Visibility = Visibility.Visible;
            SubText.Text = "No host selected";
            ClearAll();
            return;
        }
        int gen = ++_gen;
        Busy.Visibility = Visibility.Visible;
        SubText.Text = $"Probing {host.Name} for a mail stack…";
        try
        {
            string probe = MailBackendRegistry.BuildDiscoveryProbe(host.Config.ElevationMode);
            CommandExecutionResult r = await Quiet(host, probe, 30);
            if (gen != _gen) return;
            _detected = MailBackendRegistry.ParseDiscovery(r.StdOut);
            if (_detected.Count > 0)
            {
                string bkey = string.Join("\0", _detected.Select(b => string.Join("\u0001", b.BackendId, b.ContainerName, b.AccountsFilePath, b.AliasFilePath)));
                if (!string.Equals(bkey, _backendKey, StringComparison.Ordinal))
                {
                    _backendKey = bkey;
                    _filling = true;
                    try
                    {
                        BackendCombo.Items.Clear();
                        foreach (DetectedMailBackend b in _detected)
                            BackendCombo.Items.Add(new ComboBoxItem { Content = b.DisplayName, Tag = b });
                        int sel = 0;
                        for (int bi = 0; bi < _detected.Count; bi++)
                            if (_detected[bi].BackendId == _backend?.BackendId) { sel = bi; break; }
                        if (!Equals(BackendCombo.SelectedIndex, sel)) BackendCombo.SelectedIndex = sel;
                        BackendCombo.Visibility = _detected.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
                        _backend = (BackendCombo.SelectedItem as ComboBoxItem)?.Tag as DetectedMailBackend ?? _detected[0];
                    }
                    finally { _filling = false; }
                }
                await LoadInventoryAsync(requireBackend: false, gen);
            }
            else
            {
                _backend = null;
                _adapter = null;
                _inventory = null;
                BackendCombo.Visibility = Visibility.Collapsed;
                SubText.Text = $"{host.Name}: no mail stack detected — Email Auth below still works for any domain.";
                ShowNoStackBanner(host);
                ClearAll(keepAuth: true);
            }
        }
        catch (Exception ex)
        {
            SubText.Text = "Probe failed: " + ex.Message;
            AppLog.Warn("Mail", LogEvents.ActionFailed, $"Mail probe failed on {host.Name}: {ex.Message}");
        }
        finally
        {
            if (gen == _gen) Busy.Visibility = Visibility.Collapsed;
        }
    }

    private async Task LoadInventoryAsync(bool requireBackend, int? gen = null)
    {
        if (Host is not { } host || _backend is not { } backend) return;
        int g = gen ?? ++_gen;
        Busy.Visibility = Visibility.Visible;
        try
        {
            _adapter = MailBackendRegistry.Resolve(backend.BackendId);
            string probe = _adapter.BuildInventoryProbe(backend, host.Config.ElevationMode);
            CommandExecutionResult r = await Quiet(host, probe, 45);
            if (g != _gen) return;
            _inventory = _adapter.ParseInventory(r.StdOut, backend);
            SubText.Text = $"{host.Name} · {backend.DisplayName}" + (string.IsNullOrWhiteSpace(_inventory.MailHostname) ? "" : $" · {_inventory.MailHostname}");
            NoStackBanner.Children.Clear();
            NoStackBanner.Visibility = Visibility.Collapsed;
            RenderAll(host);
        }
        catch (KeyNotFoundException)
        {
            SubText.Text = $"Unknown mail backend '{backend.BackendId}'.";
        }
        catch (Exception ex)
        {
            SubText.Text = "Inventory failed: " + ex.Message;
            AppLog.Warn("Mail", LogEvents.ActionFailed, $"Mail inventory failed: {ex}");
        }
        finally
        {
            if (g == _gen) Busy.Visibility = Visibility.Collapsed;
        }
    }

    private void ShowNoStackBanner(HostCardViewModel host)
    {
        NoStackBanner.Children.Clear();
        var panel = new StackPanel { Spacing = 6 };
        panel.Children.Add(PageKit.Text("No mail stack detected on this host.", 13, true));
        panel.Children.Add(PageKit.Text("OpsDesk manages docker-mailserver containers, bare-metal Postfix + Dovecot (passwd-file), and Stalwart — read-only for SQL/LDAP setups. Everything below that needs a server still works: use the Email Auth tab to verify DNS for any domain.", 12, fg: PageKit.Muted, wrap: true));
        NoStackBanner.Children.Add(PageKit.Card(panel));
        NoStackBanner.Visibility = Visibility.Visible;
    }

    private string _backendKey = "\0";

    private void ClearAll(bool keepAuth = false)
    {
        DomainPanel.Children.Clear();
        MailboxPanel.Children.Clear();
        AliasPanel.Children.Clear();
        QueuePanel.Children.Clear();
        ServiceChips.Children.Clear();
        DmarcPanel.Children.Clear();
        SpfPanel.Children.Clear();
        DkimPanel.Children.Clear();
        if (!keepAuth) DnsScorePanel.Children.Clear();
        _domainKey = "\0";
        _backendKey = "\0";
        SetMailActionsEnabled(false);
    }

    private void SetMailActionsEnabled(bool enabled)
    {
        string? tip = enabled ? null : "No mail stack detected on this host. OpsDesk manages docker-mailserver, Postfix + Dovecot, and Stalwart.";
        foreach (Button btn in new[] { AddDomainButton, AddMailboxButton, AddAliasButton, FlushQueueButton, ViewLogsButton })
        {
            btn.IsEnabled = enabled;
            ToolTipService.SetToolTip(btn, tip);
        }
    }

    private void RenderAll(HostCardViewModel host)
    {
        if (_inventory is not { } inv || _backend is not { } backend || _adapter is not { }) return;
        SetMailActionsEnabled(true);
        RenderDomains(host, inv, backend);
        RenderMailboxes(host, inv, backend);
        RenderAliases(host, inv, backend);
        RenderQueue(host, inv, backend);
        RenderDkimCard(host, inv, backend);
        if (!string.IsNullOrWhiteSpace(AuthDomainCombo.Text)) { /* keep auth until user verifies */ }
    }

    // ---------- Mailboxes ----------

    private void OnMailboxFilterChanged(object sender, RoutedEventArgs e)
    {
        if (_filling) return;
        _mailboxSearch = MailboxSearch.Text.Trim();
        _domainFilter = (DomainFilter.SelectedItem as ComboBoxItem)?.Content?.ToString() is { } d && d != "All domains" ? d : string.Empty;
        if (Host is not null && _inventory is not null && _backend is not null) RenderMailboxes(Host, _inventory, _backend);
    }

    private string _domainKey = "\0";

    private void RenderMailboxes(HostCardViewModel host, MailServerInventory inv, DetectedMailBackend backend)
    {
        MailboxPanel.Children.Clear();
        var domains = inv.Accounts.Select(a => a.Domain).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(d => d).ToList();
        // Rebuilding ComboBox items while the control is committing a selection throws
        // (InvalidOperationException / E_UNEXPECTED). Only touch Items when the set changed.
        string key = string.Join("\0", domains);
        if (!string.Equals(key, _domainKey, StringComparison.Ordinal))
        {
            _domainKey = key;
            string? keep = (DomainFilter.SelectedItem as ComboBoxItem)?.Content?.ToString();
            if (string.Equals(keep, "All domains", StringComparison.Ordinal)) keep = null;
            _filling = true;
            try
            {
                DomainFilter.Items.Clear();
                DomainFilter.Items.Add(new ComboBoxItem { Content = "All domains" });
                foreach (string d in domains) DomainFilter.Items.Add(new ComboBoxItem { Content = d });
                int idx = 0;
                if (keep is not null)
                {
                    for (int di = 0; di < domains.Count; di++)
                        if (domains[di].Equals(keep, StringComparison.OrdinalIgnoreCase)) { idx = di + 1; break; }
                }
                if (!Equals(DomainFilter.SelectedIndex, idx)) DomainFilter.SelectedIndex = idx;
            }
            finally { _filling = false; }
        }
        _domainFilter = (DomainFilter.SelectedItem as ComboBoxItem)?.Content?.ToString() is { } df && df != "All domains" ? df : string.Empty;
        AddMailboxButton.Visibility = backend.Capabilities.ManageAccounts ? Visibility.Visible : Visibility.Collapsed;

        var list = inv.Accounts
            .Where(a => (string.IsNullOrEmpty(_domainFilter) || a.Domain.Equals(_domainFilter, StringComparison.OrdinalIgnoreCase))
                        && (string.IsNullOrEmpty(_mailboxSearch) || a.Email.Contains(_mailboxSearch, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        if (list.Count == 0) MailboxPanel.Children.Add(PageKit.Text(inv.Accounts.Count == 0 ? "No mailboxes found." : "No mailboxes match the filter.", 12, fg: PageKit.Muted));
        foreach (MailAccount a in list.Take(200)) MailboxPanel.Children.Add(BuildMailboxRow(host, a, backend));
        if (list.Count > 200) MailboxPanel.Children.Add(PageKit.Text($"+ {list.Count - 200} more (refine the search).", 11, fg: PageKit.Muted));
    }

    private UIElement BuildMailboxRow(HostCardViewModel host, MailAccount a, DetectedMailBackend backend)
    {
        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 140 });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        TextBlock name = PageKit.Text(a.Email, 12, true, wrap: false);
        name.TextTrimming = TextTrimming.CharacterEllipsis;
        grid.Children.Add(name);
        var bar = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        string quota = a.QuotaBytes is > 0 ? PageKit.Bytes(a.UsedBytes) + " / " + PageKit.Bytes(a.QuotaBytes.Value) : PageKit.Bytes(a.UsedBytes) + " (no quota)";
        bar.Children.Add(PageKit.Text(quota, 11, fg: PageKit.Muted, wrap: false));
        if (a.QuotaBytes is > 0)
        {
            bar.Children.Add(new ProgressBar { Minimum = 0, Maximum = 100, Value = Math.Clamp(a.UsedBytes * 100.0 / a.QuotaBytes.Value, 0, 100), Width = 150 });
        }
        if (a.SendRestricted || a.ReceiveRestricted)
            bar.Children.Add(PageKit.Text(a.SendRestricted && a.ReceiveRestricted ? "send+receive restricted" : a.SendRestricted ? "send restricted" : "receive restricted", 11, fg: PageKit.Warn, wrap: false));
        Grid.SetColumn(bar, 1);
        grid.Children.Add(bar);
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        Grid.SetColumn(actions, 2);
        grid.Children.Add(actions);
        void Add(string label, string tip, Func<Task> run)
        {
            var b = new Button { Content = label, Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            ToolTipService.SetToolTip(b, tip);
            b.Click += (_, _) => UiSafe.Fire(run(), "MailAccount");
            actions.Children.Add(b);
        }
        if (backend.Capabilities.ChangePassword) Add("Password", $"Change password for {a.Email}", () => ChangePasswordAsync(host, a));
        if (backend.Capabilities.ManageQuotas) Add("Quota", $"Set quota for {a.Email}", () => SetQuotaAsync(host, a));
        if (backend.Capabilities.SuspendAccounts) Add(a.SendRestricted ? "Unsuspend" : "Suspend", $"Toggle sending for {a.Email}", () => SuspendAsync(host, a));
        Add("Setup", "IMAP/SMTP client settings", () => ShowClientSetupAsync(a));
        if (backend.Capabilities.ManageAccounts) Add("Delete", $"Delete {a.Email}", () => DeleteAccountAsync(host, a));
        var scroller = new ScrollViewer { HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = grid };
        return scroller;
    }

    private async Task ChangePasswordAsync(HostCardViewModel host, MailAccount a)
    {
        if (_adapter is null || _backend is null) return;
        var pw = new PasswordBox { Header = $"New password for {a.Email}", PlaceholderText = "At least 8 characters" };
        var pw2 = new PasswordBox { Header = "Confirm password" };
        var genBtn = new Button { Content = "Generate strong password" };
        genBtn.Click += (_, _) =>
        {
            string gen = GeneratePassword();
            pw.Password = gen;
            pw2.Password = gen;
            CopySecretToClipboard(gen);
        };
        var panel = new StackPanel { Spacing = 8, MinWidth = 420 };
        panel.Children.Add(pw);
        panel.Children.Add(pw2);
        panel.Children.Add(genBtn);
        var dlg = new ContentDialog
        {
            Title = $"Change password — {a.Email}",
            Content = panel,
            PrimaryButtonText = "Change password",
            CloseButtonText = "Cancel",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string newPw;
        try
        {
            if (pw.Password != pw2.Password) { SubText.Text = "Passwords do not match."; return; }
            newPw = MailValidation.ValidatePassword(pw.Password);
        }
        catch (Exception ex) { SubText.Text = ex.Message; return; }
        string script = _adapter.BuildChangePasswordScript(_backend, a.Email, newPw, host.Config.ElevationMode);
        string preview = "# Staged password script — the plaintext password never appears here.\n" +
            $"# Sets a new SHA512-CRYPT hash for {a.Email} and keeps a .bak backup.\n" + RedactedPreview(p => _adapter.BuildChangePasswordScript(_backend, a.Email, p, host.Config.ElevationMode));
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Change password — {a.Email}?",
            $"Sets a new password for {a.Email} on {host.Name}. The password travels over stdin, never the command line.", preview, "Change", true)) return;
        newPw = string.Empty; pw.Password = pw2.Password = string.Empty;
        Busy.Visibility = Visibility.Visible;
        try
        {
            // Quiet: password scripts must never reach the Activity log.
            CommandExecutionResult res = await App.ConnectorRegistry.ExecuteCommandAsync(host.Config.Clone(), script, TimeSpan.FromSeconds(60));
            if (res.Success)
            {
                App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Mail: changed password for {a.Email}", true, 0, (int)res.DurationMs, host.Config.Hostname));
                SubText.Text = $"Password changed for {a.Email}.";
                await RefreshAsync();
            }
            else SubText.Text = $"Password change failed: {res.CombinedOutput.Trim()}";
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
    }

    private const string PreviewPlaceholder = "<<PASSWORD-HIDDEN>>";

    // The preview is generated from the same backend builder with a placeholder password, so no
    // real secret (plain or encoded) can reach the dialog regardless of how the script embeds it.
    private static string RedactedPreview(Func<string, string> build) => build(PreviewPlaceholder);

    private static string GeneratePassword()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^*-_";
        Span<byte> buf = stackalloc byte[20];
        RandomNumberGenerator.Fill(buf);
        return new string(buf.ToArray().Select(b => alphabet[b % alphabet.Length]).ToArray());
    }

    private void CopySecretToClipboard(string secret) => ClipboardHelper.Copy(secret);

    private async Task SetQuotaAsync(HostCardViewModel host, MailAccount a)
    {
        if (_adapter is null || _backend is null) return;
        var box = new TextBox { Header = $"Quota for {a.Email} (bytes or K/M/G, 0 = unlimited)", Text = a.QuotaBytes?.ToString() ?? "0" };
        var dlg = new ContentDialog { Title = $"Set quota — {a.Email}", Content = box, PrimaryButtonText = "Set quota", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string quota;
        try { quota = MailValidation.ValidateQuota(box.Text.Trim()); }
        catch (Exception ex) { SubText.Text = ex.Message; return; }
        string rawCmd = _adapter.BuildSetQuotaScript(_backend, a.Email, quota, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildSetQuotaScript(_backend, a.Email, quota, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Set quota — {a.Email}?", $"Sets quota {quota} for {a.Email} on {host.Name}.", cmd, "Set quota", false)) return;
        await ShowMailOutputAsync($"Quota — {a.Email}", rawCmd, 60, $"Mail: set quota for {a.Email}");
        await RefreshAsync();
    }

    private async Task SuspendAsync(HostCardViewModel host, MailAccount a)
    {
        if (_adapter is null || _backend is null) return;
        bool suspend = !a.SendRestricted;
        string rawCmd = _adapter.BuildSuspendAccountScript(_backend, a.Email, suspend, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildSuspendAccountScript(_backend, a.Email, suspend, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{(suspend ? "Suspend" : "Unsuspend")} — {a.Email}?",
            $"{(suspend ? "Blocks sending from" : "Re-enables sending for")} {a.Email} on {host.Name}.", cmd, suspend ? "Suspend" : "Unsuspend", suspend)) return;
        await ShowMailOutputAsync($"{(suspend ? "Suspend" : "Unsuspend")} — {a.Email}", rawCmd, 60, $"Mail: {(suspend ? "suspended" : "unsuspended")} {a.Email}");
        await RefreshAsync();
    }

    private async Task ShowClientSetupAsync(MailAccount a)
    {
        string host = _inventory?.MailHostname ?? Host?.Config.Hostname ?? "mail.example.com";
        var output = new TextBox { Text = MailValidation.BuildClientConfigText(a.Email, host), IsReadOnly = true, AcceptsReturn = true, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas") };
        var dlg = new ContentDialog
        {
            Title = $"Client setup — {a.Email}",
            Content = output,
            PrimaryButtonText = "Copy all",
            CloseButtonText = "Close",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary)
        {
            ClipboardHelper.Copy(output.Text);
        }
    }

    private async Task DeleteAccountAsync(HostCardViewModel host, MailAccount a)
    {
        if (_adapter is null || _backend is null) return;
        var deleteData = new CheckBox { Content = "Also delete mailbox files", IsChecked = false };
        var panel = new StackPanel { Spacing = 8, MinWidth = 380 };
        panel.Children.Add(PageKit.Text($"Delete {a.Email} from {host.Name}? The account stops working immediately.", 12, wrap: true));
        panel.Children.Add(deleteData);
        var confirm = new ContentDialog { Title = $"Delete — {a.Email}", Content = panel, PrimaryButtonText = "Delete", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;
        string rawCmd = _adapter.BuildDeleteAccountScript(_backend, a.Email, deleteData.IsChecked == true, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildDeleteAccountScript(_backend, a.Email, deleteData.IsChecked == true, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Delete — {a.Email}?", $"Deletes {a.Email} on {host.Name}" + (deleteData.IsChecked == true ? " including mailbox files." : "."), cmd, "Delete", true)) return;
        await ShowMailOutputAsync($"Delete — {a.Email}", rawCmd, 60, $"Mail: deleted {a.Email}");
        await RefreshAsync();
    }

    private void OnAddMailboxClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddMailboxClickCore(), nameof(OnAddMailboxClick));

    private async Task OnAddMailboxClickCore(string? domainHint = null)
    {
        if (Host is not { } host || _adapter is null || _backend is null) return;
        var email = new TextBox { Header = "Email address", PlaceholderText = "user@example.com", Text = domainHint is null ? string.Empty : "@" + domainHint };
        var pw = new PasswordBox { Header = "Password (at least 8 characters)" };
        var pw2 = new PasswordBox { Header = "Confirm password" };
        var quota = new TextBox { Header = "Quota (optional, e.g. 1G, blank = server default)" };
        var genBtn = new Button { Content = "Generate strong password" };
        genBtn.Click += (_, _) => { string g = GeneratePassword(); pw.Password = g; pw2.Password = g; CopySecretToClipboard(g); };
        var panel = new StackPanel { Spacing = 8, MinWidth = 420 };
        panel.Children.Add(email);
        panel.Children.Add(pw);
        panel.Children.Add(pw2);
        panel.Children.Add(quota);
        panel.Children.Add(genBtn);
        var dlg = new ContentDialog { Title = "Add mailbox", Content = new ScrollViewer { Content = panel, MaxHeight = 560 }, PrimaryButtonText = "Add", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string addr, pass, q = string.Empty;
        try
        {
            addr = MailValidation.ValidateEmail(email.Text.Trim());
            if (pw.Password != pw2.Password) { SubText.Text = "Passwords do not match."; return; }
            pass = MailValidation.ValidatePassword(pw.Password);
            if (!string.IsNullOrWhiteSpace(quota.Text)) q = MailValidation.ValidateQuota(quota.Text.Trim());
        }
        catch (Exception ex) { SubText.Text = ex.Message; return; }
        string script = _adapter.BuildAddAccountScript(_backend, addr, pass, string.IsNullOrEmpty(q) ? null : q, host.Config.ElevationMode);
        string preview = "# Staged account script — secrets never appear here.\n" + RedactedPreview(p => _adapter.BuildAddAccountScript(_backend, addr, p, string.IsNullOrEmpty(q) ? null : q, host.Config.ElevationMode));
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Add mailbox — {addr}?",
            $"Creates {addr} on {host.Name}" + (string.IsNullOrEmpty(q) ? "." : $" with quota {q}."), preview, "Add", false)) return;
        pass = string.Empty; pw.Password = pw2.Password = string.Empty;
        Busy.Visibility = Visibility.Visible;
        try
        {
            CommandExecutionResult res = await App.ConnectorRegistry.ExecuteCommandAsync(host.Config.Clone(), script, TimeSpan.FromSeconds(90));
            if (res.Success)
            {
                App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Mail: added account {addr}", true, 0, (int)res.DurationMs, host.Config.Hostname));
                SubText.Text = $"Added {addr}.";
                await RefreshAsync();
            }
            else SubText.Text = $"Add failed: {res.CombinedOutput.Trim()}";
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
    }

    // ---------- Aliases ----------

    private void RenderAliases(HostCardViewModel host, MailServerInventory inv, DetectedMailBackend backend)
    {
        AliasPanel.Children.Clear();
        AddAliasButton.Visibility = backend.Capabilities.ManageAliases ? Visibility.Visible : Visibility.Collapsed;
        if (inv.Aliases.Count == 0) AliasPanel.Children.Add(PageKit.Text("No aliases.", 12, fg: PageKit.Muted));
        foreach (MailAlias al in inv.Aliases.Take(200))
        {
            var grid = new Grid { ColumnSpacing = 12 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock t = PageKit.Text($"{al.Source}  →  {al.Destination}", 12, wrap: false);
            t.TextTrimming = TextTrimming.CharacterEllipsis;
            grid.Children.Add(t);
            if (backend.Capabilities.ManageAliases)
            {
                var del = new Button { Content = "Remove", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                MailAlias alias = al;
                del.Click += (_, _) => UiSafe.Fire(RemoveAliasAsync(host, alias), "MailAlias");
                Grid.SetColumn(del, 1);
                grid.Children.Add(del);
            }
            AliasPanel.Children.Add(grid);
        }
    }

    private void OnAddAliasClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddAliasClickCore(), nameof(OnAddAliasClick));

    private async Task OnAddAliasClickCore()
    {
        if (Host is not { } host || _adapter is null || _backend is null) return;
        var src = new TextBox { Header = "Alias", PlaceholderText = "info@example.com" };
        var dst = new TextBox { Header = "Destination", PlaceholderText = "user@example.com" };
        var panel = new StackPanel { Spacing = 8, MinWidth = 380 };
        panel.Children.Add(src);
        panel.Children.Add(dst);
        var dlg = new ContentDialog { Title = "Add alias", Content = panel, PrimaryButtonText = "Add", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string s, d;
        try
        {
            s = MailValidation.ValidateEmail(src.Text.Trim());
            d = MailValidation.ValidateEmail(dst.Text.Trim());
        }
        catch (Exception ex) { SubText.Text = ex.Message; return; }
        string rawCmd = _adapter.BuildAddAliasScript(_backend, s, d, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildAddAliasScript(_backend, s, d, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Add alias — {s}?", $"Forwards {s} to {d} on {host.Name}.", cmd, "Add", false)) return;
        await ShowMailOutputAsync($"Alias — {s}", rawCmd, 60, $"Mail: added alias {s}");
        await RefreshAsync();
    }

    private async Task RemoveAliasAsync(HostCardViewModel host, MailAlias al)
    {
        if (_adapter is null || _backend is null) return;
        string rawCmd = _adapter.BuildRemoveAliasScript(_backend, al.Source, al.Destination, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildRemoveAliasScript(_backend, al.Source, al.Destination, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Remove alias — {al.Source}?",
            $"Stops forwarding {al.Source} to {al.Destination} on {host.Name}.", cmd, "Remove", true)) return;
        await ShowMailOutputAsync($"Alias remove — {al.Source}", rawCmd, 60, $"Mail: removed alias {al.Source}");
        await RefreshAsync();
    }

    // ---------- Queue & logs ----------

    private void RenderQueue(HostCardViewModel host, MailServerInventory inv, DetectedMailBackend backend)
    {
        QueuePanel.Children.Clear();
        ServiceChips.Children.Clear();
        foreach (MailServiceStatus s in inv.Services)
        {
            ServiceChips.Children.Add(PageKit.Text($"{(s.Active ? "●" : "○")} {s.Name}", 11, fg: s.Active ? PageKit.Good : PageKit.Bad, wrap: false));
        }
        QueuePanel.Children.Add(PageKit.Text($"{inv.Queue.Count} message(s) queued.", 12, fg: PageKit.Muted));
        FlushQueueButton.Visibility = backend.Capabilities.ManageQueue ? Visibility.Visible : Visibility.Collapsed;
        ViewLogsButton.Visibility = backend.Capabilities.ViewLogs ? Visibility.Visible : Visibility.Collapsed;
        foreach (MailQueueItem q in inv.Queue.Take(100))
        {
            var grid = new Grid { ColumnSpacing = 12 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var line = PageKit.Text($"{q.QueueId} · {q.Sender} → {string.Join(",", q.Recipients.Take(3))} · {PageKit.Bytes(q.SizeBytes)} · {q.Reason}", 11, wrap: false);
            line.TextTrimming = TextTrimming.CharacterEllipsis;
            ToolTipService.SetToolTip(line, $"{q.QueueId}\n{q.Sender} → {string.Join(", ", q.Recipients)}\n{q.Reason}");
            grid.Children.Add(line);
            if (backend.Capabilities.ManageQueue)
            {
                var del = new Button { Content = "Delete", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                MailQueueItem item = q;
                del.Click += (_, _) => UiSafe.Fire(DeleteQueueItemAsync(host, item), "MailQueue");
                Grid.SetColumn(del, 1);
                grid.Children.Add(del);
            }
            QueuePanel.Children.Add(grid);
        }
    }

    private void OnFlushQueueClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnFlushQueueClickCore(), nameof(OnFlushQueueClick));

    private async Task OnFlushQueueClickCore()
    {
        if (Host is not { } host || _adapter is null || _backend is null) return;
        string rawCmd = _adapter.BuildFlushQueueCommand(_backend, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildFlushQueueCommand(_backend, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, "Flush mail queue?",
            $"Retries delivery of every queued message on {host.Name}.", cmd, "Flush", false)) return;
        await ShowMailOutputAsync("Flush queue", rawCmd, 120, "Mail: flushed queue");
        await RefreshAsync();
    }

    private void OnViewLogsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnViewLogsClickCore(), nameof(OnViewLogsClick));

    private async Task OnViewLogsClickCore()
    {
        if (Host is not { } host || _adapter is null || _backend is null) return;
        string rawCmd = _adapter.BuildLogsCommand(_backend, 200, PrivilegeEscalationMode.None);
        var dlg = new OutputViewerDialog("Mail logs", ct => Quiet(host, rawCmd, 30, ct)) { XamlRoot = XamlRoot, AllowRerun = true };
        await DialogGate.ShowAsync(dlg);
    }

    private async Task DeleteQueueItemAsync(HostCardViewModel host, MailQueueItem q)
    {
        if (_adapter is null || _backend is null) return;
        string rawCmd = _adapter.BuildDeleteQueueItemCommand(_backend, q.QueueId, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildDeleteQueueItemCommand(_backend, q.QueueId, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Delete queued mail {q.QueueId}?",
            $"Drops one message ({q.Sender}) from the queue on {host.Name}. Cannot be undone.", cmd, "Delete", true)) return;
        await ShowMailOutputAsync($"Queue delete — {q.QueueId}", rawCmd, 60, $"Mail: deleted queued item {q.QueueId}");
        await RefreshAsync();
    }

    private async Task ShowMailOutputAsync(string title, string rawCmd, int seconds, string activity)
    {
        if (Host is not { } host) return;
        var dlg = new OutputViewerDialog(title, async ct =>
        {
            CommandExecutionResult res = await Quiet(host, rawCmd, seconds, ct);
            App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, activity, res.Success, res.ExitCode, res.DurationMs, host.Config.Hostname));
            return res;
        })
        { XamlRoot = XamlRoot };
        await DialogGate.ShowAsync(dlg);
    }

    // ---------- Email Auth ----------

    private void OnVerifyDnsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnVerifyDnsClickCore(), nameof(OnVerifyDnsClick));

    private async Task OnVerifyDnsClickCore()
    {
        if (Host is not { } host) return;
        string domain;
        try { domain = MailValidation.ValidateDomain(AuthDomainCombo.Text.Trim()); }
        catch (Exception ex) { DnsScorePanel.Children.Clear(); DnsScorePanel.Children.Add(PageKit.Text(ex.Message, 12, fg: PageKit.Bad, wrap: true)); return; }
        DnsScorePanel.Children.Clear();
        DnsScorePanel.Children.Add(PageKit.Text($"Checking {domain} from {host.Name}…", 12, fg: PageKit.Muted));
        string? selector = _inventory?.LocalDkimKeys.FirstOrDefault(k => k.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase))?.Selector;
        string probe = MailDnsAuth.BuildDnsVerifyProbe(domain, selector, null);
        try
        {
            // Read-only dig from the server's viewpoint; no elevation needed.
            CommandExecutionResult res = await Quiet(host, probe, 30);
            MailDnsAudit audit = MailDnsAuth.EvaluateDnsAudit(domain, res.StdOut, _inventory?.LocalDkimKeys.FirstOrDefault(k => k.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)));
            RenderDnsAudit(audit);
        }
        catch (Exception ex)
        {
            DnsScorePanel.Children.Clear();
            DnsScorePanel.Children.Add(PageKit.Text("DNS check failed: " + ex.Message, 12, fg: PageKit.Bad, wrap: true));
        }
    }

    private void RenderDnsAudit(MailDnsAudit audit)
    {
        DnsScorePanel.Children.Clear();
        void Badge(string label, bool ok, string detail)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            row.Children.Add(PageKit.Text(ok ? "●" : "○", 12, fg: ok ? PageKit.Good : PageKit.Warn));
            row.Children.Add(PageKit.Text($"{label}: {detail}", 12, wrap: true));
            DnsScorePanel.Children.Add(row);
        }
        Badge("MX", audit.HasMx, audit.HasMx ? string.Join(", ", audit.MxRecords.Take(3)) : "no MX records");
        Badge("SPF", audit.SpfRecord is not null && audit.SpfLookupCount <= 10, audit.SpfRecord is null ? "missing" : $"{audit.SpfLookupCount}/10 lookups");
        Badge("DMARC", audit.DmarcRecord is not null, audit.DmarcPolicy is null ? "missing" : $"p={audit.DmarcPolicy}");
        Badge("DKIM", !audit.DkimChecked || audit.DkimMatchesLocal, !audit.DkimChecked ? "not checked" : audit.DkimMatchesLocal ? $"matches server key ({audit.DkimSelector})" : "DNS does not match server key");
        Badge("MTA-STS", audit.MtaStsRecord is not null, audit.MtaStsRecord ?? "not advertised");
        Badge("PTR", audit.PtrRecord is not null, audit.PtrRecord ?? "no reverse DNS");
        if (audit.Warnings.Count > 0)
            DnsScorePanel.Children.Add(PageKit.Text("Warnings: " + string.Join(" · ", audit.Warnings), 11, fg: PageKit.Warn, wrap: true));
        RenderDmarcBuilder(audit.Domain);
        RenderSpfBuilder(audit.Domain);
    }

    private static string _dmarcDomain = string.Empty;

    private void RenderDmarcBuilder(string domain)
    {
        _dmarcDomain = domain;
        DmarcPanel.Children.Clear();
        var policy = new ComboBox { Header = "Policy", ItemsSource = new[] { "none", "quarantine", "reject" }, SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        var rua = new TextBox { Header = "Aggregate reports (rua, optional)", PlaceholderText = "dmarc@example.com" };
        var preview = PageKit.Text(string.Empty, 11, wrap: true);
        void Refresh()
        {
            try
            {
                var cfg = new DmarcPolicyConfig(domain, policy.SelectedItem?.ToString() ?? "none", null, 100, "r", "r",
                    string.IsNullOrWhiteSpace(rua.Text) ? null : "mailto:" + rua.Text.Trim(), null);
                GeneratedDnsRecord rec = MailDnsAuth.BuildDmarcRecord(cfg);
                preview.Text = $"{rec.Host}  TXT  \"{rec.Value}\"";
                preview.Tag = rec;
            }
            catch (Exception ex) { preview.Text = ex.Message; preview.Tag = null; }
        }
        policy.SelectionChanged += (_, _) => Refresh();
        rua.TextChanged += (_, _) => Refresh();
        var copyRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var copyTxt = new Button { Content = "Copy TXT" };
        copyTxt.Click += (_, _) => { if (preview.Tag is GeneratedDnsRecord r) CopyText(r.Value); };
        var copyTf = new Button { Content = "Copy Terraform" };
        copyTf.Click += (_, _) => { if (preview.Tag is GeneratedDnsRecord r) CopyText(r.TerraformSnippet); };
        copyRow.Children.Add(copyTxt);
        copyRow.Children.Add(copyTf);
        DmarcPanel.Children.Add(policy);
        DmarcPanel.Children.Add(rua);
        DmarcPanel.Children.Add(preview);
        DmarcPanel.Children.Add(copyRow);
        Refresh();
    }

    private void RenderSpfBuilder(string domain)
    {
        SpfPanel.Children.Clear();
        var mx = new CheckBox { Content = "Allow MX servers", IsChecked = true };
        var a = new CheckBox { Content = "Allow A record", IsChecked = true };
        var includes = new TextBox { Header = "Includes (comma-separated)", PlaceholderText = "_spf.example.net" };
        var ip4 = new TextBox { Header = "IPv4 (comma-separated, CIDR ok)", PlaceholderText = "192.0.2.10, 192.0.2.0/24" };
        var preview = PageKit.Text(string.Empty, 11, wrap: true);
        void Refresh()
        {
            try
            {
                var cfg = new SpfPolicyConfig(domain, mx.IsChecked == true, a.IsChecked == true,
                    ip4.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                    [], includes.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                    "~all");
                GeneratedDnsRecord rec = MailDnsAuth.BuildSpfRecord(cfg);
                preview.Text = $"{rec.Host}  TXT  \"{rec.Value}\"" + (rec.Warnings.Count > 0 ? "\n⚠ " + string.Join(" · ", rec.Warnings) : "");
                preview.Tag = rec;
            }
            catch (Exception ex) { preview.Text = ex.Message; preview.Tag = null; }
        }
        mx.Click += (_, _) => Refresh();
        a.Click += (_, _) => Refresh();
        includes.TextChanged += (_, _) => Refresh();
        ip4.TextChanged += (_, _) => Refresh();
        var copyRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var copyTxt = new Button { Content = "Copy TXT" };
        copyTxt.Click += (_, _) => { if (preview.Tag is GeneratedDnsRecord r) CopyText(r.Value); };
        var copyTf = new Button { Content = "Copy Terraform" };
        copyTf.Click += (_, _) => { if (preview.Tag is GeneratedDnsRecord r) CopyText(r.TerraformSnippet); };
        copyRow.Children.Add(copyTxt);
        copyRow.Children.Add(copyTf);
        SpfPanel.Children.Add(mx);
        SpfPanel.Children.Add(a);
        SpfPanel.Children.Add(includes);
        SpfPanel.Children.Add(ip4);
        SpfPanel.Children.Add(preview);
        SpfPanel.Children.Add(copyRow);
        Refresh();
    }

    private void RenderDkimCard(HostCardViewModel host, MailServerInventory inv, DetectedMailBackend backend)
    {
        DkimPanel.Children.Clear();
        if (inv.LocalDkimKeys.Count == 0)
            DkimPanel.Children.Add(PageKit.Text("No local DKIM keys found.", 12, fg: PageKit.Muted));
        foreach (DkimKeyInfo k in inv.LocalDkimKeys)
        {
            var card = new StackPanel { Spacing = 4 };
            card.Children.Add(PageKit.Text($"{k.Selector}._domainkey.{k.Domain}", 12, true, wrap: false));
            card.Children.Add(PageKit.Text($"v=DKIM1; k=rsa; p={k.PublicKeyTxt}", 11, wrap: true));
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            var copy = new Button { Content = "Copy TXT", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            DkimKeyInfo key = k;
            copy.Click += (_, _) => CopyText($"v=DKIM1; k=rsa; p={key.PublicKeyTxt}");
            row.Children.Add(copy);
            card.Children.Add(row);
            DkimPanel.Children.Add(PageKit.Card(card));
        }
        if (backend.Capabilities.GenerateDkim)
        {
            var gen = new Button { Content = "Generate DKIM key…" };
            gen.Click += (_, _) => UiSafe.Fire(GenerateDkimAsync(host), "MailDkim");
            DkimPanel.Children.Add(gen);
        }
    }

    private async Task GenerateDkimAsync(HostCardViewModel host)
    {
        if (_adapter is null || _backend is null || Host is null) return;
        string domain = AuthDomainCombo.Text.Trim();
        try { domain = MailValidation.ValidateDomain(domain); }
        catch (Exception ex) { SubText.Text = ex.Message; return; }
        string rawCmd = _adapter.BuildGenerateDkimCommand(_backend, domain, PrivilegeEscalationMode.None);
        string cmd = _adapter.BuildGenerateDkimCommand(_backend, domain, host.Config.ElevationMode);
        string? selector = _inventory?.LocalDkimKeys.FirstOrDefault(k => k.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase))?.Selector;
        if (selector is not null && !await PageKit.ConfirmScriptAsync(XamlRoot, $"Regenerate DKIM — {domain}?",
            $"A key for selector {selector} already exists. Regenerating replaces it — update the DNS TXT record afterwards or mail will fail DKIM.", cmd, "Regenerate", true)) return;
        if (selector is null && !await PageKit.ConfirmScriptAsync(XamlRoot, $"Generate DKIM — {domain}?",
            $"Generates a DKIM key for {domain} on {host.Name}, then publish the TXT record shown afterwards.", cmd, "Generate", false)) return;
        await ShowMailOutputAsync($"DKIM — {domain}", rawCmd, 120, $"Mail: generated DKIM for {domain}");
        await RefreshAsync();
    }

    private void CopyText(string text)
    {
        var dp = new DataPackage();
        dp.SetText(text);
        Clipboard.SetContent(dp);
        SubText.Text = "Copied to clipboard.";
    }
}
