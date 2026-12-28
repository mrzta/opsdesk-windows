using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Mail;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

public sealed partial class MailPage
{
    private static string DomainOf(string address) => address[(address.LastIndexOf('@') + 1)..];

    private void RenderDomains(HostCardViewModel host, MailServerInventory inv, DetectedMailBackend backend)
    {
        DomainPanel.Children.Clear();
        AddDomainButton.Visibility = backend.Capabilities.ManageAccounts ? Visibility.Visible : Visibility.Collapsed;

        var names = inv.Domains
            .Concat(inv.Accounts.Select(a => a.Domain))
            .Concat(inv.Aliases.Select(a => DomainOf(a.Source)))
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (names.Count == 0) DomainPanel.Children.Add(PageKit.Text("No domains yet. Add a domain to create its first mailbox and get the DNS records to publish.", 12, fg: PageKit.Muted));

        foreach (string domain in names)
        {
            int boxes = inv.Accounts.Count(a => a.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase));
            int aliases = inv.Aliases.Count(a => DomainOf(a.Source).Equals(domain, StringComparison.OrdinalIgnoreCase));
            DkimKeyInfo? dkim = inv.LocalDkimKeys.FirstOrDefault(k => k.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase));

            bool isServerName = boxes == 0 && aliases == 0
                && string.Equals(domain, inv.MailHostname, StringComparison.OrdinalIgnoreCase);

            var row = new Grid { ColumnSpacing = 12 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var info = new StackPanel { Spacing = 2 };
            info.Children.Add(PageKit.Text(domain, 13, true, wrap: false));
            info.Children.Add(isServerName
                ? PageKit.Text("Server hostname · not a mail domain", 11, fg: PageKit.Muted)
                : PageKit.Text($"{boxes} mailbox(es) · {aliases} alias(es) · DKIM " + (dkim is null ? "✗ not set up" : "✓ " + dkim.Selector),
                    11, fg: dkim is null ? PageKit.Warn : PageKit.Muted));
            row.Children.Add(info);
            if (isServerName) { DomainPanel.Children.Add(PageKit.Card(row)); continue; }

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            string d = domain;
            var dns = new Button { Content = "DNS records", Padding = new Thickness(8, 3, 8, 3), FontSize = 11 };
            dns.Click += (_, _) => UiSafe.Fire(ShowDomainRecordsAsync(host, d), "MailDomainDns");
            var addBox = new Button { Content = "Add mailbox", Padding = new Thickness(8, 3, 8, 3), FontSize = 11 };
            addBox.Click += (_, _) => UiSafe.Fire(OnAddMailboxClickCore(d), "MailDomainAddBox");
            actions.Children.Add(dns);
            if (backend.Capabilities.ManageAccounts) actions.Children.Add(addBox);
            if (backend.Capabilities.ManageAccounts)
            {
                var rm = new Button { Content = "Remove", Padding = new Thickness(8, 3, 8, 3), FontSize = 11 };
                rm.Click += (_, _) => UiSafe.Fire(RemoveDomainAsync(host, d), "MailDomainRemove");
                actions.Children.Add(rm);
            }
            var scroll = new ScrollViewer { Content = actions, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto };
            Grid.SetColumn(scroll, 1);
            row.Children.Add(scroll);
            DomainPanel.Children.Add(PageKit.Card(row));
        }
    }

    private void OnAddDomainClick(object sender, RoutedEventArgs e) => UiSafe.Fire(AddDomainAsync(), nameof(OnAddDomainClick));

    // A mail domain exists on the server once it has a mailbox, so adding one means creating its first mailbox.
    private async Task AddDomainAsync()
    {
        if (Host is not { } host || _adapter is null || _backend is null)
        {
            SubText.Text = "No mail stack detected on this host — cannot add a domain.";
            return;
        }
        var box = new TextBox { Header = "Domain", PlaceholderText = "example.com" };
        var dlg = new ContentDialog
        {
            Title = "Add domain",
            Content = new StackPanel { Spacing = 8, MinWidth = 380, Children = { box, PageKit.Text("Next you create the first mailbox, then get the DNS records to publish.", 11, fg: PageKit.Muted) } },
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string domain;
        try { domain = MailValidation.ValidateDomain(box.Text.Trim()); }
        catch (Exception ex) { SubText.Text = ex.Message; return; }

        await OnAddMailboxClickCore(domain);
        if (_inventory?.Accounts.Any(a => a.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)) == true)
            await ShowDomainRecordsAsync(host, domain);
    }

    private async Task ShowDomainRecordsAsync(HostCardViewModel host, string domain)
    {
        if (_inventory is not { } inv) return;
        DkimKeyInfo? dkim = inv.LocalDkimKeys.FirstOrDefault(k => k.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase));
        IReadOnlyList<GeneratedDnsRecord> records;
        try { records = MailDomainRecords.Build(domain, inv.MailHostname, host.Config.Hostname, dkim); }
        catch (Exception ex) { SubText.Text = ex.Message; return; }

        string followUp = string.Empty;
        ContentDialog? dlg = null;
        var panel = new StackPanel { Spacing = 10, MinWidth = 560 };
        panel.Children.Add(PageKit.Text("Publish these at your DNS provider (OpsDesk never edits DNS). Replace the placeholder values, then verify.", 12, fg: PageKit.Muted));
        foreach (GeneratedDnsRecord r in records)
        {
            var card = new StackPanel { Spacing = 3 };
            card.Children.Add(PageKit.Text($"{r.Type}   {r.Host}", 12, true, wrap: false));
            var value = PageKit.Text(string.IsNullOrEmpty(r.Value) ? "(not available yet)" : r.Value, 11, fg: string.IsNullOrEmpty(r.Value) ? PageKit.Warn : null);
            value.IsTextSelectionEnabled = true;
            card.Children.Add(value);
            foreach (string w in r.Warnings) card.Children.Add(PageKit.Text(w, 11, fg: PageKit.Muted));
            if (!string.IsNullOrEmpty(r.Value))
            {
                var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                var copy = new Button { Content = "Copy value", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                copy.Click += (_, _) => CopyText(r.Value);
                btns.Children.Add(copy);
                if (r.TerraformSnippet.Length > 0)
                {
                    var tf = new Button { Content = "Copy Terraform", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                    tf.Click += (_, _) => CopyText(r.TerraformSnippet);
                    btns.Children.Add(tf);
                }
                card.Children.Add(btns);
            }
            panel.Children.Add(PageKit.Card(card));
        }

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        if (dkim is null && _backend?.Capabilities.GenerateDkim == true)
        {
            var gen = new Button { Content = "Generate DKIM key" };
            gen.Click += (_, _) => { followUp = "dkim"; dlg?.Hide(); };
            actions.Children.Add(gen);
        }
        var verify = new Button { Content = "Verify live DNS" };
        verify.Click += (_, _) => { followUp = "verify"; dlg?.Hide(); };
        actions.Children.Add(verify);
        panel.Children.Add(actions);

        dlg = new ContentDialog
        {
            Title = $"DNS records — {domain}",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            CloseButtonText = "Close",
            XamlRoot = XamlRoot
        };
        await DialogGate.ShowAsync(dlg);

        AuthDomainCombo.Text = domain;
        if (followUp == "dkim") await GenerateDkimAsync(host);
        else if (followUp == "verify") { MailPivot.SelectedIndex = MailPivot.Items.Count - 1; await OnVerifyDnsClickCore(); }
    }

    private async Task RemoveDomainAsync(HostCardViewModel host, string domain)
    {
        if (_adapter is null || _backend is null || _inventory is not { } inv) return;
        var accounts = inv.Accounts.Where(a => a.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)).ToList();
        var aliases = inv.Aliases.Where(a => DomainOf(a.Source).Equals(domain, StringComparison.OrdinalIgnoreCase)).ToList();

        var typed = new TextBox { Header = $"Type {domain} to confirm", PlaceholderText = domain };
        var files = new CheckBox { Content = "Also delete mailbox files (cannot be undone)", IsChecked = false };
        var panel = new StackPanel { Spacing = 8, MinWidth = 420 };
        panel.Children.Add(PageKit.Text($"Removes {accounts.Count} mailbox(es) and {aliases.Count} alias(es) of {domain} from {host.Name}. Mail to this domain stops being accepted. DNS records are not touched.", 12));
        panel.Children.Add(files);
        panel.Children.Add(typed);
        var dlg = new ContentDialog
        {
            Title = $"Remove domain — {domain}",
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            IsPrimaryButtonEnabled = false,
            XamlRoot = XamlRoot
        };
        typed.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = string.Equals(typed.Text.Trim(), domain, StringComparison.OrdinalIgnoreCase);
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;

        bool wipe = files.IsChecked == true;
        var raw = new List<string>();
        var elevated = new List<string>();
        foreach (MailAlias al in aliases)
        {
            raw.Add(_adapter.BuildRemoveAliasScript(_backend, al.Source, al.Destination, PrivilegeEscalationMode.None));
            elevated.Add(_adapter.BuildRemoveAliasScript(_backend, al.Source, al.Destination, host.Config.ElevationMode));
        }
        foreach (MailAccount a in accounts)
        {
            raw.Add(_adapter.BuildDeleteAccountScript(_backend, a.Email, wipe, PrivilegeEscalationMode.None));
            elevated.Add(_adapter.BuildDeleteAccountScript(_backend, a.Email, wipe, host.Config.ElevationMode));
        }
        if (elevated.Count == 0) { SubText.Text = $"{domain} has nothing to remove."; return; }

        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Remove {domain}?", $"Runs {elevated.Count} command(s) on {host.Name}.",
            string.Join("\n\n", elevated), "Remove domain", true)) return;

        Busy.Visibility = Visibility.Visible;
        int failed = 0;
        try
        {
            foreach (string cmd in elevated)
            {
                var res = await App.ConnectorRegistry.ExecuteCommandAsync(host.Config.Clone(), cmd, TimeSpan.FromSeconds(60));
                if (!res.Success) failed++;
            }
            App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Mail: removed domain {domain}", failed == 0, failed == 0 ? 0 : 1, 0, host.Config.Hostname));
            SubText.Text = failed == 0 ? $"Removed {domain}." : $"Removed {domain} with {failed} failed command(s); refresh to see what remains.";
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
        await RefreshAsync();
    }
}
