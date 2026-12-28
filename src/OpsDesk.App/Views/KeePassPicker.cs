using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Secrets;

namespace OpsDesk.App.Views;

/// <summary>Flyout that lists KeePass entries and writes the chosen path into a TextBox.</summary>
internal static class KeePassPicker
{
    public static Flyout Build(
        TextBox target,
        Action? onConfigureKeePass = null,
        Action? onOpenKeePassPage = null)
    {
        TextBlock status = new() { Text = "", Opacity = 0.75, TextWrapping = TextWrapping.Wrap, MaxWidth = 340 };
        PasswordBox master = new() { PlaceholderText = "KeePass master password", Width = 340 };
        CheckBox remember = new() { Content = "Remember securely (Windows DPAPI)" };
        Button unlock = new() { Content = "Unlock", HorizontalAlignment = HorizontalAlignment.Left };
        StackPanel unlockPanel = new() { Spacing = 8, Visibility = Visibility.Collapsed, Children = { master, remember, unlock } };

        var setupBtn = new Button
        {
            Content = "Set up KeePass…",
            Style = (Style)Application.Current.Resources["AccentButtonStyle"],
            FontSize = 12
        };
        var openPageLink = PageKit.LinkButton("Open KeePass page →", () => { });
        var actionPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Visibility = Visibility.Collapsed,
            Children = { setupBtn, openPageLink }
        };

        TextBox filter = new() { PlaceholderText = "Filter entries…", Width = 340 };
        ListView list = new() { Height = 260, Width = 340, SelectionMode = ListViewSelectionMode.Single };
        List<KeePassEntrySummary> all = [];

        void Apply()
        {
            string[] words = filter.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            IEnumerable<KeePassEntrySummary> matched = all.Where(e =>
                words.All(w =>
                    e.FullPath.Contains(w, StringComparison.OrdinalIgnoreCase)
                    || (e.UserName?.Contains(w, StringComparison.OrdinalIgnoreCase) ?? false)));

            list.ItemsSource = matched.Take(300).Select(e =>
            {
                var stack = new StackPanel { Spacing = 1, Padding = new Thickness(0, 3, 0, 3) };
                stack.Children.Add(new TextBlock
                {
                    Text = e.Title,
                    FontSize = 13,
                    TextTrimming = TextTrimming.CharacterEllipsis
                });

                List<string> sub = [];
                if (!string.IsNullOrEmpty(e.GroupPath)) sub.Add(e.GroupPath);
                if (!string.IsNullOrEmpty(e.UserName)) sub.Add(e.UserName);
                if (e.HasPassword == false) sub.Add("no password");

                if (sub.Count > 0)
                {
                    stack.Children.Add(new TextBlock
                    {
                        Text = string.Join(" · ", sub),
                        FontSize = 11,
                        Opacity = 0.65,
                        TextTrimming = TextTrimming.CharacterEllipsis
                    });
                }

                return new ListViewItem { Content = stack, Tag = e.FullPath };
            }).ToList();
        }

        Flyout flyout = new()
        {
            Content = new StackPanel { Spacing = 8, Children = { filter, status, actionPanel, unlockPanel, list } }
        };

        setupBtn.Click += (_, _) =>
        {
            flyout.Hide();
            if (onConfigureKeePass is not null) onConfigureKeePass();
            else App.MainWindowInstance?.NavigateTo("keepass");
        };

        var openLink = new HyperlinkButton
        {
            Content = "Open KeePass page →",
            Padding = new Thickness(0, 1, 0, 1),
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center
        };
        openLink.Click += (_, _) =>
        {
            flyout.Hide();
            if (onOpenKeePassPage is not null) onOpenKeePassPage();
            else App.MainWindowInstance?.NavigateTo("keepass");
        };
        actionPanel.Children[1] = openLink;

        async Task LoadAsync()
        {
            KeePassService kp = App.KeePass;
            if (!kp.IsConfigured)
            {
                status.Text = "KeePass database not configured yet. Configure KeePass before picking an entry:";
                setupBtn.Visibility = Visibility.Visible;
                actionPanel.Visibility = Visibility.Visible;
                unlockPanel.Visibility = Visibility.Collapsed;
                all = [];
                Apply();
                return;
            }

            setupBtn.Visibility = Visibility.Collapsed;
            actionPanel.Visibility = Visibility.Visible;

            if (!kp.IsUnlocked && !kp.HasMasterRemembered)
            {
                unlockPanel.Visibility = Visibility.Visible;
                status.Text = "KeePass is locked — enter your master password below to browse entries:";
                return;
            }

            unlockPanel.Visibility = Visibility.Collapsed;
            status.Text = "Loading…";
            try
            {
                all = (await kp.ListEntrySummariesAsync(includeRecycleBin: false)).ToList();
                status.Text = $"{all.Count} entries";
                actionPanel.Visibility = Visibility.Collapsed;
                Apply();
            }
            catch (KeePassException ex)
            {
                status.Text = PageKit.Why(ex);
                actionPanel.Visibility = Visibility.Visible;
                if (ex.WrongMaster) unlockPanel.Visibility = Visibility.Visible;
            }
        }

        async Task TryUnlockAsync()
        {
            string pw = master.Password;
            master.Password = string.Empty;
            try
            {
                var (ok, msg) = await App.KeePass.UnlockAsync(pw, remember.IsChecked == true);
                status.Text = msg;
                if (ok) await LoadAsync();
            }
            catch (KeePassException ex)
            {
                status.Text = PageKit.Why(ex);
            }
        }

        unlock.Click += (_, _) => UiSafe.Fire(TryUnlockAsync(), "KeePassPickerUnlock");
        master.KeyDown += (_, args) =>
        {
            if (args.Key == Windows.System.VirtualKey.Enter)
            {
                args.Handled = true;
                UiSafe.Fire(TryUnlockAsync(), "KeePassPickerUnlock");
            }
        };
        filter.TextChanged += (s, a) => Apply();

        list.ItemClick += (s, a) =>
        {
            if (a.ClickedItem is ListViewItem { Tag: string path })
            {
                target.Text = path;
                flyout.Hide();
            }
            else if (a.ClickedItem is string raw)
            {
                target.Text = raw;
                flyout.Hide();
            }
        };
        list.IsItemClickEnabled = true;
        flyout.Opened += (s, a) => UiSafe.Fire(LoadAsync(), "KeePassPickerLoad");
        return flyout;
    }
}
