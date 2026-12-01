using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Discovery;
using Windows.Storage.Pickers;

namespace OpsDesk.App.Views;

internal static class SshKeyPicker
{
    public const string InheritDefaultTag = "__default__";
    public const string BrowseTag = "__browse__";

    public static string PreferredInitialPath(IReadOnlyList<LocalSshKey> keys)
    {
        if (keys.Count == 1) return keys[0].DisplayPath;
        return SshKeyScanner.AutoTryPath;
    }

    public static string DescribeDetectedKeys(IReadOnlyList<LocalSshKey> keys)
    {
        if (keys.Count == 0)
            return "No private keys detected in ~/.ssh yet — browse to a key file or use Password auth.";
        if (keys.Count == 1)
            return $"Detected 1 key in ~/.ssh: {keys[0].SummaryLabel}";
        return $"Detected {keys.Count} keys in ~/.ssh — pick a specific key per server or choose 'auto' to try unencrypted keys automatically.";
    }

    public static MenuFlyout BuildFlyout(
        IReadOnlyList<LocalSshKey> keys,
        Action<string, LocalSshKey?> onSelected,
        Func<Task<string?>> onBrowseAsync)
    {
        var flyout = new MenuFlyout();

        string autoLabel = keys.Count > 0
            ? $"Auto-try keys in ~/.ssh ({keys.Count} found)"
            : "Auto-try keys in ~/.ssh";
        var autoItem = new MenuFlyoutItem { Text = autoLabel };
        autoItem.Click += (_, _) => onSelected(SshKeyScanner.AutoTryPath, null);
        flyout.Items.Add(autoItem);

        if (keys.Count > 0)
        {
            flyout.Items.Add(new MenuFlyoutSeparator());
            foreach (LocalSshKey key in keys)
            {
                LocalSshKey captured = key;
                var item = new MenuFlyoutItem { Text = captured.SummaryLabel };
                item.Click += (_, _) => onSelected(captured.DisplayPath, captured);
                flyout.Items.Add(item);
            }
        }

        flyout.Items.Add(new MenuFlyoutSeparator());
        var browseItem = new MenuFlyoutItem { Text = "Browse another key file…" };
        browseItem.Click += (_, _) => UiSafe.Fire(BrowseAsync(), "SshKeyPickerBrowse");
        async Task BrowseAsync()
        {
            string? picked = await onBrowseAsync();
            if (!string.IsNullOrWhiteSpace(picked))
                onSelected(picked, null);
        }
        flyout.Items.Add(browseItem);

        return flyout;
    }

    public static void PopulateCombo(
        ComboBox combo,
        IReadOnlyList<LocalSshKey> keys,
        bool includeInheritDefault,
        string? preselectedKeyPath)
    {
        combo.Items.Clear();

        if (includeInheritDefault)
        {
            combo.Items.Add(new ComboBoxItem
            {
                Content = "Use default key above",
                Tag = InheritDefaultTag
            });
        }

        string autoText = keys.Count > 0
            ? $"Auto-try ~/.ssh keys ({keys.Count})"
            : "Auto-try ~/.ssh keys";
        combo.Items.Add(new ComboBoxItem
        {
            Content = autoText,
            Tag = SshKeyScanner.AutoTryPath
        });

        foreach (LocalSshKey k in keys)
        {
            combo.Items.Add(new ComboBoxItem
            {
                Content = k.SummaryLabel,
                Tag = k.DisplayPath
            });
        }

        if (!string.IsNullOrWhiteSpace(preselectedKeyPath) &&
            !preselectedKeyPath.Equals(SshKeyScanner.AutoTryPath, StringComparison.OrdinalIgnoreCase) &&
            !HasTag(combo, preselectedKeyPath))
        {
            combo.Items.Add(new ComboBoxItem
            {
                Content = $"{preselectedKeyPath} (ssh config)",
                Tag = preselectedKeyPath
            });
        }

        combo.Items.Add(new ComboBoxItem
        {
            Content = "Browse key file…",
            Tag = BrowseTag
        });

        string desiredTag = !string.IsNullOrWhiteSpace(preselectedKeyPath)
            ? preselectedKeyPath
            : (includeInheritDefault ? InheritDefaultTag : PreferredInitialPath(keys));

        SelectByTag(combo, desiredTag);
    }

    public static void SelectByTag(ComboBox combo, string tag)
    {
        foreach (object? item in combo.Items)
        {
            if (item is ComboBoxItem { Tag: string t } cbi &&
                string.Equals(t, tag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedItem = cbi;
                return;
            }
        }
        if (combo.Items.Count > 0) combo.SelectedIndex = 0;
    }

    public static string? SelectedTag(ComboBox combo) =>
        (combo.SelectedItem as ComboBoxItem)?.Tag as string;

    public static bool HasTag(ComboBox combo, string tag)
    {
        foreach (object? item in combo.Items)
        {
            if (item is ComboBoxItem { Tag: string t } &&
                string.Equals(t, tag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    public static async Task<string?> BrowseForKeyFileAsync()
    {
        if (App.MainWindowInstance is null) return null;

        var picker = new FileOpenPicker
        {
            SuggestedStartLocation = PickerLocationId.ComputerFolder
        };
        picker.FileTypeFilter.Add("*");

        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

        Windows.Storage.StorageFile? file = await picker.PickSingleFileAsync();
        return file?.Path;
    }
}
