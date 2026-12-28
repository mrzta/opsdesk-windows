using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Onboarding;
using Windows.UI;

namespace OpsDesk.App.Views;

/// <summary>Small UI helpers shared by the host-scoped pages.</summary>
public static class PageKit
{
    /// <summary>What went wrong, in words that help, for a message on a page. The log keeps the original text.</summary>
    public static string Why(Exception ex) => ex switch
    {
        Renci.SshNet.Common.SftpPermissionDeniedException => "This user may not do that here. Sign in as another user, or change the permissions.",
        Renci.SshNet.Common.SftpPathNotFoundException => "This file or folder does not exist (any more).",
        System.Net.Http.HttpRequestException { StatusCode: null } => "The address could not be reached. Check the address and your internet connection.",
        TaskCanceledException { InnerException: TimeoutException } => "There was no answer in time. Try again.",
        AggregateException { InnerException: { } inner } => Why(inner),
        _ => OpsDesk.Core.Fleet.Reachability.Explain(ex.Message)
    };

    public static void ShowEmptyCombo(ComboBox box, string label)
    {
        box.Items.Clear();
        box.Items.Add(new ComboBoxItem { Content = label, Tag = null, IsEnabled = false });
        box.PlaceholderText = label;
        box.SelectedIndex = 0;
        box.IsEnabled = false;
        ToolTipService.SetToolTip(box, label);
    }

    public static void FillHostPicker(ComboBox box, string emptyPlaceholder = "No hosts yet")
    {
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(box, "Host");
        box.Items.Clear();
        if (App.ViewModel.AllHosts.Count == 0)
        {
            ShowEmptyCombo(box, emptyPlaceholder);
            return;
        }

        box.IsEnabled = true;
        ToolTipService.SetToolTip(box, null);
        int idx = 0;
        for (int i = 0; i < App.ViewModel.AllHosts.Count; i++)
        {
            HostCardViewModel h = App.ViewModel.AllHosts[i];
            box.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h });
            if (App.ViewModel.SelectedHost?.Id == h.Id) idx = i;
        }
        box.SelectedIndex = idx;
    }

    public static HostCardViewModel? SelectedHost(ComboBox box) => (box.SelectedItem as ComboBoxItem)?.Tag as HostCardViewModel;

    public static SolidColorBrush Brush(byte r, byte g, byte b, byte a = 255) => new(Color.FromArgb(a, r, g, b));

    // Shared brushes: changing their colour updates every page that is open, in light, dark and high contrast.
    public static readonly SolidColorBrush Good = new(StatusColors.Ok);
    public static readonly SolidColorBrush Warn = new(StatusColors.Warning);
    public static readonly SolidColorBrush Bad = new(StatusColors.Critical);
    public static readonly SolidColorBrush Muted = new(StatusColors.Neutral);

    public static void ApplyStatusColors()
    {
        Good.Color = StatusColors.Ok;
        Warn.Color = StatusColors.Warning;
        Bad.Color = StatusColors.Critical;
        Muted.Color = StatusColors.Neutral;
    }

    public static TextBlock Text(string text, double size = 13, bool bold = false, Brush? fg = null, bool wrap = true)
    {
        var t = new TextBlock { Text = text, FontSize = Math.Max(12, size), TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap };
        if (bold) t.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        if (fg is not null) t.Foreground = fg;
        return t;
    }

    public static string Bytes(long b) => OpsDesk.Core.Models.DiskMetric.FormatBytes(b);

    public static string Duration(long seconds)
    {
        var t = TimeSpan.FromSeconds(Math.Max(0, seconds));
        return t.TotalDays >= 1 ? $"{(int)t.TotalDays}d {t.Hours}h" : t.TotalHours >= 1 ? $"{(int)t.TotalHours}h {t.Minutes}m" : $"{t.Minutes}m";
    }

    public static Border Card(UIElement content)
    {
        var b = new Border { Style = (Style)Application.Current.Resources["CardBorderStyle"], Child = content as UIElement };
        return b;
    }

    /// <summary>Runs a command without writing it to the Activity log, on a cloned config. Applies the host's elevation mode when <paramref name="elevate"/> is set.</summary>
    public static Task<OpsDesk.Core.Abstractions.CommandExecutionResult> Quiet(HostCardViewModel host, string command, int seconds = 30, CancellationToken ct = default, bool elevate = false) =>
        App.Ssh.ExecuteCommandAsync(
            host.Config.Clone(),
            elevate ? OpsDesk.Core.Connectors.RemoteActionCommands.Elevate(command, host.Config.ElevationMode) : command,
            TimeSpan.FromSeconds(seconds),
            ct);

    public static async Task<bool> ConfirmScriptAsync(XamlRoot root, string title, string description, string script, string button, bool risky, string? typeToConfirm = null)
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640 };
        panel.Children.Add(Text(description));
        if (risky)
            panel.Children.Add(Text("This change can affect remote access or running services. Make sure you have another way in (console or VPN) before applying.", 12, true, Warn));
        var scriptBox = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            MinHeight = 120,
            MaxHeight = 280,
            TextWrapping = TextWrapping.NoWrap
        };
        // WinUI truncates at the first newline when Text is set before AcceptsReturn.
        scriptBox.Text = script;
        panel.Children.Add(scriptBox);
        ScrollViewer.SetHorizontalScrollBarVisibility(scriptBox, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(scriptBox, ScrollBarVisibility.Auto);

        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = title,
            Content = panel,
            PrimaryButtonText = button,
            SecondaryButtonText = "Copy script",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = typeToConfirm is null
        };
        dlg.Resources["ContentDialogMaxWidth"] = 720d;
        if (typeToConfirm is not null)
        {
            var typed = new TextBox { Header = $"Type {typeToConfirm} to confirm", MaxWidth = 360, HorizontalAlignment = HorizontalAlignment.Left };
            typed.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = typeToConfirm.Length > 0 && typed.Text.Trim() == typeToConfirm;
            panel.Children.Add(typed);
        }
        dlg.SecondaryButtonClick += (_, a) =>
        {
            a.Cancel = true;
            ClipboardHelper.Copy(script);
        };
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    /// <summary>Confirmation for a state-changing command on one or more hosts: exact command, per-host user/auth/privilege, and a typed host count when several hosts are hit.</summary>
    public static async Task<bool> ConfirmBulkAsync(XamlRoot root, string command, string commandNote, IReadOnlyList<OpsDesk.Core.Fleet.BulkTargetRow> targets, bool risky)
    {
        int count = targets.Count;
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640 };
        panel.Children.Add(Text(commandNote));
        if (risky)
            panel.Children.Add(Text("This change can affect remote access or running services. Make sure you have another way in (console or VPN) before applying.", 12, true, Warn));

        var script = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            MaxHeight = 160,
            TextWrapping = TextWrapping.NoWrap,
            Text = command
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(script, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(script, ScrollBarVisibility.Auto);
        panel.Children.Add(script);

        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 4 };
        for (int c = 0; c < 4; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        string[] headers = ["Host", "User", "Auth", "Privilege"];
        for (int c = 0; c < 4; c++)
        {
            TextBlock h = Text(headers[c], 11, true);
            Grid.SetColumn(h, c);
            grid.Children.Add(h);
        }
        for (int r = 0; r < count; r++)
        {
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            OpsDesk.Core.Fleet.BulkTargetRow t = targets[r];
            string[] cells = [$"{t.Host} ({t.Endpoint})", t.User, t.Auth, t.Privilege];
            for (int c = 0; c < 4; c++)
            {
                TextBlock cell = Text(cells[c], 12);
                cell.TextTrimming = TextTrimming.CharacterEllipsis;
                Grid.SetRow(cell, r + 1);
                Grid.SetColumn(cell, c);
                grid.Children.Add(cell);
            }
        }
        grid.RowDefinitions.Insert(0, new RowDefinition { Height = GridLength.Auto });
        panel.Children.Add(new ScrollViewer { Content = grid, MaxHeight = 180, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });

        TextBox? confirmBox = null;
        if (OpsDesk.Core.Fleet.BulkConfirmation.RequiresTypedCount(count))
        {
            confirmBox = new TextBox { Header = $"Type {count} to confirm", PlaceholderText = count.ToString(), MaxWidth = 200, HorizontalAlignment = HorizontalAlignment.Left };
            panel.Children.Add(confirmBox);
        }

        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = count == 1 ? $"Run this on {targets[0].Host}?" : $"Run this on {count} servers?",
            Content = panel,
            PrimaryButtonText = count == 1 ? "Run" : $"Run on {count} hosts",
            SecondaryButtonText = "Copy command",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = confirmBox is null
        };
        if (confirmBox is not null)
            confirmBox.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = OpsDesk.Core.Fleet.BulkConfirmation.TokenMatches(confirmBox.Text, count);
        dlg.SecondaryButtonClick += (_, a) =>
        {
            a.Cancel = true;
            ClipboardHelper.Copy(command);
        };
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    private static readonly HashSet<string> HostScopedTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "terminal", "tunnels", "files", "ai", "docker", "proxmox", "backups", "databases", "security", "certs"
    };

    public static HyperlinkButton LinkButton(string text, Action onClick, string? tooltip = null)
    {
        var btn = new HyperlinkButton
        {
            Content = text,
            Padding = new Thickness(0, 1, 0, 1),
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center
        };
        if (!string.IsNullOrWhiteSpace(tooltip))
            ToolTipService.SetToolTip(btn, tooltip);
        btn.Click += (_, _) => onClick();
        return btn;
    }

    public static Border? BuildPrerequisiteBanner(string pageTag, XamlRoot? root = null, Guid? contextHostId = null)
    {
        IReadOnlyList<PrerequisiteEvaluation> missing = ServiceDependencyGraph.MissingRequired(pageTag, SetupState.Facts());
        if (missing.Count == 0) return null;

        var panel = new StackPanel { Spacing = 8 };
        foreach (PrerequisiteEvaluation eval in missing)
        {
            ServicePrerequisite req = eval.Prerequisite;
            var row = new StackPanel { Spacing = 6 };
            row.Children.Add(Text(req.Id == "hosts-required" ? "Add a server first" : req.Title, 14, true));
            row.Children.Add(Text(req.Reason, 12, fg: Muted));

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            var primary = new Button
            {
                Content = req.ActionLabel,
                Style = (Style)Application.Current.Resources["AccentButtonStyle"],
                FontSize = 12,
                Padding = new Thickness(10, 4, 10, 4)
            };
            primary.Click += (_, _) =>
                App.MainWindowInstance?.NavigateTo(req.TargetPageTag, HostScopedTags.Contains(req.TargetPageTag) ? contextHostId : null);
            actions.Children.Add(primary);

            if (req.Id == "hosts-required")
                actions.Children.Add(LinkButton("Add a server →", () => App.MainWindowInstance?.NavigateTo("dashboard")));

            if (!string.IsNullOrEmpty(req.TargetTopicId) && App.MainWindowInstance is { } win)
                actions.Children.Add(LinkButton("Setup guide →", () => UiSafe.Fire(win.ShowOnboardingAsync(req.TargetTopicId), "SetupGuideLink")));

            row.Children.Add(new ScrollViewer
            {
                Content = actions,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollMode = ScrollMode.Auto,
                VerticalScrollMode = ScrollMode.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
            });
            panel.Children.Add(row);
        }

        return Card(panel);
    }

    public static UIElement? BuildRelatedBar(string pageTag, XamlRoot? root = null, Guid? contextHostId = null)
    {
        ServiceReferenceProfile profile = ServiceDependencyGraph.GetProfile(pageTag);
        if (profile.Related.Count == 0) return null;

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
        row.Children.Add(Text("Related:", 12, true, Muted, wrap: false));

        foreach (NavReference r in profile.Related)
        {
            NavReference item = r;
            row.Children.Add(LinkButton(item.Label, () =>
            {
                if (item.PageTag == "setup" && !string.IsNullOrEmpty(item.TopicId))
                {
                    if (App.MainWindowInstance is { } mw) UiSafe.Fire(mw.ShowOnboardingAsync(item.TopicId), "RelatedLink");
                }
                else
                {
                    object? param = HostScopedTags.Contains(item.PageTag) ? contextHostId : null;
                    App.MainWindowInstance?.NavigateTo(item.PageTag, param);
                }
            }));
        }

        return new ScrollViewer
        {
            Content = row,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollMode = ScrollMode.Auto,
            VerticalScrollMode = ScrollMode.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
        };
    }

    public static void PopulateContextNav(StackPanel hostPanel, string pageTag, XamlRoot? root = null, Guid? contextHostId = null)
    {
        hostPanel.Children.Clear();
        if (BuildPrerequisiteBanner(pageTag, root, contextHostId) is { } banner)
            hostPanel.Children.Add(banner);
        if (BuildRelatedBar(pageTag, root, contextHostId) is { } related)
            hostPanel.Children.Add(related);
        hostPanel.Visibility = hostPanel.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }
}
