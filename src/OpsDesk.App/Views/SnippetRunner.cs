using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Snippets;

namespace OpsDesk.App.Views;

/// <summary>
/// Interactive prompt/confirmation flow for running saved parameterized command snippets
/// and managing user snippet definitions.
/// </summary>
public static class SnippetRunner
{
    public static async Task RunSnippetAsync(
        XamlRoot root,
        CommandSnippet snippet,
        HostCardViewModel? preferredHost = null,
        Action<string>? sendToPty = null)
    {
        HostCardViewModel? targetHost = preferredHost;
        IReadOnlyList<string> promptVars = SnippetTemplate.GetPromptVariables(snippet.CommandTemplate);
        var collectedValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (targetHost is null || promptVars.Count > 0)
        {
            if (App.ViewModel.AllHosts.Count == 0)
            {
                var dlgNoHosts = new ContentDialog
                {
                    XamlRoot = root,
                    Title = "No hosts configured",
                    Content = PageKit.Text("Add or import at least one SSH host before running snippets."),
                    PrimaryButtonText = "Discover & Import →",
                    SecondaryButtonText = "Open Overview",
                    CloseButtonText = "Cancel",
                    DefaultButton = ContentDialogButton.Primary
                };
                ContentDialogResult res = await DialogGate.ShowAsync(dlgNoHosts);
                if (res == ContentDialogResult.Primary) App.MainWindowInstance?.NavigateTo("discover");
                else if (res == ContentDialogResult.Secondary) App.MainWindowInstance?.NavigateTo("dashboard");
                return;
            }

            var hostCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
            PageKit.FillHostPicker(hostCombo);
            if (preferredHost is not null)
            {
                for (int i = 0; i < hostCombo.Items.Count; i++)
                {
                    if (hostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel hm } && hm.Id == preferredHost.Id)
                    {
                        hostCombo.SelectedIndex = i;
                        break;
                    }
                }
            }

            var inputs = new Dictionary<string, TextBox>(StringComparer.OrdinalIgnoreCase);
            var previewBox = new TextBox
            {
                IsReadOnly = true,
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap
            };
            var errText = PageKit.Text(string.Empty, 12, false, PageKit.Bad);
            errText.Visibility = Visibility.Collapsed;

            void UpdatePreview()
            {
                var h = PageKit.SelectedHost(hostCombo)?.Config;
                var vals = inputs.ToDictionary(k => k.Key, k => k.Value.Text.Trim(), StringComparer.OrdinalIgnoreCase);
                string rendered = SnippetTemplate.Render(
                    snippet.CommandTemplate,
                    h,
                    vals,
                    shellQuoteUserValues: true,
                    requireAll: false);
                previewBox.Text = rendered;
            }

            var stack = new StackPanel { Spacing = 10, MinWidth = 480 };
            if (!string.IsNullOrWhiteSpace(snippet.Description))
                stack.Children.Add(PageKit.Text(snippet.Description, 12, false, PageKit.Muted));

            stack.Children.Add(PageKit.Text("Target host", 12, true));
            stack.Children.Add(hostCombo);

            foreach (string varName in promptVars)
            {
                stack.Children.Add(PageKit.Text(varName, 12, true));
                var tb = new TextBox { PlaceholderText = $"Enter value for {{{{{varName}}}}}" };
                tb.TextChanged += (_, _) => UpdatePreview();
                inputs[varName] = tb;
                stack.Children.Add(tb);
            }

            stack.Children.Add(PageKit.Text("Preview", 12, true));
            stack.Children.Add(previewBox);
            stack.Children.Add(errText);

            hostCombo.SelectionChanged += (_, _) => UpdatePreview();
            UpdatePreview();

            var dlg = new ContentDialog
            {
                XamlRoot = root,
                Title = $"Snippet — {snippet.Name}",
                Content = stack,
                PrimaryButtonText = snippet.IsMutating ? "Review & Confirm…" : (sendToPty is not null ? "Run in PTY" : "Run"),
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary
            };

            dlg.PrimaryButtonClick += (_, args) =>
            {
                HostCardViewModel? chosen = PageKit.SelectedHost(hostCombo);
                if (chosen is null)
                {
                    errText.Text = "Select a target host.";
                    errText.Visibility = Visibility.Visible;
                    args.Cancel = true;
                    return;
                }

                foreach (KeyValuePair<string, TextBox> kv in inputs)
                {
                    string val = kv.Value.Text.Trim();
                    if (string.IsNullOrEmpty(val))
                    {
                        errText.Text = $"Parameter '{kv.Key}' is required.";
                        errText.Visibility = Visibility.Visible;
                        args.Cancel = true;
                        return;
                    }
                    collectedValues[kv.Key] = val;
                }
                targetHost = chosen;
            };

            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary || targetHost is null)
                return;
        }

        string renderedCommand = SnippetTemplate.Render(
            snippet.CommandTemplate,
            targetHost.Config,
            collectedValues,
            shellQuoteUserValues: true,
            requireAll: true);

        string finalCommand = snippet.UseElevation
            ? PrivilegeElevation.Wrap(renderedCommand, targetHost.Config.ElevationMode)
            : renderedCommand;

        if (snippet.IsMutating)
        {
            string desc = string.IsNullOrWhiteSpace(snippet.Description)
                ? $"Execute mutating snippet '{snippet.Name}' on {targetHost.Name}."
                : snippet.Description;
            bool confirmed = await PageKit.ConfirmScriptAsync(
                root,
                $"Run mutating snippet: {snippet.Name}",
                desc,
                finalCommand,
                sendToPty is not null ? "Send to terminal" : "Run command",
                risky: snippet.UseElevation);
            if (!confirmed) return;
        }

        if (sendToPty is not null)
        {
            sendToPty(finalCommand + "\r");
            return;
        }

        HostCardViewModel execHost = targetHost;
        var outputDlg = new OutputViewerDialog(
            $"{snippet.Name} — {execHost.Name}",
            ct => App.ViewModel.ExecuteHostCommandAsync(execHost, $"Snippet: {snippet.Name}", finalCommand, refreshAuditAfter: false, ct: ct))
        {
            XamlRoot = root
        };
        await outputDlg.ShowAsync();
    }

    public static async Task ShowManageDialogAsync(XamlRoot root)
    {
        var listPanel = new StackPanel { Spacing = 8 };
        var editPanel = new StackPanel { Spacing = 8, Visibility = Visibility.Collapsed };
        var errText = PageKit.Text(string.Empty, 12, false, PageKit.Bad);
        errText.Visibility = Visibility.Collapsed;

        Guid editingId = Guid.Empty;
        var nameBox = new TextBox { PlaceholderText = "Name (e.g. Tail nginx errors)" };
        var categoryBox = new TextBox { PlaceholderText = "Category (e.g. Web, Docker, Systemd)" };
        var descBox = new TextBox { PlaceholderText = "Short description" };
        var cmdBox = new TextBox
        {
            PlaceholderText = "Command template, e.g. journalctl -u {{service}} -n 80 --no-pager",
            AcceptsReturn = true,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12,
            MinHeight = 80
        };
        var mutatingCheck = new CheckBox { Content = "Mutating command (always ask confirmation before running)" };
        var elevateCheck = new CheckBox { Content = "Run with host sudo/doas elevation when configured" };

        var headerRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var addBtn = new Button { Content = "+ New Snippet" };
        var resetBtn = new Button { Content = "Reset Defaults" };
        headerRow.Children.Add(addBtn);
        headerRow.Children.Add(resetBtn);

        var listScroll = new ScrollViewer { MaxHeight = 360, Content = listPanel };
        var listViewContainer = new StackPanel { Spacing = 10 };
        listViewContainer.Children.Add(headerRow);
        listViewContainer.Children.Add(listScroll);

        var saveEditBtn = new Button { Content = "Save Snippet", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        var cancelEditBtn = new Button { Content = "Back" };
        var editActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        editActions.Children.Add(saveEditBtn);
        editActions.Children.Add(cancelEditBtn);

        editPanel.Children.Add(PageKit.Text("Name", 12, true));
        editPanel.Children.Add(nameBox);
        editPanel.Children.Add(PageKit.Text("Category", 12, true));
        editPanel.Children.Add(categoryBox);
        editPanel.Children.Add(PageKit.Text("Description", 12, true));
        editPanel.Children.Add(descBox);
        editPanel.Children.Add(PageKit.Text("Command template (supports {{host}}, {{hostname}}, {{user}}, {{port}} or custom {{var}})", 12, true));
        editPanel.Children.Add(cmdBox);
        editPanel.Children.Add(mutatingCheck);
        editPanel.Children.Add(elevateCheck);
        editPanel.Children.Add(errText);
        editPanel.Children.Add(editActions);

        void OpenEditor(CommandSnippet? existing)
        {
            editingId = existing?.Id ?? Guid.Empty;
            nameBox.Text = existing?.Name ?? string.Empty;
            categoryBox.Text = existing?.Category ?? "General";
            descBox.Text = existing?.Description ?? string.Empty;
            cmdBox.Text = existing?.CommandTemplate ?? string.Empty;
            mutatingCheck.IsChecked = existing?.IsMutating ?? false;
            elevateCheck.IsChecked = existing?.UseElevation ?? false;
            errText.Visibility = Visibility.Collapsed;
            listViewContainer.Visibility = Visibility.Collapsed;
            editPanel.Visibility = Visibility.Visible;
        }

        void RefreshList()
        {
            listPanel.Children.Clear();
            List<CommandSnippet> snippets = App.Snippets.Load();
            if (snippets.Count == 0)
            {
                listPanel.Children.Add(PageKit.Text("No snippets saved.", 12, false, PageKit.Muted));
                return;
            }

            foreach (CommandSnippet item in snippets)
            {
                CommandSnippet captured = item;
                var row = new Grid { ColumnSpacing = 8 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var info = new StackPanel { Spacing = 2 };
                string badge = captured.IsMutating ? "MUTATING" : "READ-ONLY";
                info.Children.Add(PageKit.Text($"{captured.Name}  [{captured.Category} · {badge}]", 13, true));
                info.Children.Add(PageKit.Text(captured.CommandTemplate, 11, false, PageKit.Muted));
                row.Children.Add(info);

                var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
                var editBtn = new Button { Content = "Edit", FontSize = 11, Padding = new Thickness(8, 4, 8, 4) };
                editBtn.Click += (_, _) => OpenEditor(captured);
                var delBtn = new Button { Content = "Delete", FontSize = 11, Padding = new Thickness(8, 4, 8, 4) };
                delBtn.Click += (_, _) =>
                {
                    App.Snippets.Delete(captured.Id);
                    RefreshList();
                };
                btns.Children.Add(editBtn);
                btns.Children.Add(delBtn);
                Grid.SetColumn(btns, 1);
                row.Children.Add(btns);

                listPanel.Children.Add(PageKit.Card(row));
            }
        }

        addBtn.Click += (_, _) => OpenEditor(null);
        // ContentDialogs cannot stack, so the confirmation is an inline flyout on the button.
        var resetConfirm = new Button { Content = "Yes, reset" };
        var resetFlyout = new Flyout
        {
            Content = new StackPanel
            {
                Spacing = 8,
                MaxWidth = 300,
                Children =
                {
                    PageKit.Text("Reset snippets to the built-in defaults? Custom snippets and edits will be lost."),
                    resetConfirm
                }
            }
        };
        resetBtn.Flyout = resetFlyout;
        resetConfirm.Click += (_, _) =>
        {
            resetFlyout.Hide();
            App.Snippets.ResetDefaults();
            RefreshList();
        };
        cancelEditBtn.Click += (_, _) =>
        {
            editPanel.Visibility = Visibility.Collapsed;
            listViewContainer.Visibility = Visibility.Visible;
            RefreshList();
        };
        saveEditBtn.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(nameBox.Text) || string.IsNullOrWhiteSpace(cmdBox.Text))
            {
                errText.Text = "Name and command template are required.";
                errText.Visibility = Visibility.Visible;
                return;
            }

            var updated = new CommandSnippet
            {
                Id = editingId == Guid.Empty ? Guid.NewGuid() : editingId,
                Name = nameBox.Text.Trim(),
                Category = string.IsNullOrWhiteSpace(categoryBox.Text) ? "General" : categoryBox.Text.Trim(),
                Description = descBox.Text.Trim(),
                CommandTemplate = cmdBox.Text.Trim(),
                IsMutating = mutatingCheck.IsChecked == true,
                UseElevation = elevateCheck.IsChecked == true
            };
            App.Snippets.Upsert(updated);
            editPanel.Visibility = Visibility.Collapsed;
            listViewContainer.Visibility = Visibility.Visible;
            RefreshList();
        };

        RefreshList();

        var rootPanel = new StackPanel { Spacing = 8, MinWidth = 560 };
        rootPanel.Children.Add(listViewContainer);
        rootPanel.Children.Add(editPanel);

        var dialog = new ContentDialog
        {
            XamlRoot = root,
            Title = "Manage Command Snippets",
            Content = rootPanel,
            CloseButtonText = "Done"
        };
        await DialogGate.ShowAsync(dialog);
    }

    private static async Task ShowNoticeAsync(XamlRoot root, string title, string message)
    {
        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = title,
            Content = PageKit.Text(message),
            CloseButtonText = "OK"
        };
        await DialogGate.ShowAsync(dlg);
    }
}
