using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using OpsDesk.Core.Navigation;
using OpsDesk.Core.Snippets;
using OpsDesk.Core.Terminal;
using OpsDesk.Core.Tunnels;
using Windows.System;

namespace OpsDesk.App;

public sealed record PaletteEntry(string Title, string Subtitle, string Glyph, Action Run, string Keywords = "")
{
    public override string ToString() => Title;
}

public static class CommandPalette
{
    private static bool _open;

    public static IEnumerable<PaletteEntry> BuildEntries(MainWindow window)
    {
        if (window.CanGoBack)
            yield return new PaletteEntry("Go back to previous page", "Navigation (Alt+Left)", "\uE72B", () => window.GoBack());

        foreach (var (tag, title, glyph) in MainWindow.Pages)
            yield return new PaletteEntry(title, NavModuleCatalog.DescriptionFor(tag) ?? "Page", glyph, () => window.NavigateToTag(tag), NavModuleCatalog.KeywordsFor(tag));

        yield return new PaletteEntry("Settings", NavModuleCatalog.DescriptionFor("settings") ?? "Page", "\uE713", () => window.NavigateTo("settings"), NavModuleCatalog.KeywordsFor("settings"));

        foreach (var topic in OpsDesk.Core.Onboarding.OnboardingCatalog.All)
        {
            var t = topic;
            yield return new PaletteEntry($"Set up: {t.Title}", "Setup guide", t.Glyph, () => UiSafe.Fire(window.ShowOnboardingAsync(t.Id), "PaletteOnboarding"));
        }

        foreach (var host in App.ViewModel.AllHosts)
        {
            var h = host;
            yield return new PaletteEntry(h.Name, "Open server", "\uE839", () =>
            {
                App.ViewModel.SelectedHost = h;
                window.NavigateToHostDetail();
            });
            yield return new PaletteEntry($"Terminal: {h.Name}", "Open a command line here", "\uE756", () =>
            {
                App.ViewModel.SelectedHost = h;
                window.NavigateToTerminal(h.Id);
            });
            yield return new PaletteEntry($"Windows Terminal: {h.Name}", "Open in Windows Terminal", "\uE756", () =>
            {
                ExternalTerminalLauncher.Launch(h.Config);
            });
        }

        foreach (CommandSnippet s in App.Snippets.Load())
        {
            CommandSnippet snippet = s;
            string safety = snippet.IsMutating ? "changes something, asks first" : "only reads";
            yield return new PaletteEntry($"Snippet: {snippet.Name}", $"{snippet.Category} · {safety}", "\uE943", () =>
            {
                if (window.Content?.XamlRoot is { } root)
                    UiSafe.Fire(Views.SnippetRunner.RunSnippetAsync(root, snippet, App.ViewModel.SelectedHost), "PaletteSnippet");
            });
        }

        foreach (TunnelConfig t in App.Tunnels.Saved)
        {
            TunnelConfig tunnel = t;
            yield return new PaletteEntry($"Tunnel: {tunnel.Name}", $"Start & open {tunnel.DisplaySpec()}", "\uE8CE", () =>
            {
                UiSafe.Fire(StartSavedTunnelAsync(window, tunnel), "PaletteTunnel");
            });
        }

        yield return new PaletteEntry("AI: Guided provider & API key setup", "Configure OpenAI, OpenCode, Open WebUI, Ollama…", "\uE99A", () =>
        {
            if (window.Content?.XamlRoot is { } root)
                UiSafe.Fire(OpenAiWizardFromPaletteAsync(window, root), "PaletteAiWizard");
        });
        yield return new PaletteEntry("Check all monitors now", "Monitors", "\uE72C", () =>
        {
            foreach (var m in App.Monitors.Items.ToList()) App.Monitors.CheckNow(m);
        });
        yield return new PaletteEntry("Snooze alerts for 1 hour", "Alerts", "\uE7ED", () =>
        {
            foreach (var h in App.ViewModel.AllHosts) App.Alerts.Snooze(h.Id, TimeSpan.FromHours(1));
        });
        yield return new PaletteEntry("Hide to tray", "Window", "\uE921", () => window.AppWindow.Hide());
    }

    public static async Task ShowAsync(MainWindow window)
    {
        if (_open || DialogGate.IsOpen || window.Content?.XamlRoot is null) return;
        _open = true;
        try
        {
            var all = BuildEntries(window).ToList();
            var box = new TextBox { PlaceholderText = "Type a command, page or server…", MinWidth = 520 };
            var list = new ListView
            {
                MaxHeight = 360,
                SelectionMode = ListViewSelectionMode.Single,
                ItemTemplate = (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
                    "<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'>" +
                    "<StackPanel Padding='0,4'><TextBlock Text='{Binding Title}' FontWeight='SemiBold'/>" +
                    "<TextBlock Text='{Binding Subtitle}' FontSize='12' Opacity='0.65'/></StackPanel></DataTemplate>")
            };
            var panel = new StackPanel { Spacing = 8 };
            panel.Children.Add(box);
            var nothing = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 8, 4, 8), Visibility = Visibility.Collapsed };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetLiveSetting(nothing, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
            panel.Children.Add(nothing);
            panel.Children.Add(list);

            var dialog = new ContentDialog
            {
                XamlRoot = window.Content.XamlRoot,
                Title = "Search",
                Content = panel,
                CloseButtonText = "Close",
                DefaultButton = ContentDialogButton.None
            };

            PaletteEntry? chosen = null;
            void Refresh()
            {
                var q = box.Text.Trim();
                var items = string.IsNullOrEmpty(q)
                    ? all
                    : all.Where(e => Matches(e, q)).OrderBy(e => e.Title.StartsWith(q, StringComparison.OrdinalIgnoreCase) ? 0 : 1).ToList();
                list.ItemsSource = items.Take(40).ToList();
                if (items.Count > 0) list.SelectedIndex = 0;
                nothing.Text = $"Nothing found for “{q}”. Try the name of a page or a server.";
                nothing.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            }

            void Choose()
            {
                chosen = list.SelectedItem as PaletteEntry;
                if (chosen is not null) dialog.Hide();
            }

            box.TextChanged += (_, _) => Refresh();
            box.KeyDown += (_, e) =>
            {
                if (e.Key == VirtualKey.Enter) { Choose(); e.Handled = true; }
                else if (e.Key == VirtualKey.Down && list.SelectedIndex < list.Items.Count - 1) { list.SelectedIndex++; list.ScrollIntoView(list.SelectedItem); e.Handled = true; }
                else if (e.Key == VirtualKey.Up && list.SelectedIndex > 0) { list.SelectedIndex--; list.ScrollIntoView(list.SelectedItem); e.Handled = true; }
            };
            list.ItemClick += (_, e) => { chosen = e.ClickedItem as PaletteEntry; dialog.Hide(); };
            list.IsItemClickEnabled = true;
            dialog.Opened += (_, _) => box.Focus(FocusState.Programmatic);

            Refresh();
            await DialogGate.ShowAsync(dialog, default, TimeSpan.FromMilliseconds(500));
            chosen?.Run();
        }
        finally
        {
            _open = false;
        }
    }

    // Every word of the query must appear in the title, the description or the keywords.
    private static bool Matches(PaletteEntry e, string query)
    {
        var hay = $"{e.Title} {e.Subtitle} {e.Keywords}";
        return query.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .All(w => hay.Contains(w, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task StartSavedTunnelAsync(MainWindow window, TunnelConfig tunnel)
    {
        var host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == tunnel.HostId);
        window.NavigateToTunnels(tunnel.HostId);
        if (host is null) return;
        try
        {
            TunnelRuntimeState state = await App.Tunnels.StartAsync(tunnel, host.Config);
            string? url = SshTunnelManager.BuildBrowserUrl(tunnel, state.BoundPort);
            if (!string.IsNullOrEmpty(url))
                OpsDesk.Core.Security.SafeLauncher.TryOpenBrowser(url, out _);
        }
        catch (Exception ex)
        {
            OpsDesk.Core.Logging.AppLog.Warn("Tunnels", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Could not launch saved tunnel '{tunnel.Name}': {ex.Message}");
        }
    }

    private static async Task OpenAiWizardFromPaletteAsync(MainWindow window, XamlRoot root)
    {
        OpsDesk.Core.Ai.AiConfig current = App.AiConfigStore.LoadSnapshot();
        OpsDesk.Core.Ai.AiConfig? updated = await Views.AiSetupWizard.ShowAsync(root, current);
        if (updated is not null)
            window.NavigateTo("ai");
    }
}
