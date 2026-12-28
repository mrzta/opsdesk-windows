using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Onboarding;

namespace OpsDesk.App.Views;

public sealed partial class SetupPage : Page
{
    public SetupPage()
    {
        InitializeComponent();
        Loaded += (_, _) => Render();
    }

    private void Render()
    {
        OnboardingFacts facts = SetupState.Facts();
        (int finished, int total) = OnboardingEvaluator.Count(App.Onboarding.Progress, facts);
        Overall.Value = total == 0 ? 0 : finished * 100.0 / total;
        SubText.Text = $"{finished} of {total} topics set up. Reopen any topic at any time; nothing here changes a server without a confirmation.";

        // Recommended (detected but unfinished) first, then the rest in catalog order.
        var ordered = OnboardingCatalog.All
            .Select(t => (Topic: t, Status: OnboardingEvaluator.Evaluate(t, App.Onboarding.Progress, facts)))
            .OrderByDescending(x => OnboardingEvaluator.IsRecommended(x.Topic, x.Status, SetupState.DetectedIds))
            .ThenBy(x => x.Status == OnboardingStatus.NotStarted ? 0 : 1)
            .ToList();
        _next = ordered.FirstOrDefault(x => x.Status == OnboardingStatus.NotStarted && x.Topic.Prerequisites.All(id => OnboardingCatalog.Find(id) is not { } needed
            || OnboardingEvaluator.Evaluate(needed, App.Onboarding.Progress, facts) == OnboardingStatus.Done)).Topic?.Id;
        // Build detached, then attach once, so the panel is measured a single time.
        List<UIElement> cards = ordered.Select(x => BuildCard(x.Topic, x.Status, facts)).ToList();
        TopicsPanel.Children.Clear();
        foreach (UIElement card in cards) TopicsPanel.Children.Add(card);
    }

    private async Task OpenTopicAsync(string topicId)
    {
        await OnboardingWizard.ShowAsync(XamlRoot, topicId);
        Render();
    }

    /// <summary>The first topic that can be started now. Only its button is bright.</summary>
    private string? _next;

    private UIElement BuildCard(OnboardingTopic topic, OnboardingStatus status, OnboardingFacts facts)
    {
        bool recommended = OnboardingEvaluator.IsRecommended(topic, status, SetupState.DetectedIds);
        (string label, Brush color) = status switch
        {
            OnboardingStatus.Done => ("Done", PageKit.Good),
            OnboardingStatus.Skipped => ("Skipped", PageKit.Muted),
            _ => recommended ? ("Recommended", PageKit.Warn) : ("Not started", PageKit.Muted)
        };

        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        grid.Children.Add(new FontIcon { Glyph = topic.Glyph, FontSize = 22, VerticalAlignment = VerticalAlignment.Top, Foreground = color });

        var info = new StackPanel { Spacing = 2 };
        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        titleRow.Children.Add(PageKit.Text(topic.Title, 14, true, wrap: false));
        titleRow.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
        info.Children.Add(titleRow);
        info.Children.Add(PageKit.Text(topic.Summary, 12, fg: PageKit.Muted));
        var hosts = SetupState.HostsWith(topic);
        if (hosts.Count > 0)
            info.Children.Add(PageKit.Text("Detected on: " + string.Join(", ", hosts.Select(h => h.Name)), 11, fg: PageKit.Warn));

        if (topic.Prerequisites.Length > 0)
        {
            var reqRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 2, 0, 0) };
            reqRow.Children.Add(PageKit.Text("Requires:", 11, true, PageKit.Muted, wrap: false));
            foreach (string reqId in topic.Prerequisites)
            {
                if (OnboardingCatalog.Find(reqId) is not { } req) continue;
                OnboardingStatus reqStatus = OnboardingEvaluator.Evaluate(req, App.Onboarding.Progress, facts);
                if (reqStatus == OnboardingStatus.Done)
                {
                    reqRow.Children.Add(PageKit.Text($"✓ {req.Title}", 11, false, PageKit.Good, wrap: false));
                }
                else
                {
                    OnboardingTopic capturedReq = req;
                    reqRow.Children.Add(PageKit.LinkButton($"Set up {capturedReq.Title} →", () => UiSafe.Fire(OpenTopicAsync(capturedReq.Id), "SetupOpenPrereq")));
                }
            }
            info.Children.Add(reqRow);
        }

        Grid.SetColumn(info, 1);
        grid.Children.Add(info);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        if (!string.IsNullOrEmpty(topic.PrimaryPageTag))
        {
            string targetTag = topic.PrimaryPageTag;
            var goBtn = new Button { Content = "Open →" };
            goBtn.Click += (_, _) => App.MainWindowInstance?.NavigateTo(targetTag);
            actions.Children.Add(goBtn);
        }
        var open = new Button { Content = status == OnboardingStatus.NotStarted ? "Start" : "Review" };
        if (topic.Id == _next) open.Style = (Style)Application.Current.Resources["AccentButtonStyle"];
        open.Click += (_, _) => UiSafe.Fire(OpenTopicAsync(topic.Id), "SetupOpenTopic");
        actions.Children.Add(open);
        if (status == OnboardingStatus.NotStarted)
        {
            var skip = new Button { Content = "Skip" };
            skip.Click += (_, _) => { App.Onboarding.Set(topic.Id, OnboardingStatus.Skipped); Render(); };
            actions.Children.Add(skip);
        }
        else if (App.Onboarding.Progress.Status.ContainsKey(topic.Id))
        {
            var reset = new Button { Content = "Reset" };
            reset.Click += (_, _) => { App.Onboarding.Set(topic.Id, OnboardingStatus.NotStarted); Render(); };
            actions.Children.Add(reset);
        }

        Grid.SetColumn(actions, 2);
        grid.Children.Add(actions);
        return PageKit.Card(grid);
    }

    private void OnDiscoverClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateTo("discover");

    private void OnDetectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDetectClickCore(sender, e), nameof(OnDetectClick));

    private async Task OnDetectClickCore(object sender, RoutedEventArgs e)
    {
        DetectActionPanel.Children.Clear();
        if (App.ViewModel.AllHosts.Count == 0)
        {
            DetectStatus.Text = "No SSH hosts configured yet.";
            DetectActionPanel.Children.Add(PageKit.LinkButton("Discover & Import →", () => App.MainWindowInstance?.NavigateTo("discover")));
            DetectActionPanel.Children.Add(PageKit.LinkButton("Set up Hosts topic →", () => UiSafe.Fire(OpenTopicAsync("hosts"), "SetupOpenHosts")));
            return;
        }
        DetectButton.IsEnabled = false;
        Busy.Visibility = Visibility.Visible;
        DetectStatus.Text = "Running a read-only probe on each host…";
        try
        {
            await SetupState.DetectAllAsync();
            DetectStatus.Text = $"Probed {SetupState.DetectedHostCount} of {App.ViewModel.AllHosts.Count} host(s). Topics matching what was found are marked Recommended.";
            Render();
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
            DetectButton.IsEnabled = true;
        }
    }

    private void OnResetClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnResetClickCore(sender, e), nameof(OnResetClick));

    private async Task OnResetClickCore(object sender, RoutedEventArgs e)
    {
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Reset setup progress?",
            Content = "Done and skipped marks are cleared. Your hosts, monitors and settings are not touched.",
            PrimaryButtonText = "Reset",
            CloseButtonText = "Cancel"
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        App.Onboarding.ResetAll();
        Render();
    }
}
