using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage
{
    private string _findStatus = "open", _findSeverity = "all", _findGroup = "finding";

    // ---- shared UI helpers ----

    private static Grid Table(string[] headers, double[] widths, IEnumerable<UIElement[]> rows, out UIElement wrapped)
    {
        var g = new Grid { ColumnSpacing = 10, RowSpacing = 6, MinWidth = widths.Sum() + 10 * widths.Length };
        foreach (double w in widths) g.ColumnDefinitions.Add(new ColumnDefinition { Width = w <= 0 ? new GridLength(1, GridUnitType.Star) : new GridLength(w) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (int i = 0; i < headers.Length; i++)
        {
            TextBlock t = PageKit.Text(headers[i], 11, true, PageKit.Muted, false);
            Grid.SetColumn(t, i);
            g.Children.Add(t);
        }

        int r = 1;
        foreach (UIElement[] row in rows)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            for (int c = 0; c < row.Length; c++)
            {
                var fe = (FrameworkElement)row[c];
                fe.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetRow(fe, r);
                Grid.SetColumn(fe, c);
                g.Children.Add(fe);
            }

            r++;
        }

        wrapped = new ScrollViewer { Content = g, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto };
        return g;
    }

    private static TextBlock Cell(string text, Brush? fg = null, bool bold = false)
    {
        TextBlock t = PageKit.Text(text, 12, bold, fg, false);
        t.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(t, text);
        return t;
    }

    private static SolidColorBrush Tone(Windows.UI.Color c) => new(c);

    /// <summary>Status = icon + word + colour.</summary>
    private static UIElement StatusCell(bool? ok, string yes = "Yes", string no = "No", string unknown = "Unknown")
    {
        (string glyph, string word, Windows.UI.Color c) = ok switch
        {
            true => ("\uE73E", yes, StatusColors.Ok),
            false => ("\uE711", no, StatusColors.Critical),
            _ => ("\uE946", unknown, StatusColors.Neutral)
        };
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        p.Children.Add(new FontIcon { Glyph = glyph, FontSize = 11, Foreground = Tone(c) });
        p.Children.Add(Cell(word, Tone(c)));
        return p;
    }

    private static UIElement SeverityCell(FindingSeverity s)
    {
        (string glyph, Windows.UI.Color c) = s switch
        {
            FindingSeverity.Critical => ("\uE7BA", StatusColors.Critical),
            FindingSeverity.High => ("\uE7BA", StatusColors.Warning),
            FindingSeverity.Medium => ("\uE946", StatusColors.Warning),
            _ => ("\uE946", StatusColors.Neutral)
        };
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        p.Children.Add(new FontIcon { Glyph = glyph, FontSize = 11, Foreground = Tone(c) });
        p.Children.Add(Cell(s.ToString(), Tone(c), true));
        return p;
    }

    private static Button MoreButton(string automationName, params (string Label, Action Run)[] items)
    {
        var flyout = new MenuFlyout();
        foreach ((string label, Action run) in items)
        {
            var mi = new MenuFlyoutItem { Text = label };
            mi.Click += (_, _) => run();
            flyout.Items.Add(mi);
        }

        var b = new Button { Content = new FontIcon { Glyph = "\uE712", FontSize = 14 }, Flyout = flyout, Padding = new Thickness(8, 4, 8, 4) };
        AutomationProperties.SetName(b, automationName);
        ToolTipService.SetToolTip(b, "More actions");
        return b;
    }

    private static UIElement Heading(string text, string? sub = null)
    {
        var p = new StackPanel { Spacing = 2 };
        p.Children.Add(PageKit.Text(text, 14, true));
        if (sub is not null) p.Children.Add(PageKit.Text(sub, 12, false, PageKit.Muted));
        return p;
    }

    private static UIElement Empty(string text) => PageKit.Text(text, 12, false, PageKit.Muted);

    private static string Ago(DateTimeOffset? at) => at is { } a ? SecurityScanner.AgeText(a) : "unknown";

    private static UIElement NotScanned() => PageKit.Card(Empty("Not scanned yet. Use Scan all to run the read-only security scan."));

    // ---- dispatch ----

    private void BuildTab(List<HostView> views, List<Finding> findings, DateTimeOffset now)
    {
        TabBody.Children.Clear();
        if (views.Count == 0)
        {
            TabBody.Children.Add(PageKit.Card(Empty("No hosts yet. Add a host to see its security posture.")));
            return;
        }

        switch (_tab)
        {
            case "overview": BuildOverview(views, findings, now); break;
            case "findings": BuildFindings(findings); break;
            case "prevention": BuildPrevention(views, now); break;
            case "exposure": BuildExposure(views); break;
            case "access": BuildAccess(views); break;
            case "credentials": BuildCredentials(views); break;
        }
    }

    // ---- Overview ----

    private void BuildOverview(List<HostView> views, List<Finding> findings, DateTimeOffset now)
    {
        TabBody.Children.Add(Heading("Hosts", "Posture per host from the latest read-only scan."));
        var rows = new List<UIElement[]>();
        foreach (HostView v in views)
        {
            HostCardViewModel h = v.Host;
            List<Finding> mine = findings.Where(f => f.Host.Id == h.Id && !f.Accepted).ToList();
            bool stale = v.ScannedAt is { } at && now - at > TimeSpan.FromDays(7);
            SecurityFacts? f = v.Report?.Facts;
            SshdPosture? ssh = v.Deep.Sshd ?? (f is not null && f.Sshd.Count > 0 ? SecurityIntel.Evaluate(f.Sshd) : null);
            UIElement grade;
            if (!v.Scanned) grade = Cell("Not scanned", PageKit.Warn, true);
            else
            {
                var gp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                gp.Children.Add(Cell(v.Grade, Tone(v.Score >= 80 ? StatusColors.Ok : v.Score >= 65 ? StatusColors.Warning : StatusColors.Critical), true));
                gp.Children.Add(Cell($"{v.Score}/100"));
                if (stale) gp.Children.Add(Cell("Scan stale", PageKit.Warn));
                grade = gp;
            }

            string counts = !v.Scanned ? "—" : $"{mine.Count(x => x.Severity == FindingSeverity.Critical)} / {mine.Count(x => x.Severity == FindingSeverity.High)} / {mine.Count(x => x.Severity == FindingSeverity.Medium)} / {mine.Count(x => x.Severity <= FindingSeverity.Low)}";
            rows.Add([
                Cell(h.Name, null, true), grade, Cell(counts),
                f is null ? StatusCell(null) : StatusCell(f.HasBruteForceProtection),
                f is null ? StatusCell(null) : StatusCell(f.HasFirewall),
                f is null ? StatusCell(null) : StatusCell(f.UnattendedUpgrades),
                ssh is null ? StatusCell(null) : StatusCell(SecurityIntel.SshHardened(ssh)),
                Cell(v.ScannedAt is null ? "Never" : Ago(v.ScannedAt), stale || !v.Scanned ? PageKit.Warn : PageKit.Muted),
                MoreButton($"Actions for {h.Name}", ("Scan", () => UiSafe.Fire(ScanHostAsync(h), "SecurityScanHost")), ("Open findings", () => { _navHostId = h.Id; FillScope(); SelectTab("findings"); }))
            ]);
        }

        Table(["Host", "Grade", "Findings (crit / high / med / low)", "Intrusion prevention", "Firewall", "Auto security updates", "SSH hardening", "Last scan", ""],
            [140, 170, 190, 150, 110, 150, 130, 100, 50], rows, out UIElement t);
        TabBody.Children.Add(t);

        TabBody.Children.Add(Heading("Passed checks", "What each scanned host is doing right."));
        foreach (HostView v in views.Where(v => v.Report is not null))
        {
            IReadOnlyList<PassedCheck> checks = SecurityChecklist.Build(v.Report!.Facts, v.Deep.Sshd);
            var body = new StackPanel { Spacing = 4 };
            foreach (PassedCheck c in checks)
            {
                var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                line.Children.Add(StatusCell(c.Pass, "Pass", "Fail"));
                line.Children.Add(Cell(c.Name, null, true));
                line.Children.Add(Cell(c.Detail, PageKit.Muted));
                body.Children.Add(line);
            }

            var ex = new Expander { Header = $"{v.Host.Name} · {checks.Count(c => c.Pass)} of {checks.Count} passed", Content = body, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left };
            AutomationProperties.SetName(ex, $"Passed checks for {v.Host.Name}");
            TabBody.Children.Add(ex);
        }

        TabBody.Children.Add(Heading("Top issues across the fleet"));
        List<Finding> top = findings.Where(f => !f.Accepted).Take(8).ToList();
        if (top.Count == 0) TabBody.Children.Add(Empty(views.Any(v => v.Scanned) ? "No open findings." : "Run a scan to see issues."));
        foreach (Finding f in top)
        {
            var line = new Grid { ColumnSpacing = 10 };
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.Children.Add(SeverityCell(f.Severity));
            TextBlock title = Cell($"{f.Title} · {f.Host.Name}");
            Grid.SetColumn(title, 1);
            line.Children.Add(title);
            Finding captured = f;
            var fix = new Button { Content = "Fix…" };
            AutomationProperties.SetName(fix, $"Fix {f.Title} on {f.Host.Name}");
            fix.Click += (_, _) => ShowFinding(captured);
            Grid.SetColumn(fix, 2);
            line.Children.Add(fix);
            TabBody.Children.Add(line);
        }
    }

    private async Task ScanHostAsync(HostCardViewModel h)
    {
        await SecurityScanner.ScanAsync(h);
        await App.Security.RefreshAsync(h);
        Rebuild();
    }

    // ---- Findings ----

    private void BuildFindings(List<Finding> all)
    {
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        bar.Children.Add(Combo("Status", [("open", "Status: Open"), ("accepted", "Status: Accepted risk"), ("all", "Status: All")], _findStatus, v => { _findStatus = v; Rebuild(); }));
        bar.Children.Add(Combo("Severity", [("all", "Severity: All"), ("high", "Severity: High and above"), ("medium", "Severity: Medium and above")], _findSeverity, v => { _findSeverity = v; Rebuild(); }));
        bar.Children.Add(Combo("Group", [("finding", "Group: Finding"), ("host", "Group: Host")], _findGroup, v => { _findGroup = v; Rebuild(); }));
        TabBody.Children.Add(new ScrollViewer { Content = bar, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled });

        IEnumerable<Finding> q = all.Where(f => _findStatus == "all" || (_findStatus == "open" ? !f.Accepted : f.Accepted));
        q = _findSeverity switch { "high" => q.Where(f => f.Severity >= FindingSeverity.High), "medium" => q.Where(f => f.Severity >= FindingSeverity.Medium), _ => q };
        List<Finding> list = (_findGroup == "host"
            ? q.OrderBy(f => f.Host.Name, StringComparer.OrdinalIgnoreCase).ThenByDescending(f => f.Severity)
            : q.OrderBy(f => f.Title, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Host.Name, StringComparer.OrdinalIgnoreCase)).ToList();
        if (list.Count == 0)
        {
            TabBody.Children.Add(PageKit.Card(Empty(all.Count == 0 ? "No findings. Run Scan all to check your hosts." : "No findings match these filters.")));
            return;
        }

        var rows = new List<UIElement[]>();
        foreach (Finding f in list)
        {
            Finding c = f;
            var title = new HyperlinkButton { Content = f.Title, Padding = new Thickness(0), HorizontalContentAlignment = HorizontalAlignment.Left };
            AutomationProperties.SetName(title, $"{f.Severity} finding: {f.Title} on {f.Host.Name}. Open details");
            title.Click += (_, _) => ShowFinding(c);
            rows.Add([
                SeverityCell(f.Severity), title, Cell(f.Host.Name), Cell(Ago(f.At), PageKit.Muted),
                Cell(f.Accepted ? "Accepted risk" : "Open", f.Accepted ? PageKit.Muted : null),
                MoreButton($"Actions for {f.Title} on {f.Host.Name}", ("Details", () => ShowFinding(c)),
                    (f.Accepted ? "Revoke accepted risk" : "Accept risk…", () => UiSafe.Fire(ToggleRiskAsync(c), "SecurityRisk")),
                    ("Copy title", () => ClipboardHelper.Copy(c.Title, false)))
            ]);
        }

        Table(["Severity", "Finding", "Host", "Detected", "Status", ""], [100, 0, 140, 100, 110, 50], rows, out UIElement t);
        TabBody.Children.Add(t);
    }

    private static ComboBox Combo(string name, (string Tag, string Label)[] items, string selected, Action<string> changed)
    {
        var cb = new ComboBox { MinWidth = 190 };
        AutomationProperties.SetName(cb, name);
        foreach ((string tag, string label) in items) cb.Items.Add(new ComboBoxItem { Content = label, Tag = tag });
        cb.SelectedIndex = Math.Max(0, Array.FindIndex(items, i => i.Tag == selected));
        cb.SelectionChanged += (_, _) => { if (cb.SelectedItem is ComboBoxItem { Tag: string t } && t != selected) changed(t); };
        return cb;
    }

    private void ShowFinding(Finding f)
    {
        var content = new List<UIElement>
        {
            new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { SeverityCell(f.Severity), Cell(f.Host.Name, PageKit.Muted) } },
            PageKit.Text(f.Title, 15, true)
        };
        if (f.Full is null)
        {
            content.Add(Empty("Details are available after the next scan of this host."));
        }
        else
        {
            content.Add(PageKit.Text("What it is and why it matters", 11, true, PageKit.Muted));
            content.Add(PageKit.Text(f.Full.Detail, 12));
            foreach (Remediation fix in f.Full.Fixes)
            {
                Remediation rf = fix;
                content.Add(PageKit.Text("Fix: " + fix.Title, 12, true));
                content.Add(PageKit.Text(fix.Description, 12, false, PageKit.Muted));
                var box = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, MinHeight = 60, MaxHeight = 180, TextWrapping = TextWrapping.NoWrap };
                box.Text = fix.Script.Replace("\r\n", "\n");
                AutomationProperties.SetName(box, "Exact fix commands for " + fix.Title);
                content.Add(box);
                var apply = new Button { Content = fix.Risky ? "Fix… (lockout risk)" : "Fix…" };
                apply.Click += (_, _) => UiSafe.Fire(ApplyFixAsync(f.Host, rf), "SecurityFix");
                content.Add(apply);
            }
        }

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var accept = new Button { Content = f.Accepted ? "Revoke accepted risk" : "Accept risk…" };
        accept.Click += (_, _) => UiSafe.Fire(ToggleRiskAsync(f), "SecurityRisk");
        var recheck = new Button { Content = "Re-check" };
        recheck.Click += (_, _) => UiSafe.Fire(ScanHostAsync(f.Host), "SecurityRecheck");
        actions.Children.Add(accept);
        actions.Children.Add(recheck);
        content.Add(actions);
        ShowSide("Finding", [.. content]);
    }

    // ---- Exposure ----

    private static List<(HostView V, ExposureAssessment A)> ExposureRows(IEnumerable<HostView> views)
    {
        var list = new List<(HostView, ExposureAssessment)>();
        foreach (HostView v in views.Where(v => v.Report is not null))
        {
            IReadOnlyList<int> ssh = v.Report!.Facts.AllSshPorts;
            foreach (ExposureAssessment a in v.Report.Facts.Ports.Where(p => p.Public).GroupBy(p => (p.Protocol, p.Port)).Select(g => ExposureAssessor.Assess(g.First(), ssh)))
                list.Add((v, a));
        }

        return list.OrderByDescending(x => x.Item2.Level).ThenBy(x => x.Item1.Host.Name, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Item2.Port.Port).ToList();
    }

    private void BuildExposure(List<HostView> views)
    {
        TabBody.Children.Add(Heading("Public listeners", "Listening sockets reachable from every interface, assessed against what each port is for."));
        List<(HostView V, ExposureAssessment A)> rows = ExposureRows(views);
        if (views.All(v => v.Report is null)) { TabBody.Children.Add(NotScanned()); return; }
        if (rows.Count == 0) { TabBody.Children.Add(PageKit.Card(Empty("No public listeners found on the scanned hosts."))); return; }

        var tr = new List<UIElement[]>();
        foreach ((HostView v, ExposureAssessment a) in rows)
        {
            (string word, Windows.UI.Color c, string glyph) = a.Level switch
            {
                ExposureLevel.Critical => ("Critical", StatusColors.Critical, "\uE7BA"),
                ExposureLevel.Warning => ("Warning", StatusColors.Warning, "\uE7BA"),
                ExposureLevel.Review => ("Review", StatusColors.Neutral, "\uE946"),
                _ => ("OK", StatusColors.Ok, "\uE73E")
            };
            var lvl = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            lvl.Children.Add(new FontIcon { Glyph = glyph, FontSize = 11, Foreground = Tone(c) });
            lvl.Children.Add(Cell(word, Tone(c), true));
            HostCardViewModel h = v.Host;
            ExposureAssessment captured = a;
            var items = new List<(string, Action)> { ("Copy fix text", () => ClipboardHelper.Copy(captured.Fix.Length > 0 ? captured.Fix : captured.Note, false)) };
            if (a.Level >= ExposureLevel.Review) items.Insert(0, ("Open via tunnel", () => App.MainWindowInstance?.NavigateToTunnels(h.Id)));
            tr.Add([lvl, Cell(h.Name), Cell($"{a.Port.Protocol.ToUpperInvariant()} {a.Port.Port}", null, true), Cell(a.Service), Cell(a.Port.Address, PageKit.Muted),
                Cell(a.Level == ExposureLevel.Ok ? a.Note : $"{a.Note} {a.Fix}".Trim()), MoreButton($"Actions for port {a.Port.Port} on {h.Name}", [.. items])]);
        }

        Table(["Assessment", "Host", "Port", "Service", "Address", "Note and fix", ""], [110, 130, 90, 160, 130, 0, 50], tr, out UIElement t);
        TabBody.Children.Add(t);

        foreach (HostView v in views.Where(v => v.Report is { Facts.DockerPublished.Count: > 0 }))
            TabBody.Children.Add(Cell($"{v.Host.Name}: Docker publishes {string.Join(", ", v.Report!.Facts.DockerPublished.Take(10))}. Docker bypasses ufw rules for published ports."));
    }

    // ---- Credentials ----

    private void BuildCredentials(List<HostView> views)
    {
        TabBody.Children.Add(Heading("Identities", "How OpsDesk signs in to each host. Secrets are never shown."));
        var groups = views.GroupBy(v => IdentityKey(v.Host.Config)).OrderBy(g => g.Key.Label, StringComparer.OrdinalIgnoreCase).ToList();
        var rows = new List<UIElement[]>();
        foreach (var g in groups)
        {
            List<string> names = g.Select(v => v.Host.Name).ToList();
            var gv = g.ToList();
            rows.Add([Cell(g.Key.Label, null, true), Cell(g.Key.Type), Cell(string.Join(", ", names)), Cell("Not tracked", PageKit.Muted),
                MoreButton($"Actions for identity {g.Key.Label}",
                    ("Rotate key… (review plan)", () => UiSafe.Fire(ShowRotationPlanAsync(g.Key.Label, gv), "SecurityRotate")),
                    ("Copy identity name", () => ClipboardHelper.Copy(g.Key.Label, false)))]);
        }

        Table(["Identity", "Type", "Used by", "Last used", ""], [260, 110, 0, 100, 50], rows, out UIElement t);
        TabBody.Children.Add(t);
        var add = new Button { Content = "Add identity (generate and deploy key)…" };
        add.Click += (_, _) => UiSafe.Fire(OpenKeyDeployAsync(), "SecurityAddIdentity");
        TabBody.Children.Add(add);

        TabBody.Children.Add(Heading("KeePass as a source"));
        string state = App.KeePass.IsUnlocked ? "unlocked for this session" : App.KeePass.IsConfigured ? "configured, locked" : "not configured";
        var kp = new StackPanel { Spacing = 6 };
        kp.Children.Add(PageKit.Text($"KeePass database: {state}.", 12, true));
        kp.Children.Add(PageKit.Text("OpsDesk opens the .kdbx read-only through keepassxc-cli and only reads the entries you map to hosts. The master key is never written to disk by default; it is requested per session.", 12, false, PageKit.Muted));
        var open = new Button { Content = "Open KeePass settings" };
        open.Click += (_, _) => App.MainWindowInstance?.NavigateTo("keepass");
        kp.Children.Add(open);
        TabBody.Children.Add(PageKit.Card(kp));
    }

    private static (string Type, string Label) IdentityKey(HostConfig c)
    {
        if (!string.IsNullOrWhiteSpace(c.KeePassEntry)) return ("KeePass", "KeePass: " + c.KeePassEntry);
        return c.AuthMethod switch
        {
            HostAuthMethod.SshAgent => ("Agent", string.IsNullOrWhiteSpace(c.AgentKeyFingerprint) ? "SSH agent" : "Agent: " + c.AgentKeyFingerprint),
            HostAuthMethod.PrivateKey => ("Key", string.IsNullOrWhiteSpace(c.PrivateKeyPath) ? "Key (auto)" : "Key: " + Path.GetFileName(c.PrivateKeyPath)),
            _ => ("Password", $"Password ({c.Username}@{c.Hostname})")
        };
    }
}
