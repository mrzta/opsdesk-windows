using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage
{
    private void BuildPrevention(List<HostView> views, DateTimeOffset now)
    {
        TabBody.Children.Add(Heading("Intrusion prevention", "CrowdSec and fail2ban status, your own attackers, and the community blocklist as a summary."));
        if (views.All(v => v.Probed && !v.Deep.Cs.Installed && !v.Deep.F2b.Installed))
        {
            TabBody.Children.Add(PageKit.Card(Empty("Neither CrowdSec nor fail2ban was found on the selected hosts.")));
            return;
        }

        foreach (HostView v in views)
        {
            CsDeep cs = v.Deep.Cs;
            F2bDeep f2b = v.Deep.F2b;
            HostCardViewModel h = v.Host;
            var card = new StackPanel { Spacing = 10 };
            var head = new Grid { ColumnSpacing = 8 };
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.Children.Add(PageKit.Text(h.Name, 14, true));
            var settings = new Button { Content = "Settings…" };
            AutomationProperties.SetName(settings, $"Intrusion prevention settings for {h.Name}");
            settings.Click += (_, _) => ShowSettings(v);
            Grid.SetColumn(settings, 1);
            head.Children.Add(settings);
            card.Children.Add(head);

            if (!v.Probed) { card.Children.Add(Empty(App.Security.IsBusy(h.Id) ? "Reading intrusion prevention state…" : "Not read yet.")); TabBody.Children.Add(PageKit.Card(card)); continue; }
            if (!cs.Installed && !f2b.Installed) { card.Children.Add(Empty("Neither CrowdSec nor fail2ban is installed.")); TabBody.Children.Add(PageKit.Card(card)); continue; }
            if (cs.Installed && f2b.Active && cs.ServiceState == "active")
                card.Children.Add(Empty("CrowdSec and fail2ban are both running. That works, but they overlap: both ban the same attackers."));

            if (cs.Installed) BuildCrowdSec(card, v, now);
            if (f2b.Installed) BuildFail2ban(card, f2b);
            TabBody.Children.Add(PageKit.Card(card));
        }
    }

    private void BuildCrowdSec(StackPanel card, HostView v, DateTimeOffset now)
    {
        CsDeep cs = v.Deep.Cs;
        HostCardViewModel h = v.Host;
        var status = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        status.Children.Add(Cell($"CrowdSec {cs.Version}"));
        status.Children.Add(StatusCell(cs.ServiceState == "active", "Engine running", "Engine " + (cs.ServiceState.Length == 0 ? "not running" : cs.ServiceState)));
        status.Children.Add(StatusCell(cs.Capi.Enrolled, "Community enrolled", "Not enrolled"));
        status.Children.Add(Cell(cs.Capi.Sharing ? "Sharing on" : "Sharing off", PageKit.Muted));
        status.Children.Add(Cell(cs.HubOutdated > 0 ? $"{cs.HubOutdated} hub item{(cs.HubOutdated == 1 ? "" : "s")} outdated" : "Hub up to date", cs.HubOutdated > 0 ? PageKit.Warn : PageKit.Muted));
        card.Children.Add(new ScrollViewer { Content = status, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled });

        card.Children.Add(PageKit.Text("Bouncers", 12, true));
        if (cs.Bouncers.Count == 0) card.Children.Add(Empty("No bouncers registered, so nothing is being blocked."));
        else
        {
            Table(["Bouncer", "Version", "Last pull", "Status"], [240, 100, 150, 0],
                cs.Bouncers.Select(b => new UIElement[]
                {
                    Cell(b.Name), Cell(b.Version, PageKit.Muted), Cell(b.LastPull.Length == 0 ? "never" : b.LastPull, PageKit.Muted),
                    StatusCell(!SecurityDeepParser.IsBouncerStale(b, now), "Pulling", "Stale (over 5 min)")
                }), out UIElement bt);
            card.Children.Add(bt);
        }

        card.Children.Add(PageKit.Text("Alerts against you", 12, true));
        CrowdSecAlert[] day = cs.Alerts.Where(a => a.Stop >= now.AddHours(-24)).ToArray();
        CrowdSecAlert[] week = cs.Alerts.Where(a => a.Stop >= now.AddDays(-7)).ToArray();
        card.Children.Add(Cell($"{day.Sum(a => Math.Max(1, a.Events))} events in 24 h · {week.Sum(a => Math.Max(1, a.Events))} in 7 d · {day.Length} alerts in 24 h"));
        if (day.Length > 0)
        {
            card.Children.Add(HourlyChart(day, now));
            card.Children.Add(Cell("Top scenarios: " + string.Join(" · ", day.GroupBy(a => a.Scenario).OrderByDescending(g => g.Sum(a => a.Events)).Take(5).Select(g => $"{ShortScenario(g.Key)} ({g.Sum(a => Math.Max(1, a.Events))})")), PageKit.Muted));
            card.Children.Add(Cell("Top attackers: " + string.Join(" · ", day.GroupBy(a => a.SourceIp).OrderByDescending(g => g.Sum(a => a.Events)).Take(5).Select(g => $"{g.Key} ({g.Sum(a => Math.Max(1, a.Events))})")), PageKit.Muted));
            string[] geo = day.Where(a => a.Country.Length > 0).GroupBy(a => a.Country).OrderByDescending(g => g.Count()).Take(5).Select(g => $"{g.Key} ({g.Count()})").ToArray();
            if (geo.Length > 0) card.Children.Add(Cell("Top countries: " + string.Join(" · ", geo), PageKit.Muted));
        }

        card.Children.Add(PageKit.Text($"Attacks against you · {cs.Local.Count} local decision{(cs.Local.Count == 1 ? "" : "s")}", 12, true));
        if (cs.Local.Count == 0) card.Children.Add(Empty("No local bans right now."));
        else
        {
            var rows = new List<UIElement[]>();
            foreach (LocalDecision d in cs.Local.OrderByDescending(d => d.LastSeen ?? d.FirstSeen))
            {
                LocalDecision dd = d;
                string geoText = string.Join(" · ", new[] { d.Country, d.As }.Where(s => s.Length > 0));
                TextBlock exp = Cell(d.ExpiresAt is { } e ? (e <= now ? "expired" : "in " + Rel(e - now)) : "no expiry", PageKit.Muted);
                if (d.ExpiresAt is { } ex) ToolTipService.SetToolTip(exp, ex.ToLocalTime().ToString("g"));
                rows.Add([Cell(d.Ip, null, true), Cell(ShortScenario(d.Scenario)), Cell(geoText.Length == 0 ? "—" : geoText, PageKit.Muted), Cell(d.Hits.ToString()),
                    Cell(Ago(d.FirstSeen) + " / " + Ago(d.LastSeen), PageKit.Muted), exp,
                    MoreButton($"Actions for {d.Ip}", ("Unban…", () => UiSafe.Fire(UnbanAsync(h, dd.Ip), "SecurityUnban")),
                        ("Copy IP", () => ClipboardHelper.Copy(dd.Ip, false)),
                        ("Search logs for IP", () => UiSafe.Fire(SearchLogsAsync(h, dd.Ip), "SecurityLogSearch")))]);
            }

            Table(["IP", "Scenario", "Country / AS", "Hits", "First / last seen", "Expires", ""], [150, 200, 160, 60, 170, 110, 50], rows, out UIElement lt);
            card.Children.Add(lt);
        }

        card.Children.Add(PageKit.Text("Community blocklist", 12, true));
        card.Children.Add(Cell($"{cs.CommunityCount:N0} IPs from the CrowdSec community blocklist and other lists. They are not listed here."));
        if (cs.CommunityByScenario.Count > 0)
            card.Children.Add(Cell("By scenario: " + string.Join(" · ", cs.CommunityByScenario.OrderByDescending(s => s.Count).Take(8).Select(s => $"{ShortScenario(s.Scenario)} ({s.Count:N0})")), PageKit.Muted));
        var lookup = new Grid { ColumnSpacing = 8 };
        lookup.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
        lookup.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        lookup.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var ipBox = new TextBox { PlaceholderText = "Is this IP blocked? e.g. 192.0.2.10" };
        AutomationProperties.SetName(ipBox, $"IP address to look up on {h.Name}");
        var result = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(result, "Lookup result");
        var go = new Button { Content = "Look up" };
        go.Click += (_, _) => UiSafe.Fire(LookupAsync(h, ipBox.Text, result), "SecurityLookup");
        Grid.SetColumn(go, 1);
        Grid.SetColumn(result, 2);
        lookup.Children.Add(ipBox);
        lookup.Children.Add(go);
        lookup.Children.Add(result);
        card.Children.Add(lookup);
    }

    private static string ShortScenario(string s) => s.Contains('/', StringComparison.Ordinal) ? s[(s.LastIndexOf('/') + 1)..] : s;

    private static UIElement HourlyChart(CrowdSecAlert[] alerts, DateTimeOffset now)
    {
        int[] buckets = new int[24];
        foreach (CrowdSecAlert a in alerts)
        {
            int ago = (int)Math.Floor((now - a.Stop).TotalHours);
            if (ago is >= 0 and < 24) buckets[23 - ago] += Math.Max(1, a.Events);
        }

        int max = Math.Max(1, buckets.Max());
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, Height = 36 };
        for (int i = 0; i < 24; i++)
        {
            var bar = new Border { Width = 10, Height = Math.Max(2, 34.0 * buckets[i] / max), VerticalAlignment = VerticalAlignment.Bottom, Background = new SolidColorBrush(StatusColors.Neutral), CornerRadius = new CornerRadius(2) };
            ToolTipService.SetToolTip(bar, $"{buckets[i]} events, {23 - i} h ago");
            row.Children.Add(bar);
        }

        AutomationProperties.SetName(row, $"Events per hour over the last 24 hours, peak {max}");
        return row;
    }

    private void BuildFail2ban(StackPanel card, F2bDeep f)
    {
        card.Children.Add(PageKit.Text("fail2ban", 12, true));
        card.Children.Add(Cell($"{(f.Active ? "Running" : "Not running")} · {f.Banned} currently banned · {f.Bans24h} bans in 24 h"));
        if (f.Jails.Count == 0) return;
        Table(["Jail", "Banned now", "Total banned"], [220, 110, 0], f.Jails.Select(j => new UIElement[] { Cell(j.Name), Cell(j.Banned.ToString()), Cell(j.TotalBanned.ToString(), PageKit.Muted) }), out UIElement t);
        card.Children.Add(t);
    }

    private void ShowSettings(HostView v)
    {
        HostCardViewModel h = v.Host;
        CsDeep cs = v.Deep.Cs;
        var content = new List<UIElement>();
        if (cs.Installed)
        {
            content.Add(PageKit.Text("Share attack signals with the community", 13, true));
            content.Add(PageKit.Text("When on, CrowdSec shares the attacking IP, the scenario that triggered and the timestamp. It does not share logs, your hostnames or your own traffic. Turning it off keeps blocklist downloads working.", 12, false, PageKit.Muted));
            var toggle = new ToggleSwitch { IsOn = cs.Capi.Sharing, OnContent = "Sharing on", OffContent = "Sharing off", IsEnabled = cs.Capi.Enrolled };
            AutomationProperties.SetName(toggle, $"Community sharing on {h.Name}");
            bool busy = false;
            toggle.Toggled += (_, _) =>
            {
                if (busy) return;
                bool want = toggle.IsOn;
                DispatcherQueue.TryEnqueue(async () =>
                {
                    busy = true;
                    bool ok = await SetSharingAsync(h, want);
                    if (!ok) toggle.IsOn = !want;
                    busy = false;
                });
            };
            content.Add(toggle);
            if (!cs.Capi.Enrolled) content.Add(Empty("This host is not enrolled in the community blocklist."));

            content.Add(PageKit.Text("Pause enforcement", 13, true));
            content.Add(PageKit.Text("Stops the firewall bouncer so nothing is blocked. It resumes by itself after the time you choose (15 min to 4 h).", 12, false, PageKit.Muted));
            var pause = new Button { Content = "Pause enforcement…" };
            pause.Click += (_, _) => UiSafe.Fire(PauseAsync(h), "SecurityPause");
            content.Add(pause);
        }

        ShowSide($"Settings · {h.Name}", [.. content]);
    }

    // ---- Access ----

    private void BuildAccess(List<HostView> views)
    {
        TabBody.Children.Add(Heading("SSH server hardening", "Effective sshd settings from sshd -T."));
        var rows = new List<UIElement[]>();
        foreach (HostView v in views)
        {
            SshdPosture? s = v.Deep.Sshd;
            if (s is null) { rows.Add([Cell(v.Host.Name, null, true), Cell(v.Probed ? "sshd settings not readable (needs root)" : "Not read yet", PageKit.Muted), Cell(""), Cell(""), Cell(""), Cell("")]); continue; }
            string G(string k) => s.Values.TryGetValue(k, out string? val) && val.Length > 0 ? val : "—";
            rows.Add([Cell(v.Host.Name, null, true), Cell(G("port")), Cell(G("permitrootlogin"), G("permitrootlogin") is "yes" ? PageKit.Bad : null),
                Cell(G("passwordauthentication"), G("passwordauthentication") is "yes" ? PageKit.Warn : null), Cell($"{G("kbdinteractiveauthentication")} / {G("maxauthtries")}"),
                Cell(s.Problems.Count == 0 && s.WeakAlgorithms.Count == 0 ? "No weak settings" : string.Join("; ", s.Problems.Concat(s.WeakAlgorithms.Select(w => "weak: " + w)).Take(4)), s.Problems.Count + s.WeakAlgorithms.Count == 0 ? PageKit.Good : PageKit.Warn)]);
        }

        Table(["Host", "Port", "PermitRootLogin", "PasswordAuthentication", "KbdInteractive / MaxAuthTries", "Findings"], [130, 60, 130, 170, 200, 0], rows, out UIElement t);
        TabBody.Children.Add(t);

        TabBody.Children.Add(Heading("authorized_keys across the fleet"));
        var keys = views.SelectMany(v => v.Deep.Keys.Select(k => (v.Host, Entry: k))).ToList();
        if (keys.Count == 0) TabBody.Children.Add(Empty(views.Any(v => v.Probed) ? "No authorized_keys found (or not readable without root)." : "Not read yet."));
        else
        {
            Dictionary<string, int> hostsPerKey = keys.GroupBy(k => k.Entry.Key.Fingerprint).ToDictionary(g => g.Key, g => g.Select(x => x.Host.Id).Distinct().Count());
            var kr = new List<UIElement[]>();
            foreach (var (host, entry) in keys.OrderBy(k => k.Host.Name, StringComparer.OrdinalIgnoreCase))
            {
                AuthorizedKey k = entry.Key;
                HostCardViewModel hh = host;
                var flags = k.Flags.ToList();
                if (hostsPerKey[k.Fingerprint] >= 3) flags.Add($"On {hostsPerKey[k.Fingerprint]} hosts");
                kr.Add([Cell($"{k.User}@{host.Name}", null, true), Cell(k.Bits > 0 ? $"{k.Type} {k.Bits}" : k.Type), Cell(k.Fingerprint, PageKit.Muted), Cell(k.Comment.Length == 0 ? "(none)" : k.Comment),
                    Cell(entry.Added is { } a ? Ago(a) : "unknown", PageKit.Muted), Cell(entry.LastUsed ?? "unknown", PageKit.Muted),
                    Cell(flags.Count == 0 ? "—" : string.Join(", ", flags), flags.Count == 0 ? PageKit.Muted : PageKit.Warn),
                    MoreButton($"Actions for key {k.Fingerprint}", ("Copy fingerprint", () => ClipboardHelper.Copy(k.Fingerprint, false)),
                        ("Remove…", () => UiSafe.Fire(RemoveKeyAsync(hh, k), "SecurityRemoveKey")))]);
            }

            Table(["User @ host", "Type", "Fingerprint", "Comment", "Added", "Last used", "Flags", ""], [150, 100, 270, 140, 90, 110, 0, 50], kr, out UIElement kt);
            TabBody.Children.Add(kt);
        }

        TabBody.Children.Add(Heading("Where is this key?", "Paste a public key or a SHA256 fingerprint."));
        var box = new TextBox { PlaceholderText = "SHA256:… or ssh-ed25519 AAAA…", MaxWidth = 560, HorizontalAlignment = HorizontalAlignment.Left };
        AutomationProperties.SetName(box, "Public key or fingerprint to find");
        var res = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12 };
        box.TextChanged += (_, _) =>
        {
            var byHost = views.ToDictionary(v => v.Host.Name, v => (IReadOnlyList<AuthorizedKey>)v.Deep.Keys.Select(k => k.Key).ToList(), StringComparer.OrdinalIgnoreCase);
            var hits = SecurityIntel.WhereIsKey(byHost, box.Text);
            res.Text = box.Text.Trim().Length == 0 ? "" : hits.Count == 0 ? "No host grants access to that key." : string.Join("\n", hits.Select(x => $"{x.Key.User}@{x.Host}"));
        };
        TabBody.Children.Add(box);
        TabBody.Children.Add(res);

        TabBody.Children.Add(Heading("Sudo rights", "Groups that grant sudo and NOPASSWD entries."));
        var sr = new List<UIElement[]>();
        foreach (HostView v in views.Where(v => v.Probed))
            sr.Add([Cell(v.Host.Name, null, true), Cell(v.Deep.SudoGroups.Count == 0 ? "—" : string.Join(", ", v.Deep.SudoGroups)),
                Cell(v.Deep.NoPasswd.Count == 0 ? "None" : string.Join("; ", v.Deep.NoPasswd.Take(4)), v.Deep.NoPasswd.Count == 0 ? PageKit.Good : PageKit.Warn)]);
        if (sr.Count == 0) TabBody.Children.Add(Empty("Not read yet."));
        else { Table(["Host", "Sudo members", "NOPASSWD entries"], [130, 300, 0], sr, out UIElement st); TabBody.Children.Add(st); }
    }

    // ---- remote read for the IP lookup ----

    private async Task LookupAsync(HostCardViewModel h, string ip, TextBlock result)
    {
        string valid;
        try { valid = CrowdSecProbe.ValidateIpOrCidr(ip); }
        catch (ArgumentException) { result.Text = "Enter a valid IP address."; return; }
        result.Text = "Looking up…";
        string cmd = RemoteActionCommands.Elevate($"cscli decisions list -a -i {RemoteActionCommands.ShellQuote(valid)} -o json 2>&1", h.Config.ElevationMode);
        var r = await PageKit.Quiet(h, cmd, 30);
        string text = r.StdOut.Trim();
        int count = 0;
        var parts = new List<string>();
        try
        {
            using JsonDocument doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
                foreach (JsonElement alert in doc.RootElement.EnumerateArray())
                    if (alert.TryGetProperty("decisions", out JsonElement ds) && ds.ValueKind == JsonValueKind.Array)
                        foreach (JsonElement d in ds.EnumerateArray())
                        {
                            count++;
                            string origin = d.TryGetProperty("origin", out JsonElement o) ? o.GetString() ?? "" : "";
                            string sc = d.TryGetProperty("scenario", out JsonElement s) ? s.GetString() ?? "" : "";
                            parts.Add($"{(origin.Equals("CAPI", StringComparison.OrdinalIgnoreCase) || origin.StartsWith("lists", StringComparison.OrdinalIgnoreCase) ? "community" : "local")}: {ShortScenario(sc)}");
                        }
        }
        catch (JsonException)
        {
            result.Text = text.Length == 0 || text.Equals("null", StringComparison.Ordinal) ? $"{valid} is not blocked on {h.Name}." : "Could not read the result.";
            return;
        }

        result.Text = count == 0 ? $"{valid} is not blocked on {h.Name}." : $"{valid} is blocked ({string.Join("; ", parts.Distinct().Take(4))}).";
    }

    private async Task SearchLogsAsync(HostCardViewModel h, string ip)
    {
        string valid = CrowdSecProbe.ValidateIpOrCidr(ip);
        string script = RemoteActionCommands.Elevate($"journalctl -n 5000 --no-pager 2>/dev/null | grep -F -- {RemoteActionCommands.ShellQuote(valid)} | tail -n 60", h.Config.ElevationMode);
        var r = await PageKit.Quiet(h, script, 45);
        var box = new TextBox { IsReadOnly = true, AcceptsReturn = true, MinHeight = 200, MaxHeight = 360, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, TextWrapping = TextWrapping.NoWrap };
        box.Text = string.IsNullOrWhiteSpace(r.StdOut) ? "No log lines mention this IP in the recent journal." : r.StdOut;
        await DialogGate.ShowAsync(new ContentDialog { XamlRoot = XamlRoot, Title = $"Logs for {valid} on {h.Name}", Content = box, CloseButtonText = "Close" });
    }
}
