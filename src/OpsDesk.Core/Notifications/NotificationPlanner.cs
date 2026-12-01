namespace OpsDesk.Core.Notifications;

/// <summary>One thing that needs attention, as the notification layer sees it. <see cref="Id"/> is stable across checks.</summary>
public sealed record NoticeIssue(
    string Id,
    NoticeKind Kind,
    NoticeSeverity Severity,
    string Group,
    string Subject,
    string Reason,
    NoticeTarget Target,
    DateTimeOffset DetectedAt,
    string? Environment = null,
    bool Sensitive = false,
    Guid? HostId = null,
    string? Title = null,
    string? RecoveredBody = null,
    string? Diagnosis = null,
    bool NotifyAllowed = true);

public sealed record ToastButton(string Label, IReadOnlyDictionary<string, string> Arguments);

public sealed record ToastProgress(string Title, string Status, double? Value, string ValueLabel);

/// <summary>Everything a platform needs to render one notification.</summary>
public sealed record ToastSpec(
    string Tag,
    string Group,
    NoticeKind Kind,
    NoticeSeverity Severity,
    string Title,
    string Body,
    string? Attribution,
    IReadOnlyList<ToastButton> Buttons,
    IReadOnlyDictionary<string, string> ClickArguments,
    bool Urgent = false,
    bool Silent = false,
    bool SuppressPopup = false,
    ToastProgress? Progress = null,
    TimeSpan? ExpiresAfter = null);

public abstract record NotificationCommand;
public sealed record ShowToast(ToastSpec Toast) : NotificationCommand;
public sealed record UpdateProgress(string Tag, string Group, ToastProgress Progress) : NotificationCommand;
public sealed record RemoveToast(string Tag, string Group) : NotificationCommand;

/// <summary>Per-evaluation facts from the platform: lock state, network, quiet hours and which hosts are muted.</summary>
public sealed record PlannerContext(bool Locked = false, bool NetworkDown = false, bool QuietHours = false, Func<NoticeIssue, bool>? Muted = null);

/// <summary>Platform-neutral notification sink. Windows uses app notifications; Linux uses org.freedesktop.Notifications.</summary>
public interface INotificationService
{
    bool IsAvailable { get; }

    /// <summary>Null when notifications work; otherwise a short reason ("turned off for OpsDesk in Windows settings").</summary>
    string? BlockedReason { get; }

    bool SupportsUrgent { get; }
    void Execute(NotificationCommand command);
    void SetBadge(int count);
}

/// <summary>
/// Turns the stream of attention issues into notification commands: flap protection, cooldown, storm collapse,
/// recovery removal, in-place replacement, network-loss suppression and lock-screen redaction. Pure and clock-driven, so it is unit-tested.
/// </summary>
public sealed class NotificationPlanner
{
    public const int StormThreshold = 3;
    public static readonly TimeSpan StormWindow = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan StormHold = TimeSpan.FromSeconds(10);
    public const string StormIssueId = "storm";
    public const string NetworkIssueId = "network-lost";

    private sealed class Tracked
    {
        public required NoticeIssue Issue;
        public int Seen;
        public bool Toasted;
        public bool InStorm;
        public bool Redacted;
        public bool Acknowledged;
        public NoticeSeverity ToastedSeverity;
    }

    private readonly Dictionary<string, Tracked> _tracked = [];
    private readonly Dictionary<string, (DateTimeOffset At, NoticeSeverity Severity)> _lastToast = [];
    private readonly Dictionary<string, DateTimeOffset> _snoozedUntil = [];
    private readonly HashSet<string> _remembered = [];
    private readonly List<(string Id, DateTimeOffset At)> _recentToasts = [];
    private readonly List<string> _pending = [];
    private DateTimeOffset? _pendingSince;
    private DateTimeOffset? _stormSince;
    private bool _networkToasted;
    private readonly Dictionary<string, ToastProgress> _jobs = [];
    private DateTimeOffset? _catchUpUntil;

    /// <summary>
    /// After a monitoring gap (app closed, PC asleep): for the next minute, monitors found down are summarised in ONE catch-up toast
    /// instead of replaying an alert per monitor.
    /// </summary>
    public void BeginCatchUp(DateTimeOffset now) => _catchUpUntil = now + TimeSpan.FromMinutes(1);

    public Func<NotificationSettings> Settings { get; }

    public NotificationPlanner(Func<NotificationSettings> settings) => Settings = settings;

    /// <summary>Ids of remembered kinds already notified (persisted so a restart does not repeat them).</summary>
    public IReadOnlyCollection<string> RememberedIds => _remembered;

    public void Seed(IEnumerable<string> rememberedIds)
    {
        foreach (string id in rememberedIds) _remembered.Add(id);
    }

    public void Acknowledge(string issueId)
    {
        if (_tracked.TryGetValue(issueId, out Tracked? t)) t.Acknowledged = true;
    }

    public void Snooze(string issueId, DateTimeOffset until) => _snoozedUntil[issueId] = until;

    /// <summary>Drops issues whose subject no longer exists (e.g. a removed host): their toasts go, with no "Recovered" notice.</summary>
    public IReadOnlyList<NotificationCommand> Forget(Func<NoticeIssue, bool> match)
    {
        var commands = new List<NotificationCommand>();
        foreach (Tracked t in _tracked.Values.Where(t => match(t.Issue)).ToList())
        {
            _tracked.Remove(t.Issue.Id);
            _pending.Remove(t.Issue.Id);
            if (t.Toasted && !t.InStorm) commands.Add(new RemoveToast(NotificationCatalogue.TagFor(t.Issue.Id), t.Issue.Group));
        }
        return commands;
    }

    public IReadOnlyList<NotificationCommand> Evaluate(IReadOnlyCollection<NoticeIssue> current, PlannerContext ctx, DateTimeOffset now)
    {
        NotificationSettings s = Settings();
        var commands = new List<NotificationCommand>();
        var byId = new Dictionary<string, NoticeIssue>();
        foreach (NoticeIssue i in current) byId.TryAdd(i.Id, i);
        _recentToasts.RemoveAll(r => now - r.At > StormWindow);
        foreach (string id in _snoozedUntil.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToList()) _snoozedUntil.Remove(id);

        // 1. Resolved issues: remove their toast, post one "Recovered".
        var recovered = new List<NoticeIssue>();
        bool stormMemberResolved = false;
        foreach (Tracked t in _tracked.Values.Where(t => !byId.ContainsKey(t.Issue.Id)).ToList())
        {
            stormMemberResolved |= t.InStorm;
            _tracked.Remove(t.Issue.Id);
            _pending.Remove(t.Issue.Id);
            if (t.Toasted && !t.InStorm) commands.Add(new RemoveToast(NotificationCatalogue.TagFor(t.Issue.Id), t.Issue.Group));
            if (t.Toasted) recovered.Add(t.Issue);
        }
        if (_pending.Count == 0) _pendingSince = null;

        // 2. Network loss: one notice instead of a toast per unreachable host.
        if (ctx.NetworkDown && !_networkToasted && s.Enabled)
        {
            _networkToasted = true;
            commands.Add(new ShowToast(Toast(s, ctx, NetworkIssueId, NoticeKind.NetworkLost, NoticeSeverity.Warning, "opsdesk",
                "Warning: OpsDesk lost network connectivity",
                $"Host and monitor checks are paused until this PC is back online · {NotificationCatalogue.Ago(TimeSpan.Zero)}",
                null, NoticeTarget.Page("fleet"), silentOverride: false)));
        }
        else if (!ctx.NetworkDown && _networkToasted)
        {
            _networkToasted = false;
            commands.Add(new RemoveToast(NotificationCatalogue.TagFor(NetworkIssueId), "opsdesk"));
        }

        // 3. Current issues.
        var ready = new List<Tracked>();
        foreach (NoticeIssue issue in byId.Values)
        {
            if (!_tracked.TryGetValue(issue.Id, out Tracked? t))
                _tracked[issue.Id] = t = new Tracked { Issue = issue };
            t.Seen++;
            t.Issue = issue;

            CatalogueEntry entry = NotificationCatalogue.For(issue.Kind);
            if (!s.Enabled || !s.IsOn(issue.Kind) || t.Acknowledged || !issue.NotifyAllowed) continue;
            if (ctx.Muted?.Invoke(issue) == true || _snoozedUntil.ContainsKey(issue.Id)) continue;
            if (ctx.NetworkDown && issue.Kind is NoticeKind.HostUnreachable or NoticeKind.MonitorDown) continue;
            if (entry.FlapProtected && t.Seen < Math.Max(1, s.FlapChecks)) continue;

            if (t.Toasted)
            {
                if (issue.Severity > t.ToastedSeverity && !t.InStorm)
                {
                    // Worse than before: replace in place, with sound.
                    commands.Add(new ShowToast(IssueToast(s, ctx, issue, now, silent: false, out bool red)));
                    t.ToastedSeverity = issue.Severity;
                    t.Redacted = red;
                    Remember(issue, now);
                }
                else if (t.Redacted && !ctx.Locked && !t.InStorm)
                {
                    // Unlocked again: swap the redacted text for the full one, silently.
                    commands.Add(new ShowToast(IssueToast(s, ctx, issue, now, silent: true, out bool red)));
                    t.Redacted = red;
                }
                continue;
            }

            if (entry.Remembered && _remembered.Contains(issue.Id)) { t.Toasted = true; t.ToastedSeverity = issue.Severity; continue; }
            if (_lastToast.TryGetValue(issue.Id, out var last) && now - last.At < TimeSpan.FromMinutes(Math.Max(0, s.CooldownMinutes)) && issue.Severity <= last.Severity)
                continue;
            ready.Add(t);
        }

        if (_catchUpUntil is { } cu)
        {
            if (now >= cu) _catchUpUntil = null;
            List<Tracked> down = ready.Where(t => NotificationCatalogue.For(t.Issue.Kind).IsMonitor).ToList();
            if (down.Count > 0)
            {
                foreach (Tracked t in down) { t.Toasted = true; t.InStorm = true; t.ToastedSeverity = t.Issue.Severity; Remember(t.Issue, now); ready.Remove(t); }
                if (s.IsOn(NoticeKind.CatchUp))
                {
                    var all = _tracked.Values.Where(t => t.InStorm && NotificationCatalogue.For(t.Issue.Kind).IsMonitor).Select(t => t.Issue).ToList();
                    string names = string.Join(", ", all.Take(3).Select(m => Clean(m.Subject, 24))) + (all.Count > 3 ? $" and {all.Count - 3} more" : "");
                    commands.Add(new ShowToast(Toast(s, ctx, "catchup", NoticeKind.CatchUp, all.Max(m => m.Severity), "opsdesk",
                        $"{NotificationCatalogue.SeverityWord(all.Max(m => m.Severity))}: {all.Count} monitor{(all.Count == 1 ? " is" : "s are")} not healthy",
                        $"Found after monitoring was paused: {names}", null, NoticeTarget.Page("monitors"), silentOverride: false)));
                }
            }
        }

        foreach (Tracked t in ready.Where(t => !_pending.Contains(t.Issue.Id)))
        {
            _pending.Add(t.Issue.Id);
            _pendingSince ??= now;
        }

        // 4. Storm collapse: hold new toasts briefly, then send them one by one or as a single summary.
        bool stormActive = _stormSince is { } since && now - since < StormWindow;
        if (!stormActive && _stormSince is not null && !_tracked.Values.Any(t => t.InStorm))
            _stormSince = null;

        if (_pending.Count > 0 && (stormActive || now - _pendingSince!.Value >= StormHold))
        {
            // Acknowledged or snoozed while waiting in the hold: drop them.
            List<Tracked> batch = _pending.Select(id => _tracked.GetValueOrDefault(id)).OfType<Tracked>()
                .Where(t => !t.Acknowledged && !_snoozedUntil.ContainsKey(t.Issue.Id)).ToList();
            _pending.Clear();
            _pendingSince = null;
            int recent = _recentToasts.Count;
            if (stormActive || batch.Count + recent > StormThreshold)
            {
                if (!stormActive)
                {
                    _stormSince = now;
                    // Fold the individual toasts of the last minute into the summary.
                    foreach ((string id, _) in _recentToasts)
                        if (_tracked.TryGetValue(id, out Tracked? r) && r.Toasted && !r.InStorm)
                        {
                            r.InStorm = true;
                            commands.Add(new RemoveToast(NotificationCatalogue.TagFor(id), r.Issue.Group));
                        }
                }
                foreach (Tracked t in batch)
                {
                    t.Toasted = true;
                    t.InStorm = true;
                    t.ToastedSeverity = t.Issue.Severity;
                    Remember(t.Issue, now);
                }
                commands.Add(new ShowToast(StormToast(s, ctx, now, silent: stormActive)));
            }
            else
            {
                foreach (Tracked t in batch)
                {
                    commands.Add(new ShowToast(IssueToast(s, ctx, t.Issue, now, silent: false, out bool red)));
                    t.Toasted = true;
                    t.Redacted = red;
                    t.ToastedSeverity = t.Issue.Severity;
                    _recentToasts.Add((t.Issue.Id, now));
                    Remember(t.Issue, now);
                }
            }
        }
        else if (stormMemberResolved && _tracked.Values.Any(t => t.InStorm))
        {
            // Storm shrinking: keep the summary accurate, silently.
            commands.Add(new ShowToast(StormToast(s, ctx, now, silent: true)));
        }

        // Storm fully resolved: remove the summary.
        if (stormMemberResolved && !_tracked.Values.Any(t => t.InStorm))
        {
            commands.Add(new RemoveToast(NotificationCatalogue.TagFor(StormIssueId), "opsdesk"));
            _stormSince = null;
        }

        // 5. Recovered notices (one per resolved toasted issue, or one for many).
        recovered.RemoveAll(r => NotificationCatalogue.For(r.Kind).IsMonitor ? !s.IsOn(NoticeKind.MonitorRecovered) : !s.IsOn(NoticeKind.Recovered));
        if (recovered.Count > 0 && s.Enabled)
        {
            string title = recovered.Count == 1 ? $"Recovered: {Clean(recovered[0].Subject, 60)}" : $"Recovered: {recovered.Count} problems";
            string body = recovered.Count == 1
                ? recovered[0].RecoveredBody is { } rb ? Clean(rb, 120) : $"{Clean(recovered[0].Reason, 80)} is resolved · {NotificationCatalogue.Ago(TimeSpan.Zero)}"
                : string.Join(", ", recovered.Take(3).Select(r => Clean(r.Subject, 30))) + (recovered.Count > 3 ? $" and {recovered.Count - 3} more" : "");
            bool redact = ctx.Locked && s.HideDetailsWhenLocked && recovered.Any(r => r.Sensitive);
            if (redact) { title = "Recovered: a Production host"; body = "Unlock to see details"; }
            NoticeIssue first = recovered[0];
            commands.Add(new ShowToast(new ToastSpec(
                NotificationCatalogue.TagFor("recovered:" + (recovered.Count == 1 ? first.Id : now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture))),
                recovered.Count == 1 ? first.Group : "opsdesk",
                NoticeKind.Recovered, NoticeSeverity.Info, title, body, recovered.Count == 1 ? first.Environment : null, [],
                ToastArgs.Build(NoticeAction.Open, recovered.Count == 1 ? first.Target : NoticeTarget.Page("fleet")),
                Silent: !s.SoundFor(NoticeSeverity.Info), SuppressPopup: ctx.QuietHours, ExpiresAfter: TimeSpan.FromHours(12))));
        }

        return commands;
    }

    /// <summary>Count of active Critical and Warning issues that are not muted: the taskbar badge.</summary>
    public static int BadgeCount(IEnumerable<NoticeIssue> current, PlannerContext ctx) =>
        current.Count(i => i.Severity >= NoticeSeverity.Warning && ctx.Muted?.Invoke(i) != true);

    // ---- Jobs (not issues: they come from the job store and update in place) ----

    public IReadOnlyList<NotificationCommand> JobProgress(string jobId, string title, int done, int total, string status, PlannerContext ctx)
    {
        NotificationSettings s = Settings();
        if (!s.Enabled || !s.IsOn(NoticeKind.JobProgress)) return [];
        string tag = NotificationCatalogue.TagFor("job:" + jobId);
        var progress = new ToastProgress(Clean(title, 60), Clean(status, 80), total > 0 ? Math.Clamp(done / (double)total, 0, 1) : null, total > 0 ? $"{done} of {total}" : "");
        if (_jobs.ContainsKey(jobId))
        {
            _jobs[jobId] = progress;
            return [new UpdateProgress(tag, "jobs", progress)];
        }
        _jobs[jobId] = progress;
        return [new ShowToast(new ToastSpec(tag, "jobs", NoticeKind.JobProgress, NoticeSeverity.Info, Clean(title, 60), progress.Status, null, [],
            ToastArgs.Build(NoticeAction.Open, NoticeTarget.Page("jobs")), Silent: true, SuppressPopup: ctx.QuietHours, Progress: progress))];
    }

    public IReadOnlyList<NotificationCommand> JobFinished(string jobId, string title, int failed, int total, PlannerContext ctx)
    {
        NotificationSettings s = Settings();
        var commands = new List<NotificationCommand>();
        string tag = NotificationCatalogue.TagFor("job:" + jobId);
        if (_jobs.Remove(jobId)) commands.Add(new RemoveToast(tag, "jobs"));
        NoticeKind kind = failed > 0 ? NoticeKind.JobFailed : NoticeKind.JobCompleted;
        if (!s.Enabled || !s.IsOn(kind)) return commands;
        NoticeSeverity sev = failed > 0 ? NoticeSeverity.Warning : NoticeSeverity.Info;
        string head = failed > 0 ? (failed == total ? "Job failed" : "Job partly failed") : "Job completed";
        string body = failed > 0 ? $"{failed} of {total} hosts failed · {NotificationCatalogue.Ago(TimeSpan.Zero)}" : $"{total} of {total} hosts succeeded";
        IReadOnlyDictionary<string, string> open = ToastArgs.Build(NoticeAction.Open, NoticeTarget.Page("jobs"));
        var buttons = NotificationCatalogue.For(kind).Buttons.Select(b => new ToastButton(b.Label, open)).ToList();
        commands.Add(new ShowToast(new ToastSpec(NotificationCatalogue.TagFor("jobdone:" + jobId), "jobs", kind, sev,
            $"{head}: {Clean(title, 60)}", body, null, buttons, open, Silent: !s.SoundFor(sev), SuppressPopup: ctx.QuietHours)));
        return commands;
    }

    /// <summary>Renders one issue exactly as it would be sent, bypassing timing rules (Settings test button, debug demo).</summary>
    public ToastSpec Preview(NoticeIssue issue, PlannerContext ctx, DateTimeOffset now) =>
        IssueToast(Settings(), ctx, issue, now, silent: false, out _);

    /// <summary>Renders the storm summary for the given issues, bypassing timing rules (debug demo).</summary>
    public static ToastSpec PreviewStorm(NotificationSettings settings, IReadOnlyCollection<NoticeIssue> issues, PlannerContext ctx, DateTimeOffset now)
    {
        var p = new NotificationPlanner(() => settings);
        foreach (NoticeIssue i in issues) p._tracked[i.Id] = new Tracked { Issue = i, InStorm = true, Toasted = true };
        return p.StormToast(settings, ctx, now, silent: false);
    }

    // ---- Content ----

    private void Remember(NoticeIssue issue, DateTimeOffset now)
    {
        _lastToast[issue.Id] = (now, issue.Severity);
        if (NotificationCatalogue.For(issue.Kind).Remembered) _remembered.Add(issue.Id);
    }

    private static string Clean(string text, int max) => ToastText.Clean(text, max);

    private ToastSpec IssueToast(NotificationSettings s, PlannerContext ctx, NoticeIssue issue, DateTimeOffset now, bool silent, out bool redacted)
    {
        redacted = ctx.Locked && s.HideDetailsWhenLocked && issue.Sensitive;
        string sev = NotificationCatalogue.SeverityWord(issue.Severity);
        bool monitor = NotificationCatalogue.For(issue.Kind).IsMonitor;
        string title = redacted ? $"{sev}: a {issue.Environment ?? "Production"} {(monitor ? "monitor" : "host")}"
            : issue.Title is { } custom ? Clean(custom, 80) : $"{sev}: {Clean(issue.Subject, 60)}";
        string body = redacted ? $"Unlock to see details · {NotificationCatalogue.Ago(now - issue.DetectedAt)}"
            : monitor ? Clean(issue.Reason, 160)
            : $"{Clean(issue.Reason, 140)} · detected {NotificationCatalogue.Ago(now - issue.DetectedAt)}";
        return Toast(s, ctx, issue.Id, issue.Kind, issue.Severity, issue.Group, title, body, issue.Environment, issue.Target, silent);
    }

    private ToastSpec Toast(NotificationSettings s, PlannerContext ctx, string id, NoticeKind kind, NoticeSeverity severity, string group,
        string title, string body, string? attribution, NoticeTarget target, bool silentOverride)
    {
        CatalogueEntry entry = NotificationCatalogue.For(kind);
        var buttons = entry.Buttons.Select(b => new ToastButton(b.Label, ToastArgs.Build(b.Action, target, b.SnoozeFor))).ToList();
        bool urgent = severity == NoticeSeverity.Critical && s.CriticalBreakthrough;
        return new ToastSpec(NotificationCatalogue.TagFor(id), group, kind, severity, title, body, attribution, buttons,
            ToastArgs.Build(NoticeAction.Open, target), urgent,
            Silent: silentOverride || !s.SoundFor(severity) || (ctx.QuietHours && !urgent),
            SuppressPopup: ctx.QuietHours && !urgent);
    }

    private ToastSpec StormToast(NotificationSettings s, PlannerContext ctx, DateTimeOffset now, bool silent)
    {
        List<NoticeIssue> members = _tracked.Values.Where(t => t.InStorm).Select(t => t.Issue).ToList();
        NoticeSeverity worst = members.Count == 0 ? NoticeSeverity.Warning : members.Max(m => m.Severity);
        bool allHosts = members.Count > 0 && members.All(m => m.Kind is NoticeKind.HostUnreachable or NoticeKind.HostAuthFailed);
        bool allMonitors = members.Count > 0 && members.All(m => NotificationCatalogue.For(m.Kind).IsMonitor);
        bool mostlyNetwork = allMonitors && members.Count(m => m.Diagnosis == "Network, DNS or proxy issue") * 2 > members.Count;
        string sev = NotificationCatalogue.SeverityWord(worst);
        string title = allHosts ? $"{sev}: {members.Count} hosts unreachable" : allMonitors ? $"{sev}: {members.Count} monitors failing" : $"{sev}: {members.Count} problems at once";
        bool redact = ctx.Locked && s.HideDetailsWhenLocked && members.Any(m => m.Sensitive);
        string names = string.Join(", ", members.Take(3).Select(m => Clean(m.Subject, 24))) + (members.Count > 3 ? $" and {members.Count - 3} more" : "");
        string body = redact ? "Unlock to see details"
            : allHosts ? $"{names}. Possibly a network issue near this PC"
            : mostlyNetwork ? $"{names}. Likely this PC's connection"
            : names;
        string envs = string.Join(", ", members.Select(m => m.Environment).Where(e => !string.IsNullOrEmpty(e)).Distinct().Take(3));
        return Toast(s, ctx, StormIssueId, NoticeKind.StormSummary, worst, "opsdesk", title, body,
            envs.Length == 0 ? null : envs, NoticeTarget.Page("fleet"), silent);
    }
}
