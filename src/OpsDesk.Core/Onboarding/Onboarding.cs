using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Databases;

namespace OpsDesk.Core.Onboarding;

/// <param name="Form">Id of an inline form the UI renders for this step (e.g. "alerts"); null for a text-only step.</param>
/// <param name="PageTag">Navigation tag of the page this step points at.</param>
public sealed record OnboardingStep(string Title, string Body, string? Form = null, string? PageTag = null, string? PageLabel = null);

public sealed record OnboardingTopic(
    string Id,
    string Title,
    string Summary,
    string Glyph,
    string[] DetectIds,
    IReadOnlyList<OnboardingStep> Steps,
    string? PrimaryPageTag = null,
    string[]? RequiresTopicIds = null)
{
    public string[] Prerequisites => RequiresTopicIds ?? [];
}

public enum OnboardingStatus { NotStarted, Done, Skipped }

/// <summary>What OpsDesk can already see about the user's setup; lets finished topics tick themselves off.</summary>
public sealed record OnboardingFacts(
    int HostCount,
    bool KeePassConfigured,
    int MonitorCount,
    bool AlertWebhookSet,
    int CertTargets,
    bool CloudflareTokenSet,
    bool KeePassUnlocked = false,
    int LocalSshKeyCount = 0,
    int SshAgentKeyCount = 0,
    int TunnelCount = 0,
    bool AiConfigured = false,
    int DnsProviderCount = 0,
    int TrackedDomainCount = 0);

public static class OnboardingCatalog
{
    public static readonly IReadOnlyList<OnboardingTopic> All =
    [
        new("hosts", "Hosts", "Add your servers: import from SSH config, scan the LAN, or enter one by hand.", "\uE839", [],
        [
            new("Find your servers", "Import hosts from ~/.ssh/config and known_hosts, or scan your local network for SSH (port 22/2222) and Proxmox (8006). Nothing is changed on any server.", PageTag: "discover", PageLabel: "Open Discover & Import"),
            new("Add or review a host", "On Overview use Add a host. Pick an SSH key (My Keys ▾), an SSH agent, a password or a KeePass entry. Use sudo/doas mode if the account is not root. The first connection pins the server's host key.", PageTag: "keepass", PageLabel: "Configure KeePass (optional)"),
            new("Check it connected", "Each host card should show live CPU, memory and disk. A red card shows the error; edit the host and test again.", PageTag: "dashboard", PageLabel: "Go to Overview")
        ], PrimaryPageTag: "dashboard"),
        new("keepass", "KeePass credentials", "Let OpsDesk read SSH, key-passphrase and sudo passwords from your KeePass database.", "\uE192", [],
        [
            new("Point OpsDesk at your database", "Needs keepassxc-cli (installed with KeePassXC). The master password is passed on stdin and cached 15 minutes in memory. Saving it is optional and DPAPI-protected.", Form: "keepass"),
            new("Unlock and test", "Open the KeePass page, unlock, and confirm your entries are listed. Hosts can then reference an entry for SSH passwords or key passphrases instead of storing a separate secret.", PageTag: "keepass", PageLabel: "Open KeePass")
        ], PrimaryPageTag: "keepass"),
        new("ai", "AI Ops Assistant", "Connect OpenAI, OpenCode, OpenRouter, Gemini, Open WebUI, Ollama, or Hermes SSH.", "\uE99A", [],
        [
            new("Choose an AI provider & API key", "Provide your own API key (encrypted via Windows DPAPI) or point to local Ollama / LM Studio / self-hosted Open WebUI.", Form: "ai"),
            new("Open AI Ops", "Ask AI to explain server telemetry, docker containers, logs, and safe shell commands.", PageTag: "ai", PageLabel: "Open AI Ops")
        ], PrimaryPageTag: "ai"),
        new("terminal", "SSH Terminal & Snippets", "Interactive xterm-256color PTY sessions, split panes, wt.exe handoff & reusable macros.", "\uE756", [],
        [
            new("Open an interactive terminal", "Requires at least one saved host. Run htop, btop, tmux or nano inside OpsDesk or click Open in wt.exe to launch Windows Terminal.", PageTag: "terminal", PageLabel: "Open Terminal"),
            new("Run parameterized snippets", "Save reusable command templates with {{host}}, {{service}} or {{container}} variables. Mutating snippets always ask for confirmation first.", PageTag: "terminal", PageLabel: "Open Terminal & Snippets")
        ], PrimaryPageTag: "terminal", RequiresTopicIds: ["hosts"]),
        new("tunnels", "SSH Tunnels (-L / -R)", "Persistent port forwarding with auto-reconnect and 1-click browser launch for 127.0.0.1 UIs.", "\uE8CE", ["docker", "proxmox", "nginx", "traefik"],
        [
            new("Forward private web UIs safely", "Requires a saved SSH host. Pair with Security advice that binds container ports to 127.0.0.1, then open them on demand with Quick Tunnel & Open.", PageTag: "tunnels", PageLabel: "Open Tunnels")
        ], PrimaryPageTag: "tunnels", RequiresTopicIds: ["hosts"]),
        new("docker", "Docker", "Containers, compose projects, images, volumes and update checks.", "\uE7B8", ["docker"],
        [
            new("Check Docker on a host", "Runs a read-only version check. If it says permission denied, add the SSH user to the docker group or set sudo mode on the host.", Form: "check:docker"),
            new("Open the Docker page", "See disk usage, live CPU/memory, image update detection and compose projects. Prune actions always show the exact script and ask first.", PageTag: "docker", PageLabel: "Open Docker")
        ], PrimaryPageTag: "docker", RequiresTopicIds: ["hosts"]),
        new("proxmox", "Proxmox", "VM and container inventory and recent tasks via pvesh over SSH.", "\uE7F4", ["proxmox"],
        [
            new("Check Proxmox on a host", "Runs pveversion on the host. Use the Proxmox node itself (root or a user allowed to run pvesh).", Form: "check:proxmox"),
            new("Open the Proxmox page", "Browse nodes, guests, storage and tasks. Power and snapshot actions show the exact command and ask first.", PageTag: "proxmox", PageLabel: "Open Proxmox")
        ], PrimaryPageTag: "proxmox", RequiresTopicIds: ["hosts"]),
        new("backups", "Backups (restic)", "See existing restic/borg timers and create a new scheduled restic backup.", "\uE8F1", ["restic", "borg", "kopia"],
        [
            new("Check backup tooling", "Looks for restic on the host. The New backup dialog can install it.", Form: "check:backups"),
            new("Review or create a backup", "Existing timers, run-now, logs and snapshots appear on the Backups page. New backup installs a script and a systemd timer under /etc/opsdesk-backup/ only after you review and confirm the script.", PageTag: "backups", PageLabel: "Open Backups"),
            new("Alert on stale backups", "A timer that has failed or has not run in 36 hours is flagged on the page. Set up a notification channel on the Alerts page.", PageTag: "alerts", PageLabel: "Open Alerts")
        ], PrimaryPageTag: "backups", RequiresTopicIds: ["hosts"]),
        new("databases", "Databases & caches", "Read-only health for PostgreSQL, MariaDB/MySQL, SQLite, Redis/Valkey and MongoDB.", "\uE968", ["postgres", "mariadb", "mysql", "redis", "valkey", "mongo", "sqlite"],
        [
            new("Check database tooling", "Looks for local clients and matching Docker/Podman containers. Missing clients are reported; nothing is installed or started.", Form: "check:databases"),
            new("Review health", "Open Databases, pick a host and inspect connections, replication, cache, storage, maintenance and bounded query activity. Unknown values stay unknown.", PageTag: "databases", PageLabel: "Open Databases"),
            new("Take a logical dump", "Dumps are guarded, write to /var/backups/opsdesk/databases with a private temporary file, verify the artifact, and never overwrite an existing dump.", PageTag: "databases", PageLabel: "Open Databases")
        ], PrimaryPageTag: "databases", RequiresTopicIds: ["hosts"]),
        new("certs", "Certificates & DNS", "Watch TLS certificate expiry; browse DNS read-only and audit domain posture.", "\uE774", ["nginx", "caddy", "apache", "traefik", "certbot", "haproxy", "unbound", "dnsmasq", "coredns", "technitium", "adguardhome", "pihole", "acme"],
        [
            new("Watch your domains", "Add the hostnames you serve over HTTPS. OpsDesk probes each and warns before expiry.", Form: "certs"),
            new("Read-only DNS inventory", "Optionally save a read-only token for Cloudflare, Route 53, Hetzner, Porkbun, deSEC, DigitalOcean or Bunny. Browse zones and records, export JSON/BIND, and add web hostnames to certificate and HTTP monitors. Never edit public DNS here.", Form: "cloudflare"),
            new("Audit posture & expiry", "Run a read-only audit for SPF, DMARC, DKIM, MTA-STS, TLS-RPT, CAA, DNSSEC presence, PTR, DNSBL and RDAP registration expiry. Domain expiry alerts feed AlertCenter.", PageTag: "certs", PageLabel: "Open Certificates & DNS")
        ], PrimaryPageTag: "certs"),
        new("monitors", "Monitors", "Uptime checks for sites and ports with history and alerts.", "\uE9D9", [],
        [
            new("Add your first monitor", "An HTTP check is the quickest start. More kinds (keyword, TCP, ping, certificate) are on the Monitors page.", Form: "monitor"),
            new("Review results", "Uptime, latency and the beat strip appear on the Monitors page. History is kept as long as your retention setting allows.", PageTag: "monitors", PageLabel: "Open Monitors")
        ], PrimaryPageTag: "monitors"),
        new("security", "Security scan", "Read-only audit of SSH, firewall, updates, fail2ban and exposed ports.", "\uE83D", ["ufw", "fail2ban"],
        [
            new("Check the host", "A quick read-only look at the firewall and fail2ban. Some details need root; set sudo mode on the host for the full scan.", Form: "check:security"),
            new("Run a scan", "Open the Security page, pick a host and scan. Fixes are offered as scripts you review before anything runs.", PageTag: "security", PageLabel: "Open Security")
        ], PrimaryPageTag: "security", RequiresTopicIds: ["hosts"]),
        new("alerts", "Alerts & notifications", "Toasts, tray and a webhook (ntfy, Slack, Discord) when something breaks.", "\uEA8F", [],
        [
            new("Choose how you get notified", "Windows toasts are on by default. Add a webhook URL for push notifications; for ntfy use your server and topic.", Form: "alerts"),
            new("Review the rules", "Default rules cover host offline, CPU, memory and disk. Tune thresholds, cooldown and quiet hours on the Alerts page.", PageTag: "alerts", PageLabel: "Open Alerts")
        ], PrimaryPageTag: "alerts"),
        new("retention", "Data retention", "Choose how long history stays on this PC (default 30 days).", "\uE81C", [],
        [
            new("How long to keep history", "Metrics, monitor results and the activity log are stored only on this PC. Pick how long each is kept; you can change this any time in Settings.", Form: "retention", PageTag: "settings", PageLabel: "Open Settings")
        ], PrimaryPageTag: "settings")
    ];

    public static OnboardingTopic? Find(string id) => All.FirstOrDefault(t => t.Id == id);
}

/// <summary>Read-only probe commands the wizard runs to verify a service on a host. LF line endings only.</summary>
public static class OnboardingChecks
{
    public static string? Command(string topicId) => topicId switch
    {
        "docker" => "docker version --format 'client {{.Client.Version}}, server {{.Server.Version}}' 2>&1",
        "proxmox" => "pveversion 2>&1",
        "backups" => "if command -v restic >/dev/null 2>&1; then restic version; else echo 'restic is not installed (the New backup dialog can install it)'; fi",
        "databases" => DatabaseDiscovery.Command(),
        "security" => "printf 'ufw: %s\\n' \"$(command -v ufw >/dev/null 2>&1 && echo installed || echo missing)\"; printf 'fail2ban: %s\\n' \"$(systemctl is-active fail2ban 2>/dev/null || echo inactive)\"",
        _ => null
    };
}

public sealed class OnboardingProgress
{
    /// <summary>Topic id → "Done" or "Skipped". A missing key means the topic is judged from <see cref="OnboardingFacts"/>.</summary>
    public Dictionary<string, string> Status { get; set; } = [];

    /// <summary>True once the setup guide has been opened automatically (first run); never reset.</summary>
    public bool WelcomeShown { get; set; }
}

public static class OnboardingEvaluator
{
    public static OnboardingStatus Evaluate(OnboardingTopic topic, OnboardingProgress progress, OnboardingFacts facts)
    {
        if (progress.Status.TryGetValue(topic.Id, out string? s) && Enum.TryParse(s, out OnboardingStatus explicitStatus) && explicitStatus != OnboardingStatus.NotStarted)
            return explicitStatus;

        bool auto = topic.Id switch
        {
            "hosts" => facts.HostCount > 0,
            "keepass" => facts.KeePassConfigured,
            "ai" => facts.AiConfigured,
            "monitors" => facts.MonitorCount > 0,
            "alerts" => facts.AlertWebhookSet,
            "certs" => facts.CertTargets > 0 || facts.CloudflareTokenSet || facts.DnsProviderCount > 0 || facts.TrackedDomainCount > 0,
            "tunnels" => facts.TunnelCount > 0,
            _ => false
        };
        return auto ? OnboardingStatus.Done : OnboardingStatus.NotStarted;
    }

    /// <summary>True when the topic is not finished and one of the detected service ids matches it.</summary>
    public static bool IsRecommended(OnboardingTopic topic, OnboardingStatus status, IEnumerable<string> detectedIds) =>
        status == OnboardingStatus.NotStarted && topic.DetectIds.Length > 0 && detectedIds.Any(id => topic.DetectIds.Contains(id));

    public static (int Finished, int Total) Count(OnboardingProgress progress, OnboardingFacts facts)
    {
        int finished = OnboardingCatalog.All.Count(t => Evaluate(t, progress, facts) != OnboardingStatus.NotStarted);
        return (finished, OnboardingCatalog.All.Count);
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(OnboardingProgress))]
internal sealed partial class OnboardingJsonContext : JsonSerializerContext;

public sealed class OnboardingStore
{
    private readonly string _path;

    public OnboardingProgress Progress { get; private set; }

    public event Action? Changed;

    public OnboardingStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("onboarding.json");
        Progress = Load();
    }

    private OnboardingProgress Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), OnboardingJsonContext.Default.OnboardingProgress) ?? new OnboardingProgress();
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new OnboardingProgress();
    }

    public void Set(string topicId, OnboardingStatus status)
    {
        if (status == OnboardingStatus.NotStarted) Progress.Status.Remove(topicId);
        else Progress.Status[topicId] = status.ToString();
        Save();
        Changed?.Invoke();
    }

    public void MarkWelcomeShown()
    {
        if (Progress.WelcomeShown) return;
        Progress.WelcomeShown = true;
        Save();
    }

    public void ResetAll()
    {
        Progress.Status.Clear();
        Save();
        Changed?.Invoke();
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Progress, OnboardingJsonContext.Default.OnboardingProgress));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
