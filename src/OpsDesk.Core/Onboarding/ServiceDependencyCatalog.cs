namespace OpsDesk.Core.Onboarding;

public sealed record NavReference(
    string Label,
    string PageTag,
    string? TopicId = null,
    string? Description = null);

public sealed record ServicePrerequisite(
    string Id,
    string Title,
    string Reason,
    string TargetPageTag,
    string ActionLabel,
    string? TargetTopicId = null,
    bool Optional = false);

public sealed record PrerequisiteEvaluation(
    ServicePrerequisite Prerequisite,
    bool IsSatisfied,
    string StatusText);

public sealed record ServiceReferenceProfile(
    string PageTag,
    IReadOnlyList<ServicePrerequisite> Prerequisites,
    IReadOnlyList<NavReference> Related);

/// <summary>
/// Central map of preconditions (e.g. hosts, KeePass, SSH keys, alert webhook) and
/// contextual cross-page navigation links used across pages and dialogs.
/// </summary>
public static class ServiceDependencyGraph
{
    private static readonly ServicePrerequisite HostsRequired = new(
        Id: "hosts-required",
        Title: "At least one SSH host is required",
        Reason: "Connect a Linux server before running commands, tunnels, audits, or terminals.",
        TargetPageTag: "discover",
        ActionLabel: "Discover & Import →",
        TargetTopicId: "hosts",
        Optional: false);

    private static readonly ServicePrerequisite KeePassPrereq = new(
        Id: "keepass-configured",
        Title: "KeePass credential vault",
        Reason: "Needed if private key passphrases or SSH/sudo passwords are fetched from a .kdbx database.",
        TargetPageTag: "keepass",
        ActionLabel: "Open KeePass →",
        TargetTopicId: "keepass",
        Optional: true);

    private static readonly ServicePrerequisite SshKeysPrereq = new(
        Id: "ssh-keys-available",
        Title: "SSH keys or Windows OpenSSH Agent",
        Reason: "Passwordless Ed25519 keys or ssh-agent (1Password / Bitwarden / KeeAgent) streamline host logins.",
        TargetPageTag: "discover",
        ActionLabel: "Generate / Import Key →",
        TargetTopicId: "hosts",
        Optional: true);

    private static readonly ServicePrerequisite AlertsWebhookPrereq = new(
        Id: "alerts-configured",
        Title: "Push alert webhook (optional)",
        Reason: "Receive remote push alerts when backups go stale, monitors drop, or certificates approach expiry.",
        TargetPageTag: "alerts",
        ActionLabel: "Configure Alerts →",
        TargetTopicId: "alerts",
        Optional: true);

    private static readonly ServicePrerequisite DnsProviderPrereq = new(
        Id: "dns-provider",
        Title: "Read-only DNS provider (optional)",
        Reason: "Import zones, records and web hostnames; tokens are DPAPI-protected and mutations stay in Terraform.",
        TargetPageTag: "certs",
        ActionLabel: "Set up DNS inventory →",
        TargetTopicId: "certs",
        Optional: true);

    private static readonly ServicePrerequisite AiConfiguredPrereq = new(
        Id: "ai-configured",
        Title: "AI provider & API key (optional)",
        Reason: "Configure OpenAI, OpenRouter, OpenCode, Gemini, Open WebUI, local Ollama, or Hermes SSH.",
        TargetPageTag: "ai",
        ActionLabel: "Set up AI Ops →",
        TargetTopicId: "ai",
        Optional: true);

    public static IReadOnlyDictionary<string, ServiceReferenceProfile> AllProfiles { get; } =
        new Dictionary<string, ServiceReferenceProfile>(StringComparer.OrdinalIgnoreCase)
        {
            ["dashboard"] = new("dashboard", [KeePassPrereq, SshKeysPrereq],
            [
                new("Discover & Import", "discover", "hosts"),
                new("KeePass", "keepass", "keepass"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels", "tunnels", "tunnels"),
                new("Setup guide", "setup")
            ]),
            ["hosts"] = new("dashboard", [KeePassPrereq, SshKeysPrereq],
            [
                new("Discover & Import", "discover", "hosts"),
                new("KeePass", "keepass", "keepass"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels", "tunnels", "tunnels")
            ]),
            ["keepass"] = new("keepass", [],
            [
                new("Overview (Hosts)", "dashboard", "hosts"),
                new("Discover & Import", "discover", "hosts"),
                new("Files (SFTP / FTP)", "files"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Setup: KeePass", "setup", "keepass")
            ]),
            ["discover"] = new("discover", [KeePassPrereq],
            [
                new("Overview", "dashboard", "hosts"),
                new("KeePass", "keepass", "keepass"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels", "tunnels", "tunnels")
            ]),
            ["terminal"] = new("terminal", [HostsRequired, KeePassPrereq],
            [
                new("SSH Tunnels", "tunnels", "tunnels"),
                new("Files (SFTP / FTP)", "files"),
                new("KeePass", "keepass", "keepass"),
                new("Security", "security", "security"),
                new("Setup: Terminal", "setup", "terminal")
            ]),
            ["tunnels"] = new("tunnels", [HostsRequired],
            [
                new("SSH Terminal", "terminal", "terminal"),
                new("Security (127.0.0.1 advice)", "security", "security"),
                new("Docker", "docker", "docker"),
                new("Proxmox (:8006)", "proxmox", "proxmox"),
                new("Setup: Tunnels", "setup", "tunnels")
            ]),
            ["docker"] = new("docker", [HostsRequired],
            [
                new("SSH Tunnels", "tunnels", "tunnels"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Security", "security", "security"),
                new("Backups", "backups", "backups"),
                new("Databases", "databases", "databases"),
                new("Setup: Docker", "setup", "docker")
            ]),
            ["mail"] = new("mail", [HostsRequired],
            [
                new("Certificates & DNS", "certs", "certs"),
                new("Security", "security", "security"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Setup: Docker", "setup", "docker")
            ]),
            ["k8s"] = new("k8s", [HostsRequired],
            [
                new("Docker", "docker", "docker"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels", "tunnels", "tunnels"),
                new("Backups", "backups", "backups"),
                new("Certificates & DNS", "certs", "certs"),
                new("Monitors", "monitors", "monitors"),
                new("Setup: Docker", "setup", "docker")
            ]),
            ["proxmox"] = new("proxmox", [HostsRequired],
            [
                new("SSH Tunnels (:8006)", "tunnels", "tunnels"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Backups", "backups", "backups"),
                new("Setup: Proxmox", "setup", "proxmox")
            ]),
            ["backups"] = new("backups", [HostsRequired, AlertsWebhookPrereq],
            [
                new("Alerts", "alerts", "alerts"),
                new("Databases (dump hooks)", "databases", "databases"),
                new("S3 Storage", "s3"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Setup: Backups", "setup", "backups")
            ]),
            ["databases"] = new("databases", [HostsRequired],
            [
                new("Backups (logical dumps)", "backups", "backups"),
                new("Docker", "docker", "docker"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Setup: Databases", "setup", "databases")
            ]),
            ["security"] = new("security", [HostsRequired],
            [
                new("Overview", "dashboard", "hosts"),
                new("AI Ops", "ai", "ai"),
                new("Files", "files"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels", "tunnels", "tunnels"),
                new("Alerts", "alerts", "alerts"),
                new("Certificates", "certs", "certs"),
                new("Setup: Security", "setup", "security")
            ]),
            ["files"] = new("files", [KeePassPrereq],
            [
                new("Overview (Hosts)", "dashboard", "hosts"),
                new("KeePass", "keepass", "keepass"),
                new("SSH Terminal", "terminal", "terminal"),
                new("S3 Storage", "s3")
            ]),
            ["certs"] = new("certs", [DnsProviderPrereq, AlertsWebhookPrereq],
            [
                new("Monitors", "monitors", "monitors"),
                new("Alerts", "alerts", "alerts"),
                new("Security", "security", "security"),
                new("Email auth", "mail"),
                new("Backups", "backups", "backups"),
                new("Databases", "databases", "databases"),
                new("Setup: Certificates", "setup", "certs")
            ]),
            ["monitors"] = new("monitors", [AlertsWebhookPrereq],
            [
                new("Alerts", "alerts", "alerts"),
                new("Certificates", "certs", "certs"),
                new("Setup: Monitors", "setup", "monitors")
            ]),
            ["alerts"] = new("alerts", [],
            [
                new("Monitors", "monitors", "monitors"),
                new("Backups", "backups", "backups"),
                new("Certificates", "certs", "certs"),
                new("Setup: Alerts", "setup", "alerts")
            ]),
            ["fleet"] = new("fleet", [HostsRequired],
            [
                new("Overview", "dashboard", "hosts"),
                new("SSH Terminal", "terminal", "terminal"),
                new("Backups", "backups", "backups"),
                new("Activity", "activity")
            ]),
            ["activity"] = new("activity", [],
            [
                new("Alerts", "alerts", "alerts"),
                new("Monitors", "monitors", "monitors"),
                new("Fleet", "dashboard", "hosts")
            ]),
            ["ai"] = new("ai", [AiConfiguredPrereq],
            [
                new("Overview", "dashboard", "hosts"),
                new("SSH Terminal", "terminal", "terminal"),
                new("SSH Tunnels (for 127.0.0.1 Open WebUI/Ollama)", "tunnels", "tunnels"),
                new("Security", "security", "security"),
                new("Setup: AI Ops", "setup", "ai")
            ]),
            ["s3"] = new("s3", [],
            [
                new("Backups", "backups", "backups"),
                new("Files (SFTP / FTP)", "files"),
                new("Overview", "dashboard", "hosts")
            ])
        };

    public static ServiceReferenceProfile GetProfile(string pageTag) =>
        AllProfiles.TryGetValue(pageTag, out ServiceReferenceProfile? profile)
            ? profile
            : new ServiceReferenceProfile(pageTag, [], []);

    public static IReadOnlyList<PrerequisiteEvaluation> Evaluate(string pageTag, OnboardingFacts facts)
    {
        ServiceReferenceProfile profile = GetProfile(pageTag);
        if (profile.Prerequisites.Count == 0) return [];

        var list = new List<PrerequisiteEvaluation>(profile.Prerequisites.Count);
        foreach (ServicePrerequisite p in profile.Prerequisites)
        {
            (bool ok, string status) = p.Id switch
            {
                "hosts-required" => (facts.HostCount > 0, facts.HostCount > 0 ? $"{facts.HostCount} host(s) saved" : "No hosts yet"),
                "keepass-configured" => (facts.KeePassConfigured,
                    !facts.KeePassConfigured ? "Not configured"
                    : facts.KeePassUnlocked ? "Configured & unlocked"
                    : "Configured (locked)"),
                "ssh-keys-available" => (facts.LocalSshKeyCount > 0 || facts.SshAgentKeyCount > 0,
                    facts.LocalSshKeyCount > 0 || facts.SshAgentKeyCount > 0
                        ? $"{facts.LocalSshKeyCount} key(s) in ~/.ssh · {facts.SshAgentKeyCount} agent key(s)"
                        : "No keys in ~/.ssh or ssh-agent"),
                "alerts-configured" => (facts.AlertWebhookSet, facts.AlertWebhookSet ? "Webhook configured" : "No webhook URL set"),
                "cloudflare-token" or "dns-provider" => (facts.DnsProviderCount > 0 || facts.CloudflareTokenSet,
                    facts.DnsProviderCount > 0 ? $"{facts.DnsProviderCount} provider(s) saved"
                    : facts.CloudflareTokenSet ? "Legacy Cloudflare token saved" : "No provider saved"),
                "ai-configured" => (facts.AiConfigured, facts.AiConfigured ? "AI backend ready" : "Not configured yet"),
                _ => (true, "Ready")
            };
            list.Add(new PrerequisiteEvaluation(p, ok, status));
        }

        return list;
    }

    public static IReadOnlyList<PrerequisiteEvaluation> MissingRequired(string pageTag, OnboardingFacts facts) =>
        Evaluate(pageTag, facts)
            .Where(e => !e.Prerequisite.Optional && !e.IsSatisfied)
            .ToArray();
}
