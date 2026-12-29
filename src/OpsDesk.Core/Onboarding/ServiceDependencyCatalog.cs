namespace OpsDesk.Core.Onboarding;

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
    IReadOnlyList<ServicePrerequisite> Prerequisites);

/// <summary>
/// What a page needs before it is of use (hosts, KeePass, SSH keys, alert webhook).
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
        Reason: "Import zones, records and web hostnames; tokens are stored encrypted, and OpsDesk never changes a record.",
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
            ["dashboard"] = new("dashboard", [KeePassPrereq, SshKeysPrereq]),
            ["hosts"] = new("dashboard", [KeePassPrereq, SshKeysPrereq]),
            ["keepass"] = new("keepass", []),
            ["discover"] = new("discover", [KeePassPrereq]),
            ["terminal"] = new("terminal", [HostsRequired, KeePassPrereq]),
            ["tunnels"] = new("tunnels", [HostsRequired]),
            ["docker"] = new("docker", [HostsRequired]),
            ["k8s"] = new("k8s", [HostsRequired]),
            ["proxmox"] = new("proxmox", [HostsRequired]),
            ["backups"] = new("backups", [HostsRequired, AlertsWebhookPrereq]),
            ["databases"] = new("databases", [HostsRequired]),
            ["security"] = new("security", [HostsRequired]),
            ["files"] = new("files", [KeePassPrereq]),
            ["certs"] = new("certs", [DnsProviderPrereq, AlertsWebhookPrereq]),
            ["monitors"] = new("monitors", [AlertsWebhookPrereq]),
            ["alerts"] = new("alerts", []),
            ["fleet"] = new("fleet", [HostsRequired]),
            ["activity"] = new("activity", []),
            ["ai"] = new("ai", [AiConfiguredPrereq]),
            ["s3"] = new("s3", [])
        };

    public static ServiceReferenceProfile GetProfile(string pageTag) =>
        AllProfiles.TryGetValue(pageTag, out ServiceReferenceProfile? profile)
            ? profile
            : new ServiceReferenceProfile(pageTag, []);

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
