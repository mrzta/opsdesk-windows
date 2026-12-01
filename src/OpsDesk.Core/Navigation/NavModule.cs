namespace OpsDesk.Core.Navigation;

public enum NavSection
{
    Watch,
    Workloads,
    SecurityNetwork,
    Connect,
    Footer
}

/// <summary>One sidebar entry. <see cref="DetectionKeys"/> are ServiceDetector ids (or <see cref="NavModuleCatalog.SshKey"/>) that make an optional module appear.</summary>
public sealed record NavModule(
    string Id,
    string Title,
    string Glyph,
    string Tag,
    NavSection Section,
    string? Group,
    bool IsCore,
    IReadOnlyList<string> DetectionKeys);

public static class NavModuleCatalog
{
    public const string ContainersGroup = "Containers";
    public const string ContainersTag = "containers";
    public const string DataGroup = "Data & Backups";
    public const string NetworkGroup = "Certs & DNS";
    public const string SecurityGroup = "Security & Keys";

    /// <summary>One-line plain-language purpose of a sidebar entry (hub or page tag), shown as a tooltip.</summary>
    public static string? DescriptionFor(string? tag) => tag?.ToLowerInvariant() switch
    {
        "dashboard" or "fleet" => "All your servers at a glance, problems first",
        "alerts" => "Active problems and notifications",
        "monitors" => "Uptime checks for websites, ports and certificates",
        "activity" => "History of actions and events",
        "containers" => "Docker, Podman and Kubernetes workloads",
        "docker" => "Containers, images, volumes and Compose stacks",
        "k8s" => "Kubernetes nodes, pods and deployments",
        "data" => "Databases, backups and S3 storage",
        "databases" => "PostgreSQL, MariaDB, Redis and MongoDB health",
        "backups" => "Backup jobs, snapshots and restores",
        "s3" => "Browse S3-compatible buckets",
        "network" => "TLS certificates, DNS records and mail servers",
        "certs" => "TLS certificates and read-only DNS records",
        "mail" => "Mail server health and email DNS",
        "protect" => "Firewall, intrusion bans and password vault",
        "security" => "Firewall, fail2ban and hardening checks",
        "keepass" => "KeePass vault used for host credentials",
        "proxmox" => "Proxmox VMs, containers and storage",
        "files" => "Upload and download files over SFTP",
        "terminal" => "Open a shell on any host",
        "tunnels" => "SSH port forwards to private web UIs",
        "ai" => "Ask an AI assistant about your servers",
        "setup" or "discover" => "Add hosts and find servers on your network",
        "settings" => "Appearance, notifications, security and data",
        _ => null
    };

    /// <summary>Sidebar entry tag, icon and page tag for a group that opens as a tabbed hub.</summary>
    public static string? GroupTag(string? group) => group switch
    {
        ContainersGroup => ContainersTag,
        DataGroup => "data",
        NetworkGroup => "network",
        SecurityGroup => "protect",
        _ => null
    };

    public static string GroupGlyph(string group) => group switch
    {
        ContainersGroup => "\uF158",
        DataGroup => "\uEE94",
        NetworkGroup => "\uE774",
        SecurityGroup => "\uEA18",
        _ => "\uE74C"
    };

    /// <summary>The group a page tag belongs to: either a hub tag ("data") or a member module's tag ("backups").</summary>
    public static string? GroupFor(string? tag)
    {
        if (tag is null) return null;
        string t = tag.ToLowerInvariant();
        string? hub = new[] { ContainersGroup, DataGroup, NetworkGroup, SecurityGroup }
            .FirstOrDefault(g => GroupTag(g) == t);
        return hub ?? All.FirstOrDefault(m => m.Tag == t)?.Group;
    }

    /// <summary>The tab to open for a page tag, or null when the tag is the hub itself.</summary>
    public static string? TabFor(string? tag) =>
        tag is not null && GroupFor(tag) is { } g && !string.Equals(GroupTag(g), tag, StringComparison.OrdinalIgnoreCase)
            ? All.First(m => string.Equals(m.Tag, tag, StringComparison.OrdinalIgnoreCase)).Id
            : null;

    /// <summary>Implicit fact: true for every configured host (SSH is how OpsDesk reaches all of them).</summary>
    public const string SshKey = "ssh";

    private static NavModule Core(string id, string title, string glyph, string tag, NavSection section) =>
        new(id, title, glyph, tag, section, null, true, []);

    private static NavModule Optional(string id, string title, string glyph, string tag, NavSection section, string? group, params string[] keys) =>
        new(id, title, glyph, tag, section, group, false, keys);

    public static IReadOnlyList<NavModule> All { get; } =
    [
        Core("fleet", "Fleet", "\uE9D9", "dashboard", NavSection.Watch),
        Core("alerts", "Alerts", "\uEA8F", "alerts", NavSection.Watch),
        Core("monitors", "Monitors", "\uE7B3", "monitors", NavSection.Watch),
        Core("activity", "Activity", "\uE81C", "activity", NavSection.Watch),

        Optional("docker", "Docker / Podman", "\uF158", "docker", NavSection.Workloads, ContainersGroup, "docker", "podman"),
        Optional("k8s", "Kubernetes", "\uE9D2", "k8s", NavSection.Workloads, ContainersGroup, "k3s"),
        Optional("proxmox", "Virtualization", "\uE7F4", "proxmox", NavSection.Workloads, null, "proxmox"),
        Optional("databases", "Databases", "\uEE94", "databases", NavSection.Workloads, DataGroup, "postgres", "mariadb", "mysql", "redis", "valkey", "mongo"),
        Optional("backups", "Backups", "\uE8F1", "backups", NavSection.Workloads, DataGroup, "restic", "borg", "kopia", "rclone"),
        Optional("s3", "S3 Storage", "\uE753", "s3", NavSection.Workloads, DataGroup),

        Optional("security", "Security", "\uEA18", "security", NavSection.SecurityNetwork, SecurityGroup, "ufw", "fail2ban"),
        Optional("keepass", "KeePass", "\uE192", "keepass", NavSection.SecurityNetwork, SecurityGroup),
        Optional("certs", "Certificates & DNS", "\uE774", "certs", NavSection.SecurityNetwork, NetworkGroup,
            "nginx", "caddy", "apache", "traefik", "certbot", "haproxy", "unbound", "dnsmasq", "coredns", "technitium", "adguardhome", "pihole", "acme"),
        Core("mail", "Email", "\uE715", "mail", NavSection.SecurityNetwork),
        Optional("tunnels", "Tunnels", "\uE8CE", "tunnels", NavSection.SecurityNetwork, null, SshKey),

        Optional("terminal", "Terminal", "\uE756", "terminal", NavSection.Connect, null, SshKey),
        Optional("files", "Files", "\uE8B7", "files", NavSection.Connect, null, SshKey),
        Optional("ai", "AI Ops", "\uE99A", "ai", NavSection.Connect, null),

        Core("setup", "Add & Discover Hosts", "\uEB44", "setup", NavSection.Footer),
        Core("settings", "Settings", "\uE713", "settings", NavSection.Footer)
    ];

    public static NavModule? ById(string? id) =>
        All.FirstOrDefault(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>The module whose sidebar entry represents a page tag (e.g. "fleet" and "hostdetail" belong to Fleet, "discover" to Setup).</summary>
    public static NavModule? ForTag(string? tag) => tag?.ToLowerInvariant() switch
    {
        "fleet" or "hostdetail" => ById("fleet"),
        "discover" => ById("setup"),
        null => null,
        var t => All.FirstOrDefault(m => m.Tag == t)
    };
}
