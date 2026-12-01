namespace OpsDesk.Core.Discovery;

public sealed record DetectedService(string Id, string Title, string Detail, string? Page);

public sealed record ServiceDetection(string Os, IReadOnlyList<DetectedService> Services);

/// <summary>Read-only probe of what a Linux server runs, so OpsDesk can point at the relevant pages.</summary>
public static class ServiceDetector
{
    private static readonly Dictionary<string, (string Title, string? Page)> Known = new()
    {
        ["docker"] = ("Docker", "docker"),
        ["podman"] = ("Podman", null),
        ["proxmox"] = ("Proxmox VE", "proxmox"),
        ["restic"] = ("restic", "backups"),
        ["borg"] = ("BorgBackup", "backups"),
        ["kopia"] = ("Kopia", "backups"),
        ["rclone"] = ("rclone", "backups"),
        ["ufw"] = ("UFW firewall", "security"),
        ["fail2ban"] = ("Fail2Ban", "security"),
        ["wireguard"] = ("WireGuard", null),
        ["nginx"] = ("nginx", "certs"),
        ["caddy"] = ("Caddy", "certs"),
        ["apache"] = ("Apache", "certs"),
        ["traefik"] = ("Traefik", "certs"),
        ["certbot"] = ("Certbot (Let's Encrypt)", "certs"),
        ["smartctl"] = ("smartmontools", null),
        ["k3s"] = ("Kubernetes (k3s)", "k8s"),
        ["postfix"] = ("Postfix", "mail"),
        ["dovecot"] = ("Dovecot", "mail"),
        ["stalwart"] = ("Stalwart Mail", "mail"),
        ["exim"] = ("Exim", "mail"),
        ["mailserver"] = ("Mail server (container)", "mail"),
        ["postgres"] = ("PostgreSQL", "databases"),
        ["mariadb"] = ("MariaDB / MySQL", "databases"),
        ["mysql"] = ("MariaDB / MySQL", "databases"),
        ["redis"] = ("Redis / Valkey", "databases"),
        ["valkey"] = ("Redis / Valkey", "databases"),
        ["mongo"] = ("MongoDB", "databases"),
        ["sqlite"] = ("SQLite", "databases"),
        ["haproxy"] = ("HAProxy", "certs"),
        ["unbound"] = ("Unbound", "certs"),
        ["dnsmasq"] = ("dnsmasq", "certs"),
        ["coredns"] = ("CoreDNS", "certs"),
        ["technitium"] = ("Technitium DNS", "certs"),
        ["adguardhome"] = ("AdGuard Home", "certs"),
        ["pihole"] = ("Pi-hole", "certs"),
        ["acme"] = ("acme.sh", "certs"),
    };

    // Everything is "command -v" or "systemctl is-active": no changes, no privileged calls.
    public static readonly string Script = string.Join('\n',
        """
        . /etc/os-release 2>/dev/null; echo "@@OS|${PRETTY_NAME:-Linux}"
        chk() { command -v "$2" >/dev/null 2>&1 && echo "@@SVC|$1|$($3 2>/dev/null | head -1)"; }
        act() { systemctl is-active --quiet "$2" 2>/dev/null && echo "@@SVC|$1|running"; }
        svc() { _id=$1; shift; for _u in "$@"; do systemctl is-active --quiet "$_u" 2>/dev/null && { echo "@@SVC|$_id|running"; return; }; done; }
        chk docker docker "docker --version"
        chk podman podman "podman --version"
        chk proxmox pveversion "pveversion"
        chk restic restic "restic version"
        chk borg borg "borg --version"
        chk kopia kopia "kopia --version"
        chk rclone rclone "rclone version"
        chk ufw ufw "ufw version"
        act fail2ban fail2ban
        chk wireguard wg "wg --version"
        act nginx nginx
        act caddy caddy
        act apache apache2
        act traefik traefik
        chk certbot certbot "certbot --version"
        chk smartctl smartctl "smartctl --version"
        chk k3s k3s "k3s --version"
        act postfix postfix
        act dovecot dovecot
        act stalwart stalwart-mail
        chk exim exim "exim -bV 2>&1 | head -1"
        chk postgres psql "psql --version"
        chk mariadb mariadb "mariadb --version"
        chk mysql mysql "mysql --version"
        chk redis redis-cli "redis-cli --version"
        chk valkey valkey-cli "valkey-cli --version"
        chk mongo mongosh "mongosh --version"
        chk sqlite sqlite3 "sqlite3 --version"
        act postgres postgresql
        act mariadb mariadb
        act redis redis-server
        act valkey valkey-server
        act mongo mongod
        chk haproxy haproxy "haproxy -v 2>&1 | head -1"
        svc unbound unbound
        svc dnsmasq dnsmasq
        svc coredns coredns
        svc adguardhome AdGuardHome adguard-home
        svc pihole pihole-FTL
        svc technitium technitium-dns
        if command -v docker >/dev/null 2>&1; then
          _m=$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null </dev/null | grep -i -m1 -E 'mailserver|mailcow|stalwart')
          [ -n "$_m" ] && echo "@@SVC|mailserver|${_m%% *}"
        fi
        if [ -x "$HOME/.acme.sh/acme.sh" ]; then echo "@@SVC|acme|$("$HOME/.acme.sh/acme.sh" --version 2>/dev/null | head -1)"; fi
        """.Replace("\r", ""));

    public static ServiceDetection Parse(string output)
    {
        string os = "Linux";
        var services = new List<DetectedService>();
        var seen = new HashSet<string>();

        string[] lines = (output.Length > 4_000_000 ? output[..4_000_000] : output).Replace("\r", "").Split('\n');
        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (!line.StartsWith("@@", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|', 3);
            if (f[0] == "@@OS" && f.Length >= 2) os = f[1].Trim();
            else if (f[0] == "@@SVC" && f.Length >= 2 && seen.Add(f[1]))
            {
                (string title, string? page) = Known.TryGetValue(f[1], out var k) ? k : (f[1], null);
                services.Add(new DetectedService(f[1], title, f.Length > 2 ? f[2].Trim() : "", page));
            }
        }
        return new ServiceDetection(os, services);
    }
}
