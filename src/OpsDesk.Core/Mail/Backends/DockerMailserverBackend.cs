using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using System.Text;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Mail.Backends;

/// <summary>
/// Adapter for docker-mailserver (https://docker-mailserver.github.io) containers.
/// Full management via <c>setup</c> / <c>postqueue</c> / <c>supervisorctl</c> inside the container.
/// </summary>
public sealed class DockerMailserverBackend : IMailBackend
{
    public string Id => MailBackendRegistry.DockerMailserverId;
    public string DisplayName => "Docker Mailserver";

    private static string ContainerOf(DetectedMailBackend detected)
    {
        if (string.IsNullOrWhiteSpace(detected.ContainerName))
            throw new ArgumentException("No container name was detected for docker-mailserver.", nameof(detected));
        return MailValidation.ValidateContainerName(detected.ContainerName);
    }

    private static string Lf(string s) => MailParsing.Lf(s);

    private const string DockerPsLine = "if command -v docker >/dev/null 2>&1; then docker ps --format '@@DOCKER|{{.Names}}|{{.Image}}' 2>/dev/null || true; fi";

    public string BuildInventoryProbe(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        string c = RemoteActionCommands.ShellQuote(ContainerOf(detected));
        string probe = Lf($$"""
            export LC_ALL=C LANG=C;
            c={{c}}
            docker exec -- "$c" setup email list 2>/dev/null | sed 's/^/@@ACCT|/'
            docker exec -- "$c" setup alias list 2>/dev/null | sed 's/^/@@ALIAS|/'
            docker exec -- "$c" setup email restrict list 2>/dev/null | sed 's/^/@@RESTRICT|/' || true
            docker exec -- "$c" postqueue -j 2>/dev/null | head -n 200 | sed 's/^/@@QUEUE|/' || true
            docker exec -- "$c" postconf -h myhostname 2>/dev/null | sed 's/^/@@HOST|/' || true
            docker exec -- "$c" supervisorctl status 2>/dev/null | awk '{printf "@@SVC|%s|%s\n", $1, $2}' || true
            {{DockerPsLine}}
            docker exec -- "$c" sh -c 'for d in /tmp/docker-mailserver/opendkim/keys /etc/opendkim/keys; do [ -d "$d" ] || continue; find "$d" -type f -name "*.txt" 2>/dev/null; done | while IFS= read -r f; do b="$(base64 < "$f" 2>/dev/null | tr -d "\n")"; [ -n "$b" ] && printf "@@DKIM|%s|%s\n" "$f" "$b"; done' || true
            exit 0
            """);
        return PrivilegeElevation.Wrap(probe, elevation);
    }

    private static readonly Regex AcctRx = new(
        @"^\s*[*\-]\s*(\S+)(?:\s*\(\s*(\S+)\s*/\s*(\S+)\s*\))?",
        RegexOptions.Compiled);

    public MailServerInventory ParseInventory(string output, DetectedMailBackend detected)
    {
        var accounts = new List<MailAccount>();
        var restrict = new Dictionary<string, (bool Send, bool Receive)>(StringComparer.OrdinalIgnoreCase);
        var aliases = new List<MailAlias>();
        var queue = new List<MailQueueItem>();
        var services = new List<MailServiceStatus>();
        var dkim = new List<DkimKeyInfo>();
        string? host = null;
        bool webmail = false;

        foreach (string raw in MailParsing.Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@ACCT" when f.Length >= 2:
                    Match m = AcctRx.Match(string.Join("|", f.Skip(1)));
                    if (!m.Success || !m.Groups[1].Value.Contains('@')) break;
                    accounts.Add(new MailAccount(
                        m.Groups[1].Value,
                        MailParsing.DomainOf(m.Groups[1].Value, null),
                        MailParsing.HumanSizeToBytes(m.Groups[2].Value) ?? 0,
                        m.Groups[3].Success ? MailParsing.HumanSizeToBytes(m.Groups[3].Value) : null));
                    break;
                case "@@RESTRICT" when f.Length >= 2:
                    string line = string.Join("|", f.Skip(1));
                    string? email = line.Split([' ', '\t', ',', ';'], StringSplitOptions.RemoveEmptyEntries)
                        .FirstOrDefault(t => t.Contains('@'));
                    if (email is null) break;
                    bool both = line.Contains("both", StringComparison.OrdinalIgnoreCase);
                    restrict[email] = (
                        line.Contains("send", StringComparison.OrdinalIgnoreCase) || both,
                        line.Contains("receive", StringComparison.OrdinalIgnoreCase) || both);
                    break;
                case "@@ALIAS" when f.Length >= 2:
                    foreach (MailAlias a in ParseAliasLine(string.Join("|", f.Skip(1))))
                        aliases.Add(a);
                    break;
                case "@@QUEUE" when f.Length >= 2 && queue.Count < 200:
                    MailQueueItem? item = MailParsing.ParsePostqueueJson(string.Join("|", f.Skip(1)));
                    if (item is not null) queue.Add(item);
                    break;
                case "@@HOST" when f.Length >= 2 && host is null:
                    host = string.Join("|", f.Skip(1)).Trim();
                    break;
                case "@@SVC" when f.Length >= 3:
                    services.Add(new MailServiceStatus(f[1], MailParsing.SvcActive(f[2]), f[2]));
                    break;
                case "@@DOCKER" when f.Length >= 3:
                    if (MailParsing.IsWebmailImage(f[1], f[2])) webmail = true;
                    break;
                case "@@DKIM" when f.Length >= 3:
                    string path = f[1];
                    string? txt = MailParsing.TryDecodeBase64(string.Join("|", f.Skip(2)));
                    if (txt is null) break;
                    var (domain, selector) = MailParsing.DkimNames(path);
                    dkim.Add(new DkimKeyInfo(domain, selector, txt, path));
                    break;
            }
        }

        var final = accounts.Select(a => restrict.TryGetValue(a.Email, out var r)
            ? a with { SendRestricted = r.Send, ReceiveRestricted = r.Receive }
            : a).ToList();

        var domains = final.Select(a => a.Domain).Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!string.IsNullOrEmpty(host) && !domains.Contains(host, StringComparer.OrdinalIgnoreCase))
            domains.Add(host);

        return new MailServerInventory(detected, host, domains, final, aliases, queue, dkim, services, webmail);
    }

    internal static IReadOnlyList<MailAlias> ParseAliasLine(string line)
    {
        string t = line.Trim().TrimStart('*', '-', ' ');
        int arrow = t.IndexOf("->", StringComparison.Ordinal);
        if (arrow <= 0) return [];
        string src = t[..arrow].Trim();
        if (!src.Contains('@')) return [];
        return t[(arrow + 2)..].Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Select(d => d.Trim()).Where(d => d.Length > 0)
            .Select(d => new MailAlias(src, d)).ToList();
    }

    private static string StagedPasswordPrelude(string containerQ, string emailQ, string password)
    {
        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(password));
        return Lf($"""
            set -e
            export LC_ALL=C LANG=C;
            c={containerQ}
            email={emailQ}
            pwf="$(mktemp)"; trap 'rm -f -- "$pwf"' EXIT HUP INT TERM
            printf '%s\n' '{b64}' | base64 -d > "$pwf"
            chmod 600 -- "$pwf"
            """);
    }

    public string BuildAddAccountScript(DetectedMailBackend detected, string email, string password, string? quota, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        MailValidation.ValidatePassword(password);
        string? q = string.IsNullOrWhiteSpace(quota) ? null : MailValidation.ValidateQuota(quota);
        var sb = new StringBuilder(StagedPasswordPrelude(
            RemoteActionCommands.ShellQuote(ContainerOf(detected)),
            RemoteActionCommands.ShellQuote(e), password));
        sb.Append("{ cat -- \"$pwf\"; cat -- \"$pwf\"; } | docker exec -i -- \"$c\" setup email add \"$email\"\n");
        if (q is not null)
            sb.Append("docker exec -- \"$c\" setup quota set \"$email\" ")
              .Append(RemoteActionCommands.ShellQuote(q)).Append('\n');
        sb.Append("rm -f -- \"$pwf\"\n");
        return PrivilegeElevation.WrapStaged(Lf(sb.ToString()), elevation);
    }

    public string BuildChangePasswordScript(DetectedMailBackend detected, string email, string newPassword, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        MailValidation.ValidatePassword(newPassword);
        string script = StagedPasswordPrelude(
                RemoteActionCommands.ShellQuote(ContainerOf(detected)),
                RemoteActionCommands.ShellQuote(e), newPassword)
            + "{ cat -- \"$pwf\"; cat -- \"$pwf\"; } | docker exec -i -- \"$c\" setup email update \"$email\"\n"
            + "rm -f -- \"$pwf\"\n";
        return PrivilegeElevation.WrapStaged(Lf(script), elevation);
    }

    public string BuildDeleteAccountScript(DetectedMailBackend detected, string email, bool deleteMaildir, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        string c = RemoteActionCommands.ShellQuote(ContainerOf(detected));
        string eq = RemoteActionCommands.ShellQuote(e);
        var sb = new StringBuilder(Lf($"set -e\nexport LC_ALL=C LANG=C;\nc={c}\nemail={eq}\n"));
        sb.Append("docker exec -- \"$c\" setup email del \"$email\"\n");
        if (deleteMaildir)
        {
            // DMS keeps mail under /var/mail inside the container, either as
            // /var/mail/<domain>/<user> or legacy /var/mail/<email>. Both are
            // removed best-effort only after the account itself was deleted.
            string local = e[..e.LastIndexOf('@')];
            string domain = e[(e.LastIndexOf('@') + 1)..];
            sb.Append("docker exec -- \"$c\" rm -rf -- ")
              .Append(RemoteActionCommands.ShellQuote("/var/mail/" + e)).Append(' ')
              .Append(RemoteActionCommands.ShellQuote("/var/mail/" + domain + "/" + local))
              .Append(" || true\n");
        }
        return PrivilegeElevation.Wrap(Lf(sb.ToString()), elevation);
    }

    public string BuildSetQuotaScript(DetectedMailBackend detected, string email, string quota, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        string q = MailValidation.ValidateQuota(quota);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} setup quota set {RemoteActionCommands.ShellQuote(e)} {RemoteActionCommands.ShellQuote(q)}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildSuspendAccountScript(DetectedMailBackend detected, string email, bool suspend, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        string verb = suspend ? "add" : "del";
        string tail = suspend ? "" : " || true";
        string target = $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} setup email restrict {verb}";
        string addr = RemoteActionCommands.ShellQuote(e);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"{target} send {addr}{tail}\n"
            + $"{target} receive {addr}{tail}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildAddAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation)
    {
        string a = MailValidation.ValidateEmail(alias);
        string d = MailValidation.ValidateEmail(destination);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} setup alias add {RemoteActionCommands.ShellQuote(a)} {RemoteActionCommands.ShellQuote(d)}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildRemoveAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation)
    {
        string a = MailValidation.ValidateEmail(alias);
        string d = MailValidation.ValidateEmail(destination);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} setup alias del {RemoteActionCommands.ShellQuote(a)} {RemoteActionCommands.ShellQuote(d)}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildGenerateDkimCommand(DetectedMailBackend detected, string domain, PrivilegeEscalationMode elevation)
    {
        string d = MailValidation.ValidateDomain(domain);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} setup config dkim domain {RemoteActionCommands.ShellQuote(d)}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildFlushQueueCommand(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} postqueue -f\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildDeleteQueueItemCommand(DetectedMailBackend detected, string queueId, PrivilegeEscalationMode elevation)
    {
        string q = MailValidation.ValidatePostfixQueueId(queueId);
        string script = Lf("set -e\nexport LC_ALL=C LANG=C;\n"
            + $"docker exec -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} postsuper -d {RemoteActionCommands.ShellQuote(q)}\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildLogsCommand(DetectedMailBackend detected, int lines, PrivilegeEscalationMode elevation)
    {
        int n = Math.Clamp(lines, 10, 2000);
        string script = Lf("export LC_ALL=C LANG=C;\n"
            + $"docker logs --tail {n} -- {RemoteActionCommands.ShellQuote(ContainerOf(detected))} 2>&1\n");
        return PrivilegeElevation.Wrap(script, elevation);
    }
}
