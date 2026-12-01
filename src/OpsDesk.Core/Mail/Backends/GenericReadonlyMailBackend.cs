using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Mail.Backends;

/// <summary>
/// Read-only adapter for Exim hosts and Postfix/Dovecot hosts whose account store
/// (SQL/LDAP/unknown) cannot be managed safely. Shows services, queue (postqueue
/// when present, else exim -bp), public DKIM .txt records and logs. Every
/// account/alias/quota/DKIM builder throws <see cref="NotSupportedException"/>
/// carrying the discovery <c>ReadOnlyNote</c>.
/// </summary>
public sealed class GenericReadonlyMailBackend : IMailBackend
{
    public string Id => MailBackendRegistry.GenericReadonlyId;
    public string DisplayName => "Generic (read-only)";

    private static string Lf(string s) => MailParsing.Lf(s);

    private static NotSupportedException Readonly(DetectedMailBackend detected, string what) =>
        new($"Read-only mail backend ({what} unavailable). {detected.ReadOnlyNote ?? "Account management is not mapped for this host."}");

    public string BuildInventoryProbe(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        // Only public *.txt key material is ever read here.
        string probe = Lf("""
            export LC_ALL=C LANG=C;
            for s in postfix dovecot exim4; do st="$(systemctl is-active "$s" 2>/dev/null || echo unknown)"; printf '@@SVC|%s|%s\n' "$s" "$st"; done
            if command -v postqueue >/dev/null 2>&1; then postqueue -j 2>/dev/null | head -n 200 | sed 's/^/@@QUEUE|/' || true
            elif command -v exim >/dev/null 2>&1; then exim -bp 2>/dev/null | head -n 400 | sed 's/^/@@EXIMQ|/' || true; fi
            if command -v postconf >/dev/null 2>&1; then postconf -h myhostname 2>/dev/null | sed 's/^/@@HOST|/' || true; fi
            if command -v docker >/dev/null 2>&1; then docker ps --format '@@DOCKER|{{.Names}}|{{.Image}}' 2>/dev/null || true; fi
            for d in /etc/opendkim/keys /etc/exim4/dkim; do [ -d "$d" ] || continue; find "$d" -type f -name '*.txt' 2>/dev/null; done | while IFS= read -r f; do b="$(base64 < "$f" 2>/dev/null | tr -d '\n')"; [ -n "$b" ] && printf '@@DKIM|%s|%s\n' "$f" "$b"; done || true
            exit 0
            """);
        return PrivilegeElevation.Wrap(probe, elevation);
    }

    public MailServerInventory ParseInventory(string output, DetectedMailBackend detected)
    {
        var queue = new List<MailQueueItem>();
        var services = new List<MailServiceStatus>();
        var dkim = new List<DkimKeyInfo>();
        var eximLines = new List<string>();
        string? host = null;
        bool webmail = false;

        foreach (string raw in MailParsing.Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@QUEUE" when f.Length >= 2 && queue.Count < 200:
                    MailQueueItem? item = MailParsing.ParsePostqueueJson(string.Join("|", f.Skip(1)));
                    if (item is not null) queue.Add(item);
                    break;
                case "@@EXIMQ" when f.Length >= 2:
                    eximLines.Add(string.Join("|", f.Skip(1)));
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

        if (queue.Count == 0 && eximLines.Count > 0)
            queue.AddRange(MailParsing.ParseEximBp(eximLines));

        var domains = new List<string>();
        if (!string.IsNullOrEmpty(host)) domains.Add(host);
        return new MailServerInventory(detected, host, domains, [], [], queue, dkim, services, webmail);
    }

    public string BuildAddAccountScript(DetectedMailBackend detected, string email, string password, string? quota, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "account creation");
    public string BuildChangePasswordScript(DetectedMailBackend detected, string email, string newPassword, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "password changes");
    public string BuildDeleteAccountScript(DetectedMailBackend detected, string email, bool deleteMaildir, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "account deletion");
    public string BuildSetQuotaScript(DetectedMailBackend detected, string email, string quota, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "quota management");
    public string BuildSuspendAccountScript(DetectedMailBackend detected, string email, bool suspend, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "account suspension");
    public string BuildAddAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "alias management");
    public string BuildRemoveAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "alias management");
    public string BuildGenerateDkimCommand(DetectedMailBackend detected, string domain, PrivilegeEscalationMode elevation) =>
        throw Readonly(detected, "DKIM generation");

    public string BuildFlushQueueCommand(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        string script = Lf("""
            set -e
            export LC_ALL=C LANG=C;
            if command -v postqueue >/dev/null 2>&1; then postqueue -f
            elif command -v exim >/dev/null 2>&1; then exim -qff
            else echo 'no queue tool (postqueue/exim) found' >&2; exit 1; fi
            """);
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildDeleteQueueItemCommand(DetectedMailBackend detected, string queueId, PrivilegeEscalationMode elevation)
    {
        // postfix ids are hex; exim ids add dashes. StrictIdentifier covers both
        // while still rejecting option injection (no leading dash, no spaces).
        string q = MailValidation.ValidateQueueId(queueId);
        string qq = RemoteActionCommands.ShellQuote(q);
        bool hex = System.Text.RegularExpressions.Regex.IsMatch(q, "^[A-Fa-f0-9]+$");
        string postsuperBranch = hex
            ? $"if command -v postsuper >/dev/null 2>&1; then postsuper -d {qq}\nel"
            : "";
        string script = Lf($$"""
            set -e
            export LC_ALL=C LANG=C;
            {{postsuperBranch}}if command -v exim >/dev/null 2>&1; then exim -Mrm {{qq}}
            else echo 'no queue tool (postsuper/exim) found' >&2; exit 1; fi
            """);
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildLogsCommand(DetectedMailBackend detected, int lines, PrivilegeEscalationMode elevation)
    {
        int n = Math.Clamp(lines, 10, 2000);
        return PrivilegeElevation.Wrap(Lf(
            $"export LC_ALL=C LANG=C;\njournalctl --no-pager -n {n} -u postfix -u dovecot -u exim4 2>&1\n"), elevation);
    }
}
