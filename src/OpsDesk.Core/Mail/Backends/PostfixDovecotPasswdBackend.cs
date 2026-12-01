using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using System.Text;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Mail.Backends;

/// <summary>
/// Adapter for bare-metal Postfix + Dovecot using a passwd-file user database.
/// Usernames are read with <c>cut -d: -f1</c> only (hashes are never extracted);
/// password changes hash via <c>doveadm pw -s SHA512-CRYPT</c> reading the secret
/// twice from stdin, falling back to <c>openssl passwd -6 -stdin</c>.
/// </summary>
public sealed class PostfixDovecotPasswdBackend : IMailBackend
{
    public string Id => MailBackendRegistry.PostfixDovecotPasswdId;
    public string DisplayName => "Postfix + Dovecot (passwd file)";

    private static string Lf(string s) => MailParsing.Lf(s);

    private static string? AccountsFile(DetectedMailBackend detected) =>
        string.IsNullOrWhiteSpace(detected.AccountsFilePath)
            ? null : MailValidation.ValidateUnixFilePath(detected.AccountsFilePath);

    private static string? AliasFile(DetectedMailBackend detected) =>
        string.IsNullOrWhiteSpace(detected.AliasFilePath)
            ? null : MailValidation.ValidateUnixFilePath(detected.AliasFilePath);

    public string BuildInventoryProbe(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        var sb = new StringBuilder("export LC_ALL=C LANG=C;\n");
        string? ufile = AccountsFile(detected);
        if (ufile is not null)
        {
            string q = RemoteActionCommands.ShellQuote(ufile);
            sb.Append("if [ -r ").Append(q).Append(" ]; then cut -d: -f1 -- ").Append(q)
              .Append(" 2>/dev/null | sed 's/^/@@ACCT|/'; fi\n");
        }
        string? afile = AliasFile(detected);
        if (afile is not null)
        {
            string q = RemoteActionCommands.ShellQuote(afile);
            sb.Append("if [ -r ").Append(q).Append(" ]; then sed 's/^/@@ALIAS|/' -- ")
              .Append(q).Append(" 2>/dev/null; fi\n");
        }
        sb.Append("""
            if command -v doveadm >/dev/null 2>&1; then doveadm quota get -A 2>/dev/null | sed 's/^/@@QUOTA|/' || true; fi
            if command -v postqueue >/dev/null 2>&1; then postqueue -j 2>/dev/null | head -n 200 | sed 's/^/@@QUEUE|/' || true; fi
            if command -v postconf >/dev/null 2>&1; then postconf -h myhostname 2>/dev/null | sed 's/^/@@HOST|/' || true; fi
            for s in postfix dovecot; do st="$(systemctl is-active "$s" 2>/dev/null || echo unknown)"; printf '@@SVC|%s|%s\n' "$s" "$st"; done
            if command -v docker >/dev/null 2>&1; then docker ps --format '@@DOCKER|{{.Names}}|{{.Image}}' 2>/dev/null || true; fi
            for d in /etc/opendkim/keys /etc/dkimkeys; do [ -d "$d" ] || continue; find "$d" -type f -name '*.txt' 2>/dev/null; done | while IFS= read -r f; do b="$(base64 < "$f" 2>/dev/null | tr -d '\n')"; [ -n "$b" ] && printf '@@DKIM|%s|%s\n' "$f" "$b"; done || true
            exit 0
            """);
        return PrivilegeElevation.Wrap(Lf(sb.ToString()), elevation);
    }

    private static readonly Regex QuotaUserRx = new(@"^Username:\s*(\S+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex QuotaStorageRx = new(@"(?i)\bstorage\b\s+(\d+)\s*/?\s*(\d+|-|~)", RegexOptions.Compiled);

    public MailServerInventory ParseInventory(string output, DetectedMailBackend detected)
    {
        var users = new List<string>();
        var quotas = new Dictionary<string, (long Used, long? Limit)>(StringComparer.OrdinalIgnoreCase);
        var aliases = new List<MailAlias>();
        var queue = new List<MailQueueItem>();
        var services = new List<MailServiceStatus>();
        var dkim = new List<DkimKeyInfo>();
        string? host = null;
        bool webmail = false;
        string? quotaUser = null;

        foreach (string raw in MailParsing.Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@ACCT" when f.Length >= 2:
                    string u = string.Join("|", f.Skip(1)).Trim();
                    if (u.Length > 0) users.Add(u);
                    break;
                case "@@QUOTA" when f.Length >= 2:
                    string line = string.Join("|", f.Skip(1));
                    Match um = QuotaUserRx.Match(line);
                    if (um.Success) { quotaUser = um.Groups[1].Value; break; }
                    Match qm = QuotaStorageRx.Match(line);
                    if (!qm.Success) break;
                    string who = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)
                        .FirstOrDefault(t => t.Contains('@'))
                        ?? line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()
                        ?? quotaUser ?? "";
                    if (string.IsNullOrEmpty(who)) break;
                    if (!long.TryParse(qm.Groups[1].Value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out long usedKb)
                        || usedKb is < 0 or > long.MaxValue / 1024) break;
                    long used = usedKb * 1024L;
                    long? limit = null;
                    if (qm.Groups[2].Value is not ("-" or "~")
                        && long.TryParse(qm.Groups[2].Value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out long limitKb)
                        && limitKb is >= 0 and <= long.MaxValue / 1024)
                        limit = limitKb * 1024L;
                    quotas[who] = (used, limit);
                    break;
                case "@@ALIAS" when f.Length >= 2:
                    foreach (MailAlias a in ParseVirtualLine(string.Join("|", f.Skip(1))))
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

        var accounts = users
            .Select(u => MailParsing.EmailOrQualified(u, host))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(e => quotas.TryGetValue(e, out var q)
                ? new MailAccount(e, MailParsing.DomainOf(e, host), q.Used, q.Limit)
                : quotas.TryGetValue(e.Split('@')[0], out var q2)
                    ? new MailAccount(e, MailParsing.DomainOf(e, host), q2.Used, q2.Limit)
                    : new MailAccount(e, MailParsing.DomainOf(e, host), 0, null))
            .ToList();

        var domains = accounts.Select(a => a.Domain).Where(d => d.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!string.IsNullOrEmpty(host) && !domains.Contains(host, StringComparer.OrdinalIgnoreCase))
            domains.Add(host);

        return new MailServerInventory(detected, host, domains, accounts, aliases, queue, dkim, services, webmail);
    }

    internal static IReadOnlyList<MailAlias> ParseVirtualLine(string line)
    {
        string t = line.Trim();
        if (t.Length == 0 || t.StartsWith('#')) return [];
        string[] parts = t.Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return [];
        return parts.Skip(1).Select(d => new MailAlias(parts[0], d)).ToList();
    }

    /// <summary>
    /// Staged upsert: hashes the secret (doveadm, openssl fallback) and atomically
    /// rewrites the passwd file (.bak + mktemp + reference-preserving mv), then
    /// validates with doveconf. The secret travels base64-encoded in the staged
    /// body only: never in argv, env or stdout.
    /// </summary>
    private static string StagedUpsertScript(string ufileQ, string emailQ, string password)
    {
        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(password));
        return Lf($$"""
            set -e
            export LC_ALL=C LANG=C;
            ufile={{ufileQ}}
            email={{emailQ}}
            export email
            [ ! -L "$ufile" ] && [ ! -L "$ufile.bak" ] || { echo 'refusing to modify a symlink' >&2; exit 1; }
            [ -f "$ufile" ] || { echo 'passwd file not found' >&2; exit 1; }
            pwf="$(mktemp)"; trap 'rm -f -- "$pwf"' EXIT HUP INT TERM
            printf '%s\n' '{{b64}}' | base64 -d > "$pwf"
            chmod 600 -- "$pwf"
            if command -v doveadm >/dev/null 2>&1; then
              h="$( { cat -- "$pwf"; cat -- "$pwf"; } | doveadm pw -s SHA512-CRYPT 2>/dev/null || true )"
            else
              h=""
            fi
            if [ -z "$h" ]; then h="$(openssl passwd -6 -stdin < "$pwf")"; [ -z "$h" ] || h="{SHA512-CRYPT}$h"; fi
            [ -n "$h" ] || { echo 'password hashing failed' >&2; exit 1; }
            export h
            cp -p -- "$ufile" "$ufile.bak"
            work="$(mktemp "$(dirname -- "$ufile")/.opsdesk.XXXXXX")"; trap 'rm -f -- "$pwf" "$work"' EXIT HUP INT TERM
            awk -F: -v OFS=: 'BEGIN{e=ENVIRON["email"]; h=ENVIRON["h"]} $1 == e {$2 = h; found = 1} {print} END{if(!found) print e, h, "", "", "", "", ""}' "$ufile" > "$work"
            chown --reference="$ufile" -- "$work"
            chmod --reference="$ufile" -- "$work"
            mv -f -- "$work" "$ufile"
            rm -f -- "$pwf"
            if ! doveconf -n >/dev/null; then
              cp -p -- "$ufile.bak" "$ufile"
              echo 'passwd change rolled back: doveconf validation failed' >&2
              exit 1
            fi
            """);
    }

    private static string RequireAccountsFile(DetectedMailBackend detected)
    {
        string? p = AccountsFile(detected);
        if (p is null) throw new NotSupportedException(
            "No passwd-file path was discovered for this host: account changes are unavailable.");
        return p;
    }

    private static string RequireAliasFile(DetectedMailBackend detected)
    {
        string? p = AliasFile(detected);
        if (p is null) throw new NotSupportedException(
            "No virtual alias map path was discovered for this host: alias changes are unavailable.");
        return p;
    }

    public string BuildAddAccountScript(DetectedMailBackend detected, string email, string password, string? quota, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        MailValidation.ValidatePassword(password);
        if (!string.IsNullOrWhiteSpace(quota))
            throw new NotSupportedException("The passwd-file backend does not manage quotas: quota handling is unavailable.");
        string script = StagedUpsertScript(
            RemoteActionCommands.ShellQuote(RequireAccountsFile(detected)),
            RemoteActionCommands.ShellQuote(e), password);
        return PrivilegeElevation.WrapStaged(script, elevation);
    }

    public string BuildChangePasswordScript(DetectedMailBackend detected, string email, string newPassword, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        MailValidation.ValidatePassword(newPassword);
        string script = StagedUpsertScript(
            RemoteActionCommands.ShellQuote(RequireAccountsFile(detected)),
            RemoteActionCommands.ShellQuote(e), newPassword);
        return PrivilegeElevation.WrapStaged(script, elevation);
    }

    public string BuildDeleteAccountScript(DetectedMailBackend detected, string email, bool deleteMaildir, PrivilegeEscalationMode elevation)
    {
        string e = MailValidation.ValidateEmail(email);
        if (deleteMaildir)
            throw new NotSupportedException(
                "Maildir removal is not mapped for the passwd-file backend (mail_location is host-specific): only the account entry can be removed.");
        string ufileQ = RemoteActionCommands.ShellQuote(RequireAccountsFile(detected));
        string emailQ = RemoteActionCommands.ShellQuote(e);
        string script = Lf($$"""
            set -e
            export LC_ALL=C LANG=C;
            ufile={{ufileQ}}
            email={{emailQ}}
            export email
            [ ! -L "$ufile" ] && [ ! -L "$ufile.bak" ] || { echo 'refusing to modify a symlink' >&2; exit 1; }
            [ -f "$ufile" ] || { echo 'passwd file not found' >&2; exit 1; }
            cp -p -- "$ufile" "$ufile.bak"
            work="$(mktemp "$(dirname -- "$ufile")/.opsdesk.XXXXXX")"; trap 'rm -f -- "$work"' EXIT HUP INT TERM
            awk -F: 'BEGIN{e=ENVIRON["email"]} $1 != e' "$ufile" > "$work"
            chown --reference="$ufile" -- "$work"
            chmod --reference="$ufile" -- "$work"
            mv -f -- "$work" "$ufile"
            if ! doveconf -n >/dev/null; then
              cp -p -- "$ufile.bak" "$ufile"
              echo 'account removal rolled back: doveconf validation failed' >&2
              exit 1
            fi
            """);
        return PrivilegeElevation.Wrap(script, elevation);
    }

    public string BuildSetQuotaScript(DetectedMailBackend detected, string email, string quota, PrivilegeEscalationMode elevation) =>
        throw new NotSupportedException("The passwd-file backend does not manage quotas.");

    public string BuildSuspendAccountScript(DetectedMailBackend detected, string email, bool suspend, PrivilegeEscalationMode elevation) =>
        throw new NotSupportedException("The passwd-file backend does not support suspending accounts.");

    private static string AliasEditScript(string afileQ, string aliasQ, string destQ, bool add)
    {
        string edit = add
            ? """
              if awk 'BEGIN{a=ENVIRON["alias"]} $1 == a {found=1} END {exit !found}' "$afile"; then
                awk 'BEGIN{a=ENVIRON["alias"]; d=ENVIRON["dest"]} $1 == a {n=split($0,p,/[ \t,]+/); has=0; for(i=2;i<=n;i++) if(p[i]==d) has=1; if(!has) $0=$0","d} {print}' "$afile" > "$work"
              else
                cp -p -- "$afile" "$work"
                printf '%s %s\n' "$alias" "$dest" >> "$work"
              fi
              """
            : """
              awk 'BEGIN{a=ENVIRON["alias"]; d=ENVIRON["dest"]} $1 == a {n=split($0,p,/[ \t,]+/); out=""; for(i=2;i<=n;i++) if(p[i]!=d && p[i]!="") out=out (out==""?"":",") p[i]; if(out!="") print a" "out; next} {print}' "$afile" > "$work"
              """;
        // postmap takes a bare path (no -- convention); the path is validated
        // absolute so it can never be mistaken for an option.
        return Lf($$"""
            set -e
            export LC_ALL=C LANG=C;
            afile={{afileQ}}
            alias={{aliasQ}}
            dest={{destQ}}
            export alias dest
            [ ! -L "$afile" ] && [ ! -L "$afile.bak" ] || { echo 'refusing to modify a symlink' >&2; exit 1; }
            [ -f "$afile" ] || { echo 'alias map file not found' >&2; exit 1; }
            cp -p -- "$afile" "$afile.bak"
            work="$(mktemp "$(dirname -- "$afile")/.opsdesk.XXXXXX")"; trap 'rm -f -- "$work"' EXIT HUP INT TERM
            {{edit}}
            chown --reference="$afile" -- "$work"
            chmod --reference="$afile" -- "$work"
            mv -f -- "$work" "$afile"
            if postmap "$afile" && postfix check && postfix reload; then
              echo 'alias map updated'
            else
              cp -p -- "$afile.bak" "$afile"
              postmap "$afile"
              postfix reload || true
              echo 'alias change rolled back: postfix check or reload failed' >&2
              exit 1
            fi
            """);
    }

    public string BuildAddAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation)
    {
        string a = MailValidation.ValidateEmail(alias);
        string d = MailValidation.ValidateEmail(destination);
        return PrivilegeElevation.Wrap(AliasEditScript(
            RemoteActionCommands.ShellQuote(RequireAliasFile(detected)),
            RemoteActionCommands.ShellQuote(a),
            RemoteActionCommands.ShellQuote(d), add: true), elevation);
    }

    public string BuildRemoveAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation)
    {
        string a = MailValidation.ValidateEmail(alias);
        string d = MailValidation.ValidateEmail(destination);
        return PrivilegeElevation.Wrap(AliasEditScript(
            RemoteActionCommands.ShellQuote(RequireAliasFile(detected)),
            RemoteActionCommands.ShellQuote(a),
            RemoteActionCommands.ShellQuote(d), add: false), elevation);
    }

    public string BuildGenerateDkimCommand(DetectedMailBackend detected, string domain, PrivilegeEscalationMode elevation) =>
        throw new NotSupportedException("The passwd-file backend does not generate DKIM keys.");

    public string BuildFlushQueueCommand(DetectedMailBackend detected, PrivilegeEscalationMode elevation) =>
        PrivilegeElevation.Wrap(Lf("set -e\nexport LC_ALL=C LANG=C;\npostqueue -f\n"), elevation);

    public string BuildDeleteQueueItemCommand(DetectedMailBackend detected, string queueId, PrivilegeEscalationMode elevation)
    {
        string q = MailValidation.ValidatePostfixQueueId(queueId);
        return PrivilegeElevation.Wrap(Lf(
            $"set -e\nexport LC_ALL=C LANG=C;\npostsuper -d {RemoteActionCommands.ShellQuote(q)}\n"), elevation);
    }

    public string BuildLogsCommand(DetectedMailBackend detected, int lines, PrivilegeEscalationMode elevation)
    {
        int n = Math.Clamp(lines, 10, 2000);
        return PrivilegeElevation.Wrap(Lf(
            $"export LC_ALL=C LANG=C;\njournalctl --no-pager -n {n} -u postfix -u dovecot 2>&1\n"), elevation);
    }
}
