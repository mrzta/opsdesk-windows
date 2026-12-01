using OpsDesk.Core.Connectors;
using OpsDesk.Core.Mail.Backends;
using OpsDesk.Core.Models;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Mail;

/// <summary>
/// Builds the single read-only mail discovery probe and parses its @@-tagged output
/// into candidate <see cref="DetectedMailBackend"/> entries. Also resolves backend IDs
/// to <see cref="IMailBackend"/> adapters.
/// </summary>
public static class MailBackendRegistry
{
    public const string DockerMailserverId = "docker-mailserver";
    public const string PostfixDovecotPasswdId = "postfix-dovecot-passwd";
    public const string StalwartId = "stalwart";
    public const string GenericReadonlyId = "generic-readonly";

    public static readonly MailCapabilities DockerMailserverCaps = new(
        ListAccounts: true, ManageAccounts: true, ChangePassword: true,
        ManageQuotas: true, SuspendAccounts: true, ManageAliases: true,
        GenerateDkim: true, ManageQueue: true, ViewLogs: true);

    public static readonly MailCapabilities PostfixDovecotPasswdCaps = new(
        ListAccounts: true, ManageAccounts: true, ChangePassword: true,
        ManageQuotas: false, SuspendAccounts: false, ManageAliases: true,
        GenerateDkim: false, ManageQueue: true, ViewLogs: true);

    public static readonly MailCapabilities StalwartCaps = new(
        ListAccounts: true, ManageAccounts: false, ChangePassword: false,
        ManageQuotas: false, SuspendAccounts: false, ManageAliases: false,
        GenerateDkim: false, ManageQueue: false, ViewLogs: true);

    public static readonly MailCapabilities GenericReadonlyCaps = new(
        ListAccounts: false, ManageAccounts: false, ChangePassword: false,
        ManageQuotas: false, SuspendAccounts: false, ManageAliases: false,
        GenerateDkim: false, ManageQueue: true, ViewLogs: true);

    /// <summary>
    /// Single read-only discovery probe. Every line is @@-tagged so parsing is
    /// independent of tool output layout. Best-effort throughout: missing tools
    /// simply emit nothing. Ends with exit 0.
    /// </summary>
    public static string BuildDiscoveryProbe(PrivilegeEscalationMode elevation)
    {
        string probe = Lf("""
            export LC_ALL=C LANG=C;
            if command -v docker >/dev/null 2>&1; then docker ps --format '@@DOCKER|{{.Names}}|{{.Image}}' 2>/dev/null || true; fi
            if command -v postconf >/dev/null 2>&1; then
              h="$(postconf -h myhostname 2>/dev/null)"; [ -n "$h" ] && printf '@@MAILCONF|myhostname|%s\n' "$h"
              v="$(postconf -h virtual_alias_maps 2>/dev/null)"; [ -n "$v" ] && printf '@@MAILCONF|virtual_alias_maps|%s\n' "$v"
            fi
            if command -v doveconf >/dev/null 2>&1; then doveconf -h passdb 2>/dev/null | tr '\n' ';' | sed 's/^/@@MAILCONF|passdb|/'; fi
            for s in stalwart-mail postfix dovecot; do st="$(systemctl is-active "$s" 2>/dev/null || echo unknown)"; printf '@@SVC|%s|%s\n' "$s" "$st"; done
            for b in stalwart-cli exim exim4; do command -v "$b" >/dev/null 2>&1 && printf '@@BIN|%s\n' "$b"; done || true
            exit 0
            """);
        return PrivilegeElevation.Wrap(probe, elevation);
    }

    public static IReadOnlyList<DetectedMailBackend> ParseDiscovery(string output)
    {
        var dockers = new List<(string Name, string Image)>();
        var conf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var svc = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var bins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string raw in Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@DOCKER" when f.Length >= 3:
                    dockers.Add((f[1].Trim(), f[2].Trim()));
                    break;
                case "@@MAILCONF" when f.Length >= 3:
                    conf[f[1].Trim()] = string.Join("|", f.Skip(2)).Trim();
                    break;
                case "@@SVC" when f.Length >= 3:
                    svc[f[1].Trim()] = f[2].Trim();
                    break;
                case "@@BIN" when f.Length >= 2 && f[1].Length > 0:
                    bins.Add(f[1].Trim());
                    break;
            }
        }

        var found = new List<DetectedMailBackend>();

        var dms = dockers.FirstOrDefault(d =>
            d.Name.Contains("docker-mailserver", StringComparison.OrdinalIgnoreCase) ||
            d.Image.Contains("docker-mailserver", StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(dms.Name))
        {
            found.Add(new DetectedMailBackend(
                DockerMailserverId, "Docker Mailserver", dms.Name,
                null, null, DockerMailserverCaps, null));
        }

        if (conf.TryGetValue("myhostname", out string? host) && !string.IsNullOrWhiteSpace(host))
        {
            string passdb = conf.TryGetValue("passdb", out string? p) ? p : "";
            string? aliasPath = ExtractHashPath(conf.TryGetValue("virtual_alias_maps", out string? v) ? v : null);
            if (passdb.Contains("passwd-file", StringComparison.OrdinalIgnoreCase))
            {
                found.Add(new DetectedMailBackend(
                    PostfixDovecotPasswdId, "Postfix + Dovecot (passwd file)", null,
                    ExtractPasswdFilePath(passdb), aliasPath, PostfixDovecotPasswdCaps, null));
            }
            else if (passdb.Contains("mysql", StringComparison.OrdinalIgnoreCase)
                || passdb.Contains("pgsql", StringComparison.OrdinalIgnoreCase)
                || passdb.Contains("ldap", StringComparison.OrdinalIgnoreCase))
            {
                found.Add(new DetectedMailBackend(
                    GenericReadonlyId, "Postfix + Dovecot (SQL/LDAP)", null,
                    null, aliasPath, GenericReadonlyCaps,
                    "SQL/LDAP-backed Postfix/Dovecot: account management is read-only in OpsDesk."));
            }
            else
            {
                found.Add(new DetectedMailBackend(
                    GenericReadonlyId, "Postfix (unknown account store)", null,
                    null, aliasPath, GenericReadonlyCaps,
                    "Could not determine the account backend from doveconf output: showing status, logs and queue only."));
            }
        }

        bool stalwartSvc = svc.TryGetValue("stalwart-mail", out string? st) &&
            st.Equals("active", StringComparison.OrdinalIgnoreCase);
        if (bins.Contains("stalwart-cli") || stalwartSvc)
        {
            found.Add(new DetectedMailBackend(
                StalwartId, "Stalwart", null, null, null, StalwartCaps,
                "Stalwart detected: read-only status and logs; account management is not yet mapped for this version."));
        }

        if (bins.Contains("exim") || bins.Contains("exim4"))
        {
            found.Add(new DetectedMailBackend(
                GenericReadonlyId, "Exim", null, null, null, GenericReadonlyCaps,
                "Exim detected: showing status, logs and queue only."));
        }

        return found;
    }

    public static IMailBackend Resolve(string backendId) => backendId switch
    {
        DockerMailserverId => new DockerMailserverBackend(),
        PostfixDovecotPasswdId => new PostfixDovecotPasswdBackend(),
        StalwartId => new StalwartMailBackend(),
        GenericReadonlyId => new GenericReadonlyMailBackend(),
        _ => throw new ArgumentException($"Unknown mail backend '{backendId}'.", nameof(backendId))
    };

    internal static string? ExtractHashPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        Match m = Regex.Match(value, @"(?:hash|lmdb|btree):(/[^\s,;]+)");
        return m.Success ? m.Groups[1].Value : null;
    }

    internal static string? ExtractPasswdFilePath(string passdb)
    {
        if (string.IsNullOrWhiteSpace(passdb)) return null;
        var paths = Regex.Matches(passdb, @"/[A-Za-z0-9_.\-/]+")
            .Select(m => m.Value.TrimEnd('.', ',', ';', ':'))
            .Where(p => p.Length > 1)
            .ToList();
        return paths.FirstOrDefault(p =>
                p.Contains("passwd", StringComparison.OrdinalIgnoreCase) ||
                p.Contains("users", StringComparison.OrdinalIgnoreCase))
            ?? paths.FirstOrDefault();
    }

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    private static IEnumerable<string> Lines(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("@@", StringComparison.Ordinal));
}
