using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Mail.Backends;

/// <summary>
/// Conservative adapter for Stalwart mail servers. The CLI surface differs per
/// version, so inventory covers services, bins and webmail presence only and every
/// mutating builder throws <see cref="NotSupportedException"/> with the
/// discovery note as the reason.
/// </summary>
public sealed class StalwartMailBackend : IMailBackend
{
    public string Id => MailBackendRegistry.StalwartId;
    public string DisplayName => "Stalwart";

    private const string Note = "account management is not yet mapped for this stalwart version";

    private static string Lf(string s) => MailParsing.Lf(s);

    private static NotSupportedException Unsupported(string what) =>
        new($"Stalwart {what} is not supported: {Note}.");

    public string BuildInventoryProbe(DetectedMailBackend detected, PrivilegeEscalationMode elevation)
    {
        string probe = Lf("""
            export LC_ALL=C LANG=C;
            for s in stalwart-mail stalwart; do st="$(systemctl is-active "$s" 2>/dev/null || echo unknown)"; printf '@@SVC|%s|%s\n' "$s" "$st"; done
            command -v stalwart-cli >/dev/null 2>&1 && printf '@@BIN|stalwart-cli\n' || true
            if command -v docker >/dev/null 2>&1; then docker ps --format '@@DOCKER|{{.Names}}|{{.Image}}' 2>/dev/null || true; fi
            exit 0
            """);
        return PrivilegeElevation.Wrap(probe, elevation);
    }

    public MailServerInventory ParseInventory(string output, DetectedMailBackend detected)
    {
        var services = new List<MailServiceStatus>();
        bool webmail = false;
        foreach (string raw in MailParsing.Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@SVC" when f.Length >= 3:
                    services.Add(new MailServiceStatus(f[1], MailParsing.SvcActive(f[2]), f[2]));
                    break;
                case "@@DOCKER" when f.Length >= 3:
                    if (MailParsing.IsWebmailImage(f[1], f[2])) webmail = true;
                    break;
            }
        }
        return new MailServerInventory(detected, null, [], [], [], [], [], services, webmail);
    }

    public string BuildAddAccountScript(DetectedMailBackend detected, string email, string password, string? quota, PrivilegeEscalationMode elevation) =>
        throw Unsupported("account creation");
    public string BuildChangePasswordScript(DetectedMailBackend detected, string email, string newPassword, PrivilegeEscalationMode elevation) =>
        throw Unsupported("password changes");
    public string BuildDeleteAccountScript(DetectedMailBackend detected, string email, bool deleteMaildir, PrivilegeEscalationMode elevation) =>
        throw Unsupported("account deletion");
    public string BuildSetQuotaScript(DetectedMailBackend detected, string email, string quota, PrivilegeEscalationMode elevation) =>
        throw Unsupported("quota management");
    public string BuildSuspendAccountScript(DetectedMailBackend detected, string email, bool suspend, PrivilegeEscalationMode elevation) =>
        throw Unsupported("account suspension");
    public string BuildAddAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation) =>
        throw Unsupported("alias management");
    public string BuildRemoveAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation) =>
        throw Unsupported("alias management");
    public string BuildGenerateDkimCommand(DetectedMailBackend detected, string domain, PrivilegeEscalationMode elevation) =>
        throw Unsupported("DKIM generation");
    public string BuildFlushQueueCommand(DetectedMailBackend detected, PrivilegeEscalationMode elevation) =>
        throw Unsupported("queue management");
    public string BuildDeleteQueueItemCommand(DetectedMailBackend detected, string queueId, PrivilegeEscalationMode elevation) =>
        throw Unsupported("queue management");

    public string BuildLogsCommand(DetectedMailBackend detected, int lines, PrivilegeEscalationMode elevation)
    {
        int n = Math.Clamp(lines, 10, 2000);
        return PrivilegeElevation.Wrap(Lf(
            $"export LC_ALL=C LANG=C;\njournalctl --no-pager -n {n} -u stalwart-mail -u stalwart 2>&1\n"), elevation);
    }
}
