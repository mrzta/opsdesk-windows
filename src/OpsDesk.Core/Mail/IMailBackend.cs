using OpsDesk.Core.Models;

namespace OpsDesk.Core.Mail;

public interface IMailBackend
{
    string Id { get; }
    string DisplayName { get; }
    string BuildInventoryProbe(DetectedMailBackend detected, PrivilegeEscalationMode elevation);
    MailServerInventory ParseInventory(string output, DetectedMailBackend detected);
    string BuildAddAccountScript(DetectedMailBackend detected, string email, string password, string? quota, PrivilegeEscalationMode elevation);
    string BuildChangePasswordScript(DetectedMailBackend detected, string email, string newPassword, PrivilegeEscalationMode elevation);
    string BuildDeleteAccountScript(DetectedMailBackend detected, string email, bool deleteMaildir, PrivilegeEscalationMode elevation);
    string BuildSetQuotaScript(DetectedMailBackend detected, string email, string quota, PrivilegeEscalationMode elevation);
    string BuildSuspendAccountScript(DetectedMailBackend detected, string email, bool suspend, PrivilegeEscalationMode elevation);
    string BuildAddAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation);
    string BuildRemoveAliasScript(DetectedMailBackend detected, string alias, string destination, PrivilegeEscalationMode elevation);
    string BuildGenerateDkimCommand(DetectedMailBackend detected, string domain, PrivilegeEscalationMode elevation);
    string BuildFlushQueueCommand(DetectedMailBackend detected, PrivilegeEscalationMode elevation);
    string BuildDeleteQueueItemCommand(DetectedMailBackend detected, string queueId, PrivilegeEscalationMode elevation);
    string BuildLogsCommand(DetectedMailBackend detected, int lines, PrivilegeEscalationMode elevation);
}
