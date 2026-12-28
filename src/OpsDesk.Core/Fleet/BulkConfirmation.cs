using OpsDesk.Core.Models;

namespace OpsDesk.Core.Fleet;

/// <summary>One target row of the bulk-run confirmation: who OpsDesk will connect as and with what privilege.</summary>
public sealed record BulkTargetRow(string Host, string Endpoint, string User, string Auth, string Privilege);

public static class BulkConfirmation
{
    /// <summary>A single host needs only a normal confirm; several hosts require typing the host count.</summary>
    public static bool RequiresTypedCount(int hostCount) => hostCount > 1;

    public static bool TokenMatches(string? typed, int hostCount) =>
        string.Equals(typed?.Trim(), hostCount.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);

    public static BulkTargetRow Describe(HostConfig host) => new(
        host.Name,
        host.Port == 22 ? host.Hostname : $"{host.Hostname}:{host.Port}",
        host.Username,
        host.AuthMethod switch
        {
            HostAuthMethod.Password => "password",
            HostAuthMethod.SshAgent => "ssh-agent",
            _ => "key"
        },
        host.ElevationMode switch
        {
            PrivilegeEscalationMode.SudoNoPass => "sudo (no password)",
            PrivilegeEscalationMode.SudoPrompt => "sudo (asks password)",
            PrivilegeEscalationMode.Doas => "doas",
            _ => "none (as login user)"
        });
}
