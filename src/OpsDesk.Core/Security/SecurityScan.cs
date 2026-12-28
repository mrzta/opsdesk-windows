using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Security;

public enum FindingSeverity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public sealed record Remediation(string Title, string Description, string Script, bool Risky = false);

public sealed record SecurityFinding(
    string Id,
    FindingSeverity Severity,
    string Title,
    string Detail,
    int Penalty,
    IReadOnlyList<Remediation> Fixes);

/// <param name="Facts">What the scan found. Only the core reads it.</param>
public sealed record SecurityReport(JsonElement Facts, IReadOnlyList<SecurityFinding> Findings, int Score, string Grade, DateTimeOffset ScannedAt);

/// <summary>The read-only scan of a host. Its findings, score and fixes come from the Rust core.</summary>
public static class SecurityScan
{
    /// <summary>Every line of the output starts with the nonce, so nothing on the host can fake a result.</summary>
    public static string Command(string nonce, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        SecurityCore.Command("scanCommand", elevation, new() { ["nonce"] = ProbeNonce.Validate(nonce) });

    /// <summary>Null when the scan did not finish.</summary>
    public static SecurityReport? Read(string? output, string nonce, DateTimeOffset now) =>
        SecurityCore.Call("report", new() { ["output"] = output, ["nonce"] = nonce, ["now"] = SecurityCore.Time(now) }, SecurityCoreJson.Default.SecurityReport);
}
