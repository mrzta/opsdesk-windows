using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

/// <summary>Read-only security probe shared by the Security page and the Overview's "Scan all".</summary>
public static class SecurityScanner
{
    public static async Task<(SecurityReport? Report, string? Error)> ScanAsync(HostCardViewModel host)
    {
        string nonce = ProbeNonce.Generate();
        string cmd = RemoteActionCommands.Elevate(SecurityProbe.BuildCommand(nonce), host.Config.ElevationMode);
        CommandExecutionResult result = await App.ViewModel.ExecuteHostCommandAsync(host, "Security scan", cmd, false, TimeSpan.FromSeconds(45));
        if (!result.StdOut.Contains(SecurityProbe.EndMarker(nonce)))
            return (null, string.IsNullOrWhiteSpace(result.StdErr) ? "no output" : result.StdErr.Trim());

        SecurityReport report = SecurityAdvisor.Evaluate(SecurityParser.Parse(result.StdOut, nonce));
        App.SecurityPosture.Update(host.Id, report);
        return (report, null);
    }

    /// <summary>Prefills (never sends) a prompt in AI Ops so the user can review what leaves the machine.</summary>
    public static string? PendingAiPrompt { get; set; }

    public static string FindingPrompt(string hostName, SecurityFinding f) =>
        $"On host \"{hostName}\" a security scan flagged: {f.Title} (severity {f.Severity}). {f.Detail}\n" +
        "Explain the risk, how to verify it read-only, and the safest fix. Do not run anything.";

    public static string AgeText(DateTimeOffset at)
    {
        TimeSpan d = DateTimeOffset.Now - at;
        return d.TotalMinutes < 1 ? "just now" : d.TotalHours < 1 ? $"{(int)d.TotalMinutes}m ago" : d.TotalDays < 1 ? $"{(int)d.TotalHours}h ago" : $"{(int)d.TotalDays}d ago";
    }
}
