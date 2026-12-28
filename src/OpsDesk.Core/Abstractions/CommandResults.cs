namespace OpsDesk.Core.Abstractions;

public enum ConnectionStage
{
    Reach = 0,
    HostKey = 1,
    Auth = 2,
    Probe = 3
}

/// <param name="FailedStage">Where a failed test stopped; null when unknown (the UI then shows only the message).</param>
public sealed record ConnectionTestResult(bool Success, string Message, long LatencyMs, ConnectionStage? FailedStage = null);

public sealed record CommandExecutionResult(
    bool Success,
    int ExitCode,
    string StdOut,
    string StdErr,
    long DurationMs)
{
    /// <summary>The command never ran, because the server could not be reached. An empty answer then says nothing about the server.</summary>
    public bool NotReached => !Success && ExitCode == -1 && string.IsNullOrWhiteSpace(StdOut);

    public string CombinedOutput
    {
        get
        {
            if (string.IsNullOrWhiteSpace(StdErr)) return StdOut;
            if (string.IsNullOrWhiteSpace(StdOut)) return StdErr;
            return $"{StdOut.TrimEnd()}{Environment.NewLine}{Environment.NewLine}--- STDERR ---{Environment.NewLine}{StdErr}";
        }
    }
}
