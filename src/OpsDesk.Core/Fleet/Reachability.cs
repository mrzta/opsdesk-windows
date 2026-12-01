namespace OpsDesk.Core.Fleet;

public enum ReachabilityCause
{
    Unknown,
    Reconnecting,
    HostKeyChanged,
    AuthFailed,
    TimedOut,
    Refused,
    NameNotFound
}

/// <summary>Why a host is not delivering metrics, in words an operator can act on.</summary>
public readonly record struct Reachability(ReachabilityCause Cause, string Title, string Hint)
{
    /// <summary>A dropped live stream that is being retried; usually transient, so it is not treated as an outage.</summary>
    public bool IsTransient => Cause == ReachabilityCause.Reconnecting;

    public static Reachability Classify(string? error)
    {
        string e = error ?? string.Empty;

        if (Has(e, "Reconnecting") || Has(e, "stream disconnected"))
            return new(ReachabilityCause.Reconnecting, "Disconnected · reconnecting", "The live stream dropped and is being retried.");
        if (Has(e, "host key"))
            return new(ReachabilityCause.HostKeyChanged, "Host key changed · connection blocked", "Open the host to trust the new key, or leave it blocked if you did not expect a change.");
        if (Has(e, "Permission denied") || Has(e, "authentication") || Has(e, "auth fail"))
            return new(ReachabilityCause.AuthFailed, "Authentication failed", "The server rejected the credentials. Check the username, password or key.");
        if (Has(e, "actively refused") || Has(e, "Connection refused"))
            return new(ReachabilityCause.Refused, "Connection refused", "Nothing is accepting connections on this port. Check the SSH port and that sshd is running.");
        if (Has(e, "No such host") || Has(e, "name or service not known") || Has(e, "could not be resolved") || Has(e, "host is unknown"))
            return new(ReachabilityCause.NameNotFound, "Host name not found", "DNS could not resolve this host name. Check the address.");
        if (Has(e, "timed out") || Has(e, "did not properly respond") || Has(e, "timeout"))
            return new(ReachabilityCause.TimedOut, "Unreachable · timed out", "No reply. The host may be down, or a firewall is dropping the connection.");

        return new(ReachabilityCause.Unknown, "Offline", string.IsNullOrWhiteSpace(e) ? "No details were reported." : e.Trim());
    }

    private static bool Has(string text, string needle) => text.Contains(needle, StringComparison.OrdinalIgnoreCase);
}
