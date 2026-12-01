namespace OpsDesk.Core.Models;

/// <summary>
/// A host that has never been reached (typically a wrong port or credentials) is "unverified": it keeps being polled
/// so it can become verified, but it produces no Offline alerts, history samples or deep audits until it first answers.
/// </summary>
public static class HostVerification
{
    public static bool IsVerified(HostConfig host) => !host.Unverified;

    /// <summary>The first online sample verifies a host.</summary>
    public static bool ShouldVerify(HostConfig host, HostMetrics metrics) => host.Unverified && metrics.IsOnline;

    /// <summary>Whether a sample may feed alerts and history. Online samples always may (they verify the host).</summary>
    public static bool ShouldTrack(HostConfig host, HostMetrics metrics) => !host.Unverified || metrics.IsOnline;

    /// <summary>Identity of what a connection test proves: where we connect and how we authenticate.</summary>
    public static string EndpointKey(HostConfig host) => string.Join('|',
        host.ConnectionMode,
        host.Hostname.Trim().ToLowerInvariant(),
        host.Port,
        host.Username.Trim(),
        host.AuthMethod,
        host.PrivateKeyPath,
        host.AgentKeyFingerprint,
        host.KeePassEntry,
        host.ProxyJump,
        host.AgentEndpoint);

    public static bool EndpointChanged(HostConfig before, HostConfig after) => EndpointKey(before) != EndpointKey(after);

    /// <summary>
    /// Decides the flag when a host is saved. A passed connection test for exactly this endpoint verifies it; a new
    /// host or a changed endpoint without one is unverified; an untouched endpoint keeps its current state.
    /// </summary>
    public static bool ResolveUnverified(HostConfig? previous, HostConfig saved, bool verifiedByTest)
    {
        if (verifiedByTest) return false;
        if (previous is null) return true;
        return EndpointChanged(previous, saved) || previous.Unverified;
    }
}
