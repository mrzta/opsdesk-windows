namespace OpsDesk.Core.Abstractions;

public enum HostKeyDecision
{
    Trusted,
    TrustedNewHost,
    Mismatch
}

/// <summary>
/// Trust-on-first-use pinning of SSH host keys. The first key seen for host:port is pinned;
/// any later different key is a mismatch.
/// </summary>
public interface IKnownHostsStore
{
    string StoragePath { get; }

    HostKeyDecision Verify(string host, int port, string algorithm, string fingerprint);

    /// <summary>The currently pinned fingerprint for host:port, or null when none.</summary>
    string? GetFingerprint(string host, int port);

    /// <summary>Replaces (or creates) the pin after the user explicitly trusted a new key.</summary>
    void Pin(string host, int port, string algorithm, string fingerprint);

    bool Forget(string host, int port);
}
