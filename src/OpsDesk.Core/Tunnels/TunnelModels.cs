namespace OpsDesk.Core.Tunnels;

public enum TunnelDirection
{
    Local,
    Remote,
    /// <summary>SOCKS5 dynamic forward (-D).</summary>
    Dynamic
}

public enum TunnelStatus
{
    Stopped,
    Starting,
    Active,
    Reconnecting,
    Error
}

public sealed class TunnelConfig
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public Guid HostId { get; set; }
    public TunnelDirection Direction { get; set; } = TunnelDirection.Local;
    public string BindAddress { get; set; } = "127.0.0.1";
    public int LocalPort { get; set; }
    public string RemoteHost { get; set; } = "127.0.0.1";
    public int RemotePort { get; set; }
    public bool AutoReconnect { get; set; } = true;
    public string LaunchUrlScheme { get; set; } = "http";
    public string LaunchPath { get; set; } = "/";

    /// <summary>User confirmed that a non-loopback bind address is intentional.</summary>
    public bool NonLoopbackAcknowledged { get; set; }

    public TunnelConfig Clone() => new()
    {
        Id = Id,
        Name = Name,
        HostId = HostId,
        Direction = Direction,
        BindAddress = BindAddress,
        LocalPort = LocalPort,
        RemoteHost = RemoteHost,
        RemotePort = RemotePort,
        AutoReconnect = AutoReconnect,
        LaunchUrlScheme = LaunchUrlScheme,
        LaunchPath = LaunchPath,
        NonLoopbackAcknowledged = NonLoopbackAcknowledged
    };

    public string DisplaySpec(int? activeBoundPort = null)
    {
        string bind = string.IsNullOrWhiteSpace(BindAddress) ? "127.0.0.1" : BindAddress.Trim();
        string remote = string.IsNullOrWhiteSpace(RemoteHost) ? "127.0.0.1" : RemoteHost.Trim();
        int shownPort = activeBoundPort is > 0 ? activeBoundPort.Value : LocalPort;
        return Direction switch
        {
            TunnelDirection.Local => $"-L {bind}:{shownPort} → {remote}:{RemotePort}",
            TunnelDirection.Dynamic => $"-D {bind}:{shownPort} (SOCKS5)",
            _ => $"-R {bind}:{RemotePort} → {remote}:{LocalPort}"
        };
    }
}

public sealed record TunnelRuntimeState(
    Guid TunnelId,
    TunnelStatus Status,
    int BoundPort,
    DateTimeOffset? ConnectedSince,
    int ReconnectCount,
    long RequestCount,
    string? LastError,
    int FailedAttempts = 0,
    DateTimeOffset? NextRetryAt = null)
{
    public static TunnelRuntimeState Stopped(Guid tunnelId, string? error = null) =>
        new(tunnelId, error is null ? TunnelStatus.Stopped : TunnelStatus.Error, 0, null, 0, 0, error);
}
