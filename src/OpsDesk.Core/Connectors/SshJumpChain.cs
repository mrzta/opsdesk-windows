using System.Globalization;
using OpsDesk.Core.Models;
using Renci.SshNet;

namespace OpsDesk.Core.Connectors;

public sealed record JumpHop(string Host, int Port, string Username)
{
    /// <summary>True when the ProxyJump token spelled the port/user out (otherwise they are defaults a saved host may override).</summary>
    public bool PortExplicit { get; init; }
    public bool UserExplicit { get; init; }
}

/// <summary>
/// Establishes an ordered chain of SSH bastion tunnels (ProxyJump) using ephemeral 127.0.0.1 local forwards
/// and enforces <see cref="HostKeyGuard"/> against each logical bastion host and port.
/// </summary>
public sealed class SshJumpChain : IDisposable
{
    private readonly List<SshClient> _clients = [];
    private readonly List<ForwardedPortLocal> _forwards = [];

    public string EffectiveHost { get; }
    public int EffectivePort { get; }

    private SshJumpChain(string effectiveHost, int effectivePort)
    {
        EffectiveHost = effectiveHost;
        EffectivePort = effectivePort;
    }

    public static List<JumpHop> ParseHops(string? proxyJump, string defaultUser)
    {
        var hops = new List<JumpHop>();
        if (string.IsNullOrWhiteSpace(proxyJump) || proxyJump.Trim().Equals("none", StringComparison.OrdinalIgnoreCase)) return hops;

        string fallbackUser = string.IsNullOrWhiteSpace(defaultUser) ? "root" : defaultUser.Trim();
        foreach (string rawPart in proxyJump.Split(',', StringSplitOptions.TrimEntries))
        {
            if (string.IsNullOrWhiteSpace(rawPart))
                throw new FormatException("ProxyJump contains an empty hop.");

            string token = rawPart;
            string user = fallbackUser;
            bool userExplicit = false;
            bool portExplicit = false;
            int atIdx = token.IndexOf('@');
            if (atIdx >= 0)
            {
                user = token[..atIdx].Trim();
                token = token[(atIdx + 1)..].Trim();
                userExplicit = true;
                if (string.IsNullOrEmpty(user))
                    throw new FormatException($"ProxyJump hop '{rawPart}' has an empty username before '@'.");
            }

            string host;
            int port = 22;
            if (token.StartsWith('['))
            {
                int close = token.IndexOf(']');
                if (close <= 1)
                    throw new FormatException($"ProxyJump hop '{rawPart}' has malformed IPv6 brackets.");
                host = token[1..close].Trim();
                string tail = token[(close + 1)..].Trim();
                if (tail.Length > 0)
                {
                    if (!tail.StartsWith(':') || !int.TryParse(tail[1..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) || port is < 1 or > 65535)
                        throw new FormatException($"ProxyJump hop '{rawPart}' has an invalid SSH port.");
                    portExplicit = true;
                }
            }
            else
            {
                int colonIdx = token.IndexOf(':');
                if (colonIdx >= 0)
                {
                    if (token.IndexOf(':', colonIdx + 1) >= 0)
                        throw new FormatException($"Wrap IPv6 jump host in brackets in '{rawPart}', e.g. [::1]:22.");
                    host = token[..colonIdx].Trim();
                    string portStr = token[(colonIdx + 1)..].Trim();
                    if (!int.TryParse(portStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) || port is < 1 or > 65535)
                        throw new FormatException($"ProxyJump hop '{rawPart}' has an invalid SSH port '{portStr}'.");
                    portExplicit = true;
                }
                else
                {
                    host = token.Trim();
                }
            }

            if (string.IsNullOrWhiteSpace(host) || host.Contains(' ') || host.Any(char.IsControl))
                throw new FormatException($"ProxyJump hop '{rawPart}' has an invalid hostname.");

            hops.Add(new JumpHop(host, port, user) { PortExplicit = portExplicit, UserExplicit = userExplicit });
        }

        return hops;
    }

    public static async Task<SshJumpChain> ConnectAsync(
        HostConfig target,
        Func<HostConfig, CancellationToken, Task<ConnectionInfo>> buildConnectionInfo,
        Func<string, HostConfig?>? resolveJumpHost,
        CancellationToken ct)
    {
        int targetPort = target.Port > 0 ? target.Port : 22;
        List<JumpHop> hops = ParseHops(target.ProxyJump, target.Username);
        if (hops.Count == 0)
            return new SshJumpChain(target.Hostname.Trim(), targetPort);

        var chain = new SshJumpChain("127.0.0.1", 0);
        try
        {
            // Resolve every hop first so each forward targets the saved host's real endpoint, not the alias token.
            List<HostConfig> hopConfigs = hops.Select(h => ResolveHopConfig(h, target, resolveJumpHost)).ToList();
            string HopHost(int i) => hopConfigs[i].Hostname.Trim();
            int HopPort(int i) => hopConfigs[i].Port > 0 ? hopConfigs[i].Port : 22;

            string connectHost = HopHost(0);
            int connectPort = HopPort(0);

            for (int i = 0; i < hops.Count; i++)
            {
                HostConfig hopConfig = hopConfigs[i];
                // Only the first hop is a direct TCP endpoint; later hops are local forwards.
                TimeSpan handshake = await SshHostConnector.ResolveHandshakeTimeoutAsync(
                    hopConfig.AuthMethod, connectHost, connectPort, i == 0, ct, tunneled: i > 0).ConfigureAwait(false);
                ConnectionInfo rawInfo = await buildConnectionInfo(hopConfig, ct).ConfigureAwait(false);
                try
                {
                    ConnectionInfo tunneledInfo = new(
                        connectHost,
                        connectPort,
                        rawInfo.Username,
                        rawInfo.AuthenticationMethods.ToArray())
                    {
                        Timeout = handshake
                    };

                    var connecting = new SshClient(tunneledInfo) { KeepAliveInterval = TimeSpan.FromSeconds(15) };
                    HostKeyGuard.Attach(connecting, HopHost(i), HopPort(i));
                    try
                    {
                        await connecting.ConnectAsync(ct).ConfigureAwait(false);
                        chain._clients.Add(connecting);
                    }
                    catch
                    {
                        connecting.Dispose();
                        throw;
                    }
                }
                finally
                {
                    SshHostConnector.ReleaseAuth(rawInfo);
                }

                SshClient hopClient = chain._clients[^1];
                string nextHost = i + 1 < hops.Count ? HopHost(i + 1) : target.Hostname.Trim();
                int nextPort = i + 1 < hops.Count ? HopPort(i + 1) : targetPort;

                var forward = new ForwardedPortLocal("127.0.0.1", 0, nextHost, (uint)nextPort);
                hopClient.AddForwardedPort(forward);
                forward.Start();
                chain._forwards.Add(forward);

                connectHost = "127.0.0.1";
                connectPort = (int)forward.BoundPort;
            }

            return new TransferableJumpChain(chain, connectHost, connectPort).Unwrap();
        }
        catch
        {
            chain.Dispose();
            throw;
        }
    }

    private sealed class TransferableJumpChain
    {
        private readonly SshJumpChain _chain;
        public TransferableJumpChain(SshJumpChain source, string host, int port)
        {
            _chain = new SshJumpChain(host, port);
            _chain._clients.AddRange(source._clients);
            _chain._forwards.AddRange(source._forwards);
            source._clients.Clear();
            source._forwards.Clear();
        }
        public SshJumpChain Unwrap() => _chain;
    }

    private static HostConfig ResolveHopConfig(
        JumpHop hop,
        HostConfig target,
        Func<string, HostConfig?>? resolveJumpHost)
    {
        HostConfig? matched = resolveJumpHost?.Invoke(hop.Host);
        if (matched is not null)
        {
            HostConfig cloned = matched.Clone();
            if (hop.UserExplicit && !string.IsNullOrWhiteSpace(hop.Username)) cloned.Username = hop.Username;
            if (string.IsNullOrWhiteSpace(cloned.Hostname)) cloned.Hostname = hop.Host;
            if (hop.PortExplicit || cloned.Port <= 0) cloned.Port = hop.Port;
            cloned.ProxyJump = null;
            return cloned;
        }

        // If the target host uses Password auth, avoid blindly sending target's password to an unlisted bastion;
        // try SSH Agent / auto local keys unless target itself already uses key/agent auth.
        HostAuthMethod fallbackAuth = target.AuthMethod == HostAuthMethod.Password
            ? HostAuthMethod.PrivateKey
            : target.AuthMethod;

        return new HostConfig
        {
            Name = hop.Host,
            Hostname = hop.Host,
            Port = hop.Port,
            Username = hop.Username,
            AuthMethod = fallbackAuth,
            PrivateKeyPath = target.AuthMethod == HostAuthMethod.Password
                ? Discovery.SshKeyScanner.AutoTryPath
                : target.PrivateKeyPath,
            ProtectedSecret = target.AuthMethod == HostAuthMethod.Password ? null : target.ProtectedSecret,
            KeePassEntry = target.AuthMethod == HostAuthMethod.Password ? null : target.KeePassEntry
        };
    }

    public void Dispose()
    {
        for (int i = _forwards.Count - 1; i >= 0; i--)
        {
            try { if (_forwards[i].IsStarted) _forwards[i].Stop(); } catch { }
            try { _forwards[i].Dispose(); } catch { }
        }
        _forwards.Clear();

        for (int i = _clients.Count - 1; i >= 0; i--)
        {
            try { if (_clients[i].IsConnected) _clients[i].Disconnect(); } catch { }
            try { _clients[i].Dispose(); } catch { }
        }
        _clients.Clear();
    }
}
