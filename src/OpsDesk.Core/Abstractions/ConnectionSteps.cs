using System.IO;
using System.Net.Sockets;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;

namespace OpsDesk.Core.Abstractions;

public enum ConnectionStepState
{
    Passed,
    Failed,
    /// <summary>Not attempted because an earlier step failed.</summary>
    NotReached,
    /// <summary>The failing step is not known.</summary>
    Unknown
}

public static class ConnectionSteps
{
    public static readonly ConnectionStage[] Order = [ConnectionStage.Reach, ConnectionStage.HostKey, ConnectionStage.Auth, ConnectionStage.Probe];

    /// <summary>Per-step outcome for a test result, indexed by <see cref="ConnectionStage"/>.</summary>
    public static ConnectionStepState[] Resolve(ConnectionTestResult result)
    {
        ConnectionStepState[] states = new ConnectionStepState[Order.Length];
        if (result.Success)
        {
            Array.Fill(states, ConnectionStepState.Passed);
            return states;
        }

        if (result.FailedStage is not { } failed)
        {
            Array.Fill(states, ConnectionStepState.Unknown);
            return states;
        }

        for (int i = 0; i < states.Length; i++)
            states[i] = i < (int)failed ? ConnectionStepState.Passed : i == (int)failed ? ConnectionStepState.Failed : ConnectionStepState.NotReached;
        return states;
    }

    /// <summary>Maps an SSH connection exception to the step it stopped at; null when it cannot be told.</summary>
    public static ConnectionStage? Classify(Exception ex)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
        {
            if (e is SshConnectionException { DisconnectReason: DisconnectReason.HostKeyNotVerifiable }) return ConnectionStage.HostKey;
            if (e is SshAuthenticationException or SshPassPhraseNullOrEmptyException or FileNotFoundException) return ConnectionStage.Auth;
            if (e is SocketException or TimeoutException or SshOperationTimeoutException or ProxyException or SshConnectionException
                or FormatException or InvalidOperationException) return ConnectionStage.Reach;
        }

        return ex is SshException ? ConnectionStage.Probe : null;
    }
}
