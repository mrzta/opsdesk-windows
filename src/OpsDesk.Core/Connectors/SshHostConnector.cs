using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Models;
using OpsDesk.Core.Secrets;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace OpsDesk.Core.Connectors;

public sealed class SshDedicatedSession(SshClient client, SshJumpChain tunnel) : IDisposable
{
    private int _disposed;

    public SshClient Client { get; } = client;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { if (Client.IsConnected) Client.Disconnect(); } catch { }
        try { Client.Dispose(); } catch { }
        try { tunnel.Dispose(); } catch { }
    }
}

public sealed class SshHostConnector(ISecretProtector secretProtector) : IDisposable
{
    private int _disposed;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Sessions.Dispose();
        // The prompt gates are intentionally not disposed: a pending prompt may still be waiting on or releasing one.
        _sudoPromptGates.Clear();
    }

    /// <summary>Key files and auth methods are only needed during the handshake; release them (and their key material) afterwards.</summary>
    internal static void ReleaseAuth(ConnectionInfo info)
    {
        foreach (AuthenticationMethod method in info.AuthenticationMethods)
        {
            try
            {
                if (method is PrivateKeyAuthenticationMethod pk)
                {
                    foreach (object key in pk.KeyFiles)
                        (key as IDisposable)?.Dispose();
                }
                method.Dispose();
            }
            catch { /* best effort */ }
        }
    }

    /// <summary>
    /// SSH.NET applies one timeout to TCP connect, key exchange and authentication. Agent signing (hardware keys,
    /// 1Password approvals) and the interactive host-key prompt both need far longer than a plain handshake.
    /// </summary>
    public static TimeSpan HandshakeTimeout(HostAuthMethod method, bool hostKeyPromptPossible)
    {
        if (hostKeyPromptPossible) return HostKeyGuard.PromptTimeout + HostKeyGuard.AskGrace + TimeSpan.FromSeconds(15);
        return method == HostAuthMethod.SshAgent ? TimeSpan.FromSeconds(30) : TimeSpan.FromSeconds(12);
    }

    public static TimeSpan HandshakeTimeout(HostAuthMethod method) =>
        HandshakeTimeout(method, HostKeyGuard.Enabled && HostKeyGuard.ConfirmChange is not null);

    private static readonly TimeSpan TcpProbeTimeout = TimeSpan.FromSeconds(12);

    /// <summary>
    /// Timeout to use for the SSH handshake. The long host-key prompt allowance is only granted after a bounded TCP
    /// probe proves the endpoint is reachable, so unreachable hosts still fail within ~12 s.
    /// </summary>
    internal static async Task<TimeSpan> ResolveHandshakeTimeoutAsync(
        HostAuthMethod method, string host, int port, bool probe, CancellationToken ct, bool tunneled = false)
    {
        TimeSpan basic = HandshakeTimeout(method, false);
        TimeSpan extended = HandshakeTimeout(method);
        // A tunnel is already established, so TCP reachability is proven; only the handshake may need the prompt allowance.
        if (tunneled) return extended;
        if (!probe || extended <= basic) return basic;

        using TcpClient tcp = new();
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TcpProbeTimeout);
            await tcp.ConnectAsync(host, port, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new System.Net.Sockets.SocketException((int)SocketError.TimedOut);
        }

        return extended;
    }


    public SshSessionPool Sessions { get; } = new();

    public SudoPasswordCache SudoCache { get; } = new();

    public IKeePassLookup? KeePass { get; set; }

    public Func<HostConfig, CancellationToken, Task<string?>>? PromptForSudoPassword { get; set; }

    public Func<string, HostConfig?>? ResolveJumpHost { get; set; }

    private static string SessionKey(HostConfig h, string? secret)
    {
        // Fingerprint of the resolved credential so a changed KeePass/stored password never reuses the old session.
        string fingerprint = string.IsNullOrEmpty(secret)
            ? string.Empty
            : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(secret)), 0, 8);
        return $"{h.Hostname}|{h.Port}|{h.Username}|{h.AuthMethod}|{h.PrivateKeyPath}|{h.ProtectedSecret}|{h.KeePassEntry}|{h.ElevationMode}|{h.ProxyJump}|{fingerprint}";
    }

    private async Task<string?> ResolveSecretAsync(HostConfig host, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(host.KeePassEntry) && KeePass is not null)
            return await KeePass.GetPasswordAsync(host.KeePassEntry, ct);
        return secretProtector.Unprotect(host.ProtectedSecret);
    }

    public async Task<ConnectionInfo> BuildConnectionInfoAsync(HostConfig host, CancellationToken ct)
    {
        string? secret = await ResolveSecretAsync(host, ct).ConfigureAwait(false);
        return BuildConnectionInfo(host, secret);
    }

    public async Task<SshDedicatedSession> OpenSessionAsync(HostConfig host, CancellationToken ct = default)
    {
        (SshClient client, SshJumpChain chain) = await ConnectTargetAsync(host, ct).ConfigureAwait(false);
        return new SshDedicatedSession(client, chain);
    }

    private async Task<(SshClient Client, SshJumpChain Tunnel)> ConnectTargetAsync(HostConfig host, CancellationToken ct)
    {
        SshJumpChain chain = await SshJumpChain.ConnectAsync(
            host,
            BuildConnectionInfoAsync,
            ResolveJumpHost,
            ct).ConfigureAwait(false);

        try
        {
            bool viaJump = !string.IsNullOrWhiteSpace(host.ProxyJump);
            TimeSpan handshake = await ResolveHandshakeTimeoutAsync(
                host.AuthMethod, chain.EffectiveHost, chain.EffectivePort, !viaJump, ct, tunneled: viaJump).ConfigureAwait(false);
            ConnectionInfo baseInfo = await BuildConnectionInfoAsync(host, ct).ConfigureAwait(false);
            try
            {
                ConnectionInfo targetInfo = new(
                    chain.EffectiveHost,
                    chain.EffectivePort,
                    baseInfo.Username,
                    baseInfo.AuthenticationMethods.ToArray())
                {
                    Timeout = handshake
                };

                SshClient client = new(targetInfo) { KeepAliveInterval = TimeSpan.FromSeconds(15) };
                HostKeyGuard.Attach(client, host.Hostname.Trim(), host.Port > 0 ? host.Port : 22);
                try
                {
                    await client.ConnectAsync(ct).ConfigureAwait(false);
                    return (client, chain);
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            }
            finally
            {
                ReleaseAuth(baseInfo);
            }
        }
        catch
        {
            chain.Dispose();
            throw;
        }
    }

    private async Task<T> RunShared<T>(HostConfig host, Func<SshClient, T> work, CancellationToken ct)
    {
        string? secret = await ResolveSecretAsync(host, ct).ConfigureAwait(false);
        return await Sessions.RunAsync(
            host.Id,
            SessionKey(host, secret),
            async token =>
            {
                (SshClient client, SshJumpChain chain) = await ConnectTargetAsync(host, token).ConfigureAwait(false);
                return (client, (IDisposable?)chain);
            },
            work,
            ct);
    }

    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _sudoPromptGates = new();

    private async Task<string> ResolveSudoPasswordAsync(HostConfig host, CancellationToken ct)
    {
        string scope = SudoPasswordCache.ScopeOf(host);
        if (SudoCache.Get(host.Id, scope) is { } cached)
            return cached;

        // One prompt per host at a time; concurrent callers reuse the first answer.
        SemaphoreSlim gate = _sudoPromptGates.GetOrAdd(host.Id, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (SudoCache.Get(host.Id, scope) is { } again)
                return again;

            if (PromptForSudoPassword is null)
                throw new InvalidOperationException("Sudo password prompt is required for this host, but no interactive prompt is available.");

            string? entered = await PromptForSudoPassword(host, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(entered))
                throw new OperationCanceledException("Sudo elevation was cancelled.", ct);

            SudoCache.Set(host.Id, entered, scope);
            return entered;
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Returns the sudo password only after the SSH connection (and its host-key check) succeeded and the
    /// remote user is confirmed non-root; root sessions never see or receive the password.
    /// </summary>
    private async Task<string?> ResolveSudoIfNeededAsync(HostConfig host, string command, CancellationToken ct)
    {
        if (!PrivilegeElevation.NeedsSudoStdin(command, host.ElevationMode)) return null;
        string uid = await RunShared(host, client =>
        {
            using SshCommand idCmd = client.CreateCommand("id -u");
            idCmd.CommandTimeout = TimeSpan.FromSeconds(10);
            return idCmd.Execute();
        }, ct).ConfigureAwait(false);
        return uid.Trim() == "0" ? null : await ResolveSudoPasswordAsync(host, ct).ConfigureAwait(false);
    }

    private static (string StdOut, string StdErr, int ExitCode) RunCommand(
        SshClient client, string command, string? sudoPassword, TimeSpan timeout, CancellationToken ct)
    {
        using SshCommand cmd = client.CreateCommand(command.Replace("\r\n", "\n"));
        cmd.CommandTimeout = timeout;
        if (sudoPassword is null)
        {
            IAsyncResult plain = cmd.BeginExecute();
            using var plainReg = ct.Register(() => { try { cmd.CancelAsync(); } catch { } });
            string o = Finish(cmd, plain);
            ct.ThrowIfCancellationRequested();
            return (o, cmd.Error ?? string.Empty, cmd.ExitStatus ?? -1);
        }

        IAsyncResult ar = cmd.BeginExecute();
        using (Stream stdin = cmd.CreateInputStream())
        {
            byte[] pwBytes = Encoding.UTF8.GetBytes(sudoPassword + "\n");
            stdin.Write(pwBytes, 0, pwBytes.Length);
            stdin.Flush();
        }

        using var reg = ct.Register(() => { try { cmd.CancelAsync(); } catch { } });
        string stdoutText = Finish(cmd, ar);
        ct.ThrowIfCancellationRequested();
        return (stdoutText, cmd.Error ?? string.Empty, cmd.ExitStatus ?? -1);
    }

    /// <summary>Waits for a command that has started. From here on it must not run a second time, whatever happens to the connection.</summary>
    private static string Finish(SshCommand cmd, IAsyncResult running)
    {
        try { return cmd.EndExecute(running); }
        catch (Exception ex) when (SshSessionPool.IsConnectionFailure(ex)) { throw new CommandInterruptedException(ex); }
    }

    /// <summary>Uploads a secret-bearing script over stdin to a private temp file and runs it elevated by path only.</summary>
    private static (string StdOut, string StdErr, int ExitCode) RunStaged(
        SshClient client, HostConfig host, string script, string? sudoPassword, TimeSpan timeout, CancellationToken ct)
    {
        byte[] body = Encoding.UTF8.GetBytes(script);
        string remotePath;
        using (SshCommand stage = client.CreateCommand(PrivilegeElevation.StageCommand(body.Length)))
        {
            stage.CommandTimeout = timeout;
            IAsyncResult ar = stage.BeginExecute();
            using (Stream stdin = stage.CreateInputStream())
            {
                stdin.Write(body, 0, body.Length);
                stdin.Flush();
            }

            string result = stage.EndExecute(ar);
            remotePath = result.Trim();
            if ((stage.ExitStatus ?? -1) != 0 || remotePath.Length == 0)
                return (string.Empty, string.IsNullOrWhiteSpace(stage.Error) ? "Could not stage the script on the host." : stage.Error, stage.ExitStatus ?? -1);
        }

        string run = PrivilegeElevation.BuildStagedRunCommand(remotePath, host.ElevationMode);
        return RunCommand(client, run, sudoPassword, timeout, ct);
    }

    public async Task<HostMetrics> CollectMetricsAsync(HostConfig host, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            string nonce = ProbeNonce.Generate();
            string output = await RunShared(host, client =>
            {
                using SshCommand cmd = client.CreateCommand(LinuxMetricsParser.BuildProbeCommand(nonce));
                cmd.CommandTimeout = TimeSpan.FromSeconds(10);
                return cmd.Execute();
            }, ct);
            sw.Stop();

            if (string.IsNullOrWhiteSpace(output))
                return HostMetrics.Offline(host.Id, "SSH probe returned empty output.", sw.ElapsedMilliseconds);

            return LinuxMetricsParser.Parse(host.Id, output, sw.ElapsedMilliseconds, nonce);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return HostMetrics.Offline(host.Id, ex.Message, sw.ElapsedMilliseconds);
        }
    }

    private const int MaxFrameChars = 512 * 1024;

    public async IAsyncEnumerable<HostMetrics> StreamMetricsAsync(
        HostConfig host,
        TimeSpan interval,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        Stopwatch connectSw = Stopwatch.StartNew();
        (SshClient client, SshJumpChain jumpChain) = await ConnectTargetAsync(host, ct);
        connectSw.Stop();

        SshCommand? cmd = null;
        IAsyncResult? asyncResult = null;
        CancellationTokenRegistration cancelReg = default;
        StreamReader? reader = null;
        try
        {
            string nonce = ProbeNonce.Generate();
            string initMarker = LinuxMetricsParser.InitEndMarkerFor(nonce);
            string frameMarker = LinuxMetricsParser.FrameEndMarkerFor(nonce);
            string streamCmd = LinuxMetricsParser.BuildStreamCommand(interval.TotalSeconds, nonce);
            cmd = client.CreateCommand(streamCmd);
            asyncResult = cmd.BeginExecute();

            SshCommand activeCmd = cmd;
            cancelReg = ct.Register(() =>
            {
                try { activeCmd.CancelAsync(); } catch { }
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            });

            LinuxMetricsParser.StreamSessionState session = new(host.Id, connectSw.ElapsedMilliseconds, nonce);
            reader = new(cmd.OutputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

            StringBuilder buffer = new(2048);
            bool initialized = false;
            TimeSpan lineTimeout = TimeSpan.FromSeconds(Math.Max(45, interval.TotalSeconds * 5));

            while (!ct.IsCancellationRequested)
            {
                // A silently stalled session must end the stream (and reconnect) instead of hanging forever.
                string? line = await reader.ReadLineAsync(ct).AsTask().WaitAsync(lineTimeout, ct);
                if (line is null)
                    break;

                if (buffer.Length > MaxFrameChars)
                    throw new InvalidDataException("Metrics frame exceeded the size limit.");
                string trimmed = line.Trim();
                if (!initialized && trimmed == initMarker)
                {
                    session.ApplyInit(buffer.ToString());
                    buffer.Clear();
                    initialized = true;
                    continue;
                }

                if (trimmed == frameMarker)
                {
                    HostMetrics metrics = session.ParseFrame(buffer.ToString());
                    buffer.Clear();
                    yield return metrics;
                    continue;
                }

                buffer.AppendLine(line);
            }
        }
        finally
        {
            cancelReg.Dispose();
            try { cmd?.CancelAsync(); } catch { }
            try { if (cmd is not null && asyncResult?.IsCompleted == true) cmd.EndExecute(asyncResult); } catch { }
            reader?.Dispose();
            cmd?.Dispose();
            try { if (client.IsConnected) client.Disconnect(); } catch { }
                        try { client.Dispose(); } finally { jumpChain.Dispose(); }
        }
    }

    public async Task<HostAuditSnapshot> CollectAuditAsync(HostConfig host, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            string nonce = ProbeNonce.Generate();
            string auditCmd = PrivilegeElevation.Wrap(LinuxAuditParser.BuildAuditCommand(nonce), host.ElevationMode);
            string? sudoPassword = await ResolveSudoIfNeededAsync(host, auditCmd, ct);
            (string output, string auditErr, int auditExit) = await RunShared(
                host,
                client => RunCommand(client, auditCmd, sudoPassword, TimeSpan.FromSeconds(30), ct),
                ct);
            sw.Stop();

            if (sudoPassword is not null && PrivilegeElevation.IsSudoAuthFailure(auditExit, auditErr))
                SudoCache.Clear(host.Id);
            if (string.IsNullOrWhiteSpace(output))
                return HostAuditSnapshot.Failed(host.Id, "SSH deep audit returned empty output.", sw.ElapsedMilliseconds);

            return LinuxAuditParser.Parse(host.Id, output, sw.ElapsedMilliseconds, nonce);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return HostAuditSnapshot.Failed(host.Id, ex.Message, sw.ElapsedMilliseconds);
        }
    }

    public async Task<CommandExecutionResult> ExecuteCommandAsync(
        HostConfig host,
        string command,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            bool staged = PrivilegeElevation.IsStaged(command);
            string effective = staged ? PrivilegeElevation.BuildStagedRunCommand("/tmp/x", host.ElevationMode) : command;
            string? sudoPassword = await ResolveSudoIfNeededAsync(host, effective, ct);
            TimeSpan commandTimeout = timeout ?? TimeSpan.FromSeconds(30);

            (string stdout, string stderr, int exitCode) = await RunShared(host, client =>
                staged
                    ? RunStaged(client, host, PrivilegeElevation.StagedBody(command), sudoPassword, commandTimeout, ct)
                    : RunCommand(client, command, sudoPassword, commandTimeout, ct), ct);
            sw.Stop();

            if (sudoPassword is not null && PrivilegeElevation.IsSudoAuthFailure(exitCode, stderr))
                SudoCache.Clear(host.Id);

            return new CommandExecutionResult(exitCode == 0, exitCode, stdout, stderr, sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new CommandExecutionResult(false, -1, string.Empty, Fleet.Reachability.Explain(ex.Message), sw.ElapsedMilliseconds);
        }
    }

    public async IAsyncEnumerable<string> StreamCommandLinesAsync(
        HostConfig host,
        string command,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (PrivilegeElevation.IsStaged(command))
            throw new NotSupportedException("Secret-bearing staged scripts cannot be streamed; run them with ExecuteCommandAsync.");

        (SshClient client, SshJumpChain jumpChain) = await ConnectTargetAsync(host, ct);

        SshCommand? cmd = null;
        IAsyncResult? asyncResult = null;
        CancellationTokenRegistration cancelReg = default;
        StreamReader? reader = null;
        string? sudoPassword = null;
        try
        {
            // Connection and host-key check are done; only now ask for (or reuse) the sudo password.
            if (PrivilegeElevation.NeedsSudoStdin(command, host.ElevationMode))
            {
                using (SshCommand idCmd = client.CreateCommand("id -u"))
                {
                    idCmd.CommandTimeout = TimeSpan.FromSeconds(10);
                    if (idCmd.Execute().Trim() != "0")
                        sudoPassword = await ResolveSudoPasswordAsync(host, ct);
                }
            }

            cmd = client.CreateCommand(command.Replace("\r\n", "\n"));
            asyncResult = cmd.BeginExecute();

            if (sudoPassword is not null)
            {
                using Stream stdin = cmd.CreateInputStream();
                byte[] pwBytes = Encoding.UTF8.GetBytes(sudoPassword + "\n");
                stdin.Write(pwBytes, 0, pwBytes.Length);
                stdin.Flush();
            }

            SshCommand activeCmd = cmd;
            cancelReg = ct.Register(() =>
            {
                try { activeCmd.CancelAsync(); } catch { }
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            });

            reader = new(cmd.OutputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

            while (!ct.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync(ct);
                if (line is null)
                    break;
                yield return line;
            }
        }
        finally
        {
            cancelReg.Dispose();
            try { cmd?.CancelAsync(); } catch { }
            try
            {
                if (cmd is not null && asyncResult?.IsCompleted == true)
                    cmd.EndExecute(asyncResult);
            }
            catch { }
            if (cmd is not null && sudoPassword is not null && PrivilegeElevation.IsSudoAuthFailure(cmd.ExitStatus ?? 0, cmd.Error))
                SudoCache.Clear(host.Id);
            reader?.Dispose();
            cmd?.Dispose();
            try { if (client.IsConnected) client.Disconnect(); } catch { }
            try { client.Dispose(); } finally { jumpChain.Dispose(); }
        }
    }

    /// <summary>Outcome of <see cref="StreamStagedCommandLinesAsync"/>, filled in once the stream ends.</summary>
    public sealed class StreamStatus
    {
        /// <summary>-1 until the remote exit status is known (stays -1 on timeout or failure).</summary>
        public int ExitCode { get; internal set; } = -1;
        public bool TimedOut { get; internal set; }
        public string StdErr { get; internal set; } = string.Empty;
    }

    /// <summary>
    /// Streams a secret-bearing staged script (see <see cref="PrivilegeElevation.WrapStaged"/>) on its own dedicated
    /// SSH session, so long jobs neither block nor depend on the shared telemetry session. The body travels over stdin
    /// into a private temp file; only its path appears on the command line.
    /// </summary>
    public async IAsyncEnumerable<string> StreamStagedCommandLinesAsync(
        HostConfig host,
        string stagedCommand,
        TimeSpan timeout,
        StreamStatus status,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (!PrivilegeElevation.IsStaged(stagedCommand))
            throw new ArgumentException("Command is not a staged script.", nameof(stagedCommand));
        if (PrivilegeElevation.NeedsSudoStdin(PrivilegeElevation.BuildStagedRunCommand("/tmp/x", host.ElevationMode), host.ElevationMode))
            throw new NotSupportedException("Streaming staged scripts does not support sudo password prompts.");

        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        CancellationToken token = timeoutCts.Token;

        (SshClient client, SshJumpChain jumpChain) = await ConnectTargetAsync(host, token).ConfigureAwait(false);

        SshCommand? cmd = null;
        IAsyncResult? asyncResult = null;
        CancellationTokenRegistration cancelReg = default;
        StreamReader? reader = null;
        try
        {
            byte[] body = Encoding.UTF8.GetBytes(PrivilegeElevation.StagedBody(stagedCommand));
            string remotePath;
            using (SshCommand stage = client.CreateCommand(PrivilegeElevation.StageCommand(body.Length)))
            {
                stage.CommandTimeout = TimeSpan.FromSeconds(30);
                IAsyncResult stageAr = stage.BeginExecute();
                using (Stream stdin = stage.CreateInputStream())
                {
                    stdin.Write(body, 0, body.Length);
                    stdin.Flush();
                }

                remotePath = stage.EndExecute(stageAr).Trim();
                if ((stage.ExitStatus ?? -1) != 0 || remotePath.Length == 0)
                {
                    status.ExitCode = stage.ExitStatus ?? -1;
                    status.StdErr = string.IsNullOrWhiteSpace(stage.Error) ? "Could not stage the script on the host." : stage.Error;
                    yield break;
                }
            }

            cmd = client.CreateCommand(PrivilegeElevation.BuildStagedRunCommand(remotePath, host.ElevationMode));
            asyncResult = cmd.BeginExecute();

            SshCommand activeCmd = cmd;
            cancelReg = token.Register(() =>
            {
                try { activeCmd.CancelAsync(); } catch { }
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            });

            reader = new(cmd.OutputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

            while (!ct.IsCancellationRequested)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    status.TimedOut = true;
                    break;
                }

                if (line is null) break;
                yield return line;
            }
        }
        finally
        {
            cancelReg.Dispose();
            if (!token.IsCancellationRequested)
            {
                try { asyncResult?.AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(2)); } catch { }
            }
            try { cmd?.CancelAsync(); } catch { }
            try
            {
                if (cmd is not null && asyncResult?.IsCompleted == true)
                {
                    cmd.EndExecute(asyncResult);
                    status.ExitCode = cmd.ExitStatus ?? -1;
                    status.StdErr = cmd.Error ?? string.Empty;
                }
            }
            catch { }
            reader?.Dispose();
            cmd?.Dispose();
            try { if (client.IsConnected) client.Disconnect(); } catch { }
            try { client.Dispose(); } finally { jumpChain.Dispose(); }
        }
    }

    public async Task<ConnectionTestResult> TestConnectionAsync(HostConfig host, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            string output = await RunShared(host, client =>
            {
                using SshCommand cmd = client.CreateCommand("hostname && uname -sr");
                cmd.CommandTimeout = TimeSpan.FromSeconds(6);
                return cmd.Execute();
            }, ct);
            sw.Stop();
            string summary = string.Join(" — ", output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
            return new ConnectionTestResult(true, $"Connected ({sw.ElapsedMilliseconds} ms): {summary}", sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new ConnectionTestResult(false, Fleet.Reachability.Explain(ex.Message), sw.ElapsedMilliseconds, ConnectionSteps.Classify(ex));
        }
    }

    private static ConnectionInfo BuildConnectionInfo(HostConfig host, string? secret)
    {
        if (string.IsNullOrWhiteSpace(host.Hostname))
            throw new InvalidOperationException("Hostname is required.");
        if (string.IsNullOrWhiteSpace(host.Username))
            throw new InvalidOperationException("Username is required.");

        AuthenticationMethod[] authMethods = host.AuthMethod switch
        {
            HostAuthMethod.Password => BuildPasswordAndKeyboardAuth(host.Username.Trim(), secret ?? string.Empty),
            HostAuthMethod.PrivateKey => [BuildPrivateKeyAuth(host.Username.Trim(), host.PrivateKeyPath, secret)],
            HostAuthMethod.SshAgent => [new PrivateKeyAuthenticationMethod(host.Username.Trim(), SshAgentKeySource.Connect(preferredKey: PreferredAgentKey(host)))],
            _ => throw new NotSupportedException($"Unsupported auth method: {host.AuthMethod}")
        };

        return new ConnectionInfo(host.Hostname.Trim(), host.Port > 0 ? host.Port : 22, host.Username.Trim(), authMethods)
        {
            Timeout = HandshakeTimeout(host.AuthMethod, false)
        };
    }

    /// <summary>Per-host ssh-agent identity preference: explicit fingerprint wins, legacy PrivateKeyPath comment falls back.</summary>
    public static string? PreferredAgentKey(HostConfig host) =>
        string.IsNullOrWhiteSpace(host.AgentKeyFingerprint) ? host.PrivateKeyPath : host.AgentKeyFingerprint;

    public static AuthenticationMethod[] BuildPasswordAndKeyboardAuth(string username, string password)
    {
        PasswordAuthenticationMethod pwd = new(username, password);
        KeyboardInteractiveAuthenticationMethod kbd = new(username);
        kbd.AuthenticationPrompt += (_, args) =>
        {
            foreach (AuthenticationPrompt prompt in args.Prompts)
            {
                // Never hand the password to OTP/token/other prompts.
                if (prompt.Request?.Contains("password", StringComparison.OrdinalIgnoreCase) == true)
                    prompt.Response = password;
                else
                    prompt.Response = string.Empty;
            }
        };
        return [pwd, kbd];
    }

    private const int MaxKeysPerHandshake = 5;

    public static PrivateKeyAuthenticationMethod BuildPrivateKeyAuth(
        string username,
        string keyPathSpec,
        string? passphrase,
        string? sshDirectoryOverride = null)
    {
        string spec = keyPathSpec?.Trim() ?? string.Empty;
        bool isAuto = spec.Length == 0 || spec.Equals(SshKeyScanner.AutoTryPath, StringComparison.OrdinalIgnoreCase);

        if (isAuto)
        {
            string sshDir = sshDirectoryOverride ?? SshKeyScanner.DefaultSshDirectory;
            List<LocalSshKey> discovered = SshKeyScanner.ScanDirectory(sshDir);
            if (discovered.Count == 0)
            {
                throw new FileNotFoundException(
                    $"No SSH private keys were found in '{sshDir}'. Pick a key file or switch to Password authentication.");
            }

            var loaded = new List<IPrivateKeySource>(MaxKeysPerHandshake);
            bool skippedEncrypted = false;

            foreach (LocalSshKey k in discovered)
            {
                if (loaded.Count >= MaxKeysPerHandshake) break;
                if (k.IsEncrypted && string.IsNullOrEmpty(passphrase))
                {
                    skippedEncrypted = true;
                    continue;
                }

                try
                {
                    PrivateKeyFile kf = string.IsNullOrEmpty(passphrase)
                        ? new PrivateKeyFile(k.FullPath)
                        : new PrivateKeyFile(k.FullPath, passphrase);
                    loaded.Add(kf);
                }
                catch (SshPassPhraseNullOrEmptyException) { skippedEncrypted = true; }
                catch (SshException) when (k.IsEncrypted) { skippedEncrypted = true; }
                catch (InvalidOperationException) { /* unsupported key cipher/format; try remaining keys */ }
            }

            if (loaded.Count == 0)
            {
                if (skippedEncrypted)
                {
                    throw new InvalidOperationException(
                        "Only passphrase-protected SSH key(s) were found in ~/.ssh. Edit the host to pick the specific key and enter its passphrase (or KeePass entry).");
                }
                throw new InvalidOperationException("None of the SSH private keys in ~/.ssh could be loaded.");
            }

            return new PrivateKeyAuthenticationMethod(username, loaded.ToArray());
        }

        string[] rawPaths = spec.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (rawPaths.Length == 1)
        {
            string expandedPath = ExpandUserPath(rawPaths[0]);
            if (!File.Exists(expandedPath))
                throw new FileNotFoundException($"SSH private key not found at '{expandedPath}'.", expandedPath);

            try
            {
                PrivateKeyFile keyFile = string.IsNullOrEmpty(passphrase)
                    ? new PrivateKeyFile(expandedPath)
                    : new PrivateKeyFile(expandedPath, passphrase);
                return new PrivateKeyAuthenticationMethod(username, keyFile);
            }
            catch (SshPassPhraseNullOrEmptyException)
            {
                throw new InvalidOperationException($"SSH key '{rawPaths[0]}' is passphrase-protected. Enter its passphrase or KeePass entry in Edit Host.");
            }
        }

        var multiLoaded = new List<IPrivateKeySource>(MaxKeysPerHandshake);
        Exception? lastError = null;
        foreach (string raw in rawPaths)
        {
            if (multiLoaded.Count >= MaxKeysPerHandshake) break;
            string expanded = ExpandUserPath(raw);
            if (!File.Exists(expanded)) continue;
            try
            {
                PrivateKeyFile kf = string.IsNullOrEmpty(passphrase)
                    ? new PrivateKeyFile(expanded)
                    : new PrivateKeyFile(expanded, passphrase);
                multiLoaded.Add(kf);
            }
            catch (Exception ex) { lastError = ex; }
        }

        if (multiLoaded.Count == 0)
        {
            if (lastError is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(lastError).Throw();
            throw new FileNotFoundException($"None of the configured SSH private keys were found ({spec}).");
        }

        return new PrivateKeyAuthenticationMethod(username, multiLoaded.ToArray());
    }

    public static string ExpandUserPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        string trimmed = path.Trim();
        if (trimmed.StartsWith("~/", StringComparison.Ordinal) || trimmed.StartsWith(@"~\", StringComparison.Ordinal))
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return Path.Combine(home, trimmed[2..]);
        }

        return Environment.ExpandEnvironmentVariables(trimmed);
    }
}
