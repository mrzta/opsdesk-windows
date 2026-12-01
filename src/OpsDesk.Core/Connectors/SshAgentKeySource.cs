using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Logging;
using Renci.SshNet;
using Renci.SshNet.Security;

namespace OpsDesk.Core.Connectors;

public sealed record AgentIdentity(byte[] KeyBlob, string KeyType, string Comment, string FingerprintSha256);

/// <summary>
/// Minimal OpenSSH agent protocol client targeting Windows OpenSSH Agent (\\.\pipe\openssh-ssh-agent)
/// so 1Password, Bitwarden, KeeAgent and YubiKey/FIDO2 keys work without raw private key files.
/// </summary>
public static class SshAgentClient
{
    public const string DefaultPipeName = "openssh-ssh-agent";

    private const byte SshAgentFailure = 5;
    private const byte SshAgentcRequestIdentities = 11;
    private const byte SshAgentIdentitiesAnswer = 12;
    private const byte SshAgentcSignRequest = 13;
    private const byte SshAgentSignResponse = 14;

    private const int DefaultConnectTimeoutMs = 1500;
    private const int DefaultIoTimeoutMs = 3000;
    private const int DefaultSignTimeoutMs = 30000;
    private const int MaxPacketBytes = 1024 * 1024;

    public static IReadOnlyList<AgentIdentity> TryListIdentities(
        string pipeName = DefaultPipeName,
        Func<Stream>? streamFactory = null)
    {
        try
        {
            return ListIdentities(pipeName, streamFactory);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or IOException or InvalidDataException)
        {
            AppLog.Write(AppLogLevel.Debug, "SshAgent", LogEvents.ActionFailed, $"OpenSSH agent lookup skipped: {ex.Message}");
            return [];
        }
    }

    public static async Task<IReadOnlyList<AgentIdentity>> TryListIdentitiesAsync(
        string pipeName = DefaultPipeName,
        Func<Stream>? streamFactory = null,
        CancellationToken ct = default)
    {
        try
        {
            return await ListIdentitiesAsync(pipeName, streamFactory, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return [];
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or IOException or InvalidDataException)
        {
            AppLog.Write(AppLogLevel.Debug, "SshAgent", LogEvents.ActionFailed, $"OpenSSH agent async lookup skipped: {ex.Message}");
            return [];
        }
    }

    /// <summary>Blocking convenience wrapper (hops to the thread pool, so it cannot deadlock a UI context). Prefer <see cref="ListIdentitiesAsync"/>; do not call from the UI thread.</summary>
    public static IReadOnlyList<AgentIdentity> ListIdentities(
        string pipeName = DefaultPipeName,
        Func<Stream>? streamFactory = null) =>
        Task.Run(() => ListIdentitiesAsync(pipeName, streamFactory, CancellationToken.None)).GetAwaiter().GetResult();

    public static async Task<IReadOnlyList<AgentIdentity>> ListIdentitiesAsync(
        string pipeName = DefaultPipeName,
        Func<Stream>? streamFactory = null,
        CancellationToken ct = default)
    {
        using Stream stream = await OpenStreamAsync(pipeName, streamFactory, ct).ConfigureAwait(false);
        await WritePacketWithTimeoutAsync(stream, [SshAgentcRequestIdentities], DefaultIoTimeoutMs, ct).ConfigureAwait(false);
        byte[] reply = await ReadPacketWithTimeoutAsync(stream, DefaultIoTimeoutMs, ct).ConfigureAwait(false);

        if (reply.Length == 0 || reply[0] == SshAgentFailure)
            throw new InvalidOperationException("OpenSSH Agent rejected the identity listing request.");
        if (reply[0] != SshAgentIdentitiesAnswer)
            throw new InvalidDataException($"Unexpected OpenSSH Agent reply opcode: {reply[0]}.");

        int offset = 1;
        uint count = ReadUInt32(reply, ref offset);
        if (count > 256)
            throw new InvalidDataException($"OpenSSH Agent returned an unexpected key count ({count}).");

        var list = new List<AgentIdentity>((int)count);
        for (uint i = 0; i < count; i++)
        {
            byte[] blob = ReadByteString(reply, ref offset);
            string comment = ReadUtf8String(reply, ref offset);
            string keyType = ParseKeyType(blob);
            string fp = Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');
            list.Add(new AgentIdentity(blob, keyType, comment, fp));
        }

        return list;
    }

    /// <summary>Synchronous because the SSH agent auth callback is sync. Bounded by timeoutMs; never call from the UI thread.</summary>
    internal static byte[] Sign(
        byte[] keyBlob,
        byte[] data,
        uint flags,
        string pipeName = DefaultPipeName,
        Func<Stream>? streamFactory = null,
        int timeoutMs = DefaultSignTimeoutMs)
    {
        int totalBody = 1 + 4 + keyBlob.Length + 4 + data.Length + 4;
        byte[] packet = new byte[totalBody];
        int offset = 0;
        packet[offset++] = SshAgentcSignRequest;
        WriteByteString(packet, ref offset, keyBlob);
        WriteByteString(packet, ref offset, data);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(offset, 4), flags);

        Task<byte[]> task = Task.Run(async () =>
        {
            using Stream stream = await OpenStreamAsync(pipeName, streamFactory, CancellationToken.None).ConfigureAwait(false);
            await WritePacketWithTimeoutAsync(stream, packet, timeoutMs, CancellationToken.None).ConfigureAwait(false);
            byte[] reply = await ReadPacketWithTimeoutAsync(stream, timeoutMs, CancellationToken.None).ConfigureAwait(false);
            if (reply.Length == 0 || reply[0] == SshAgentFailure)
                throw new InvalidOperationException("OpenSSH Agent refused to sign with the selected key (check hardware/approval prompt).");
            if (reply[0] != SshAgentSignResponse)
                throw new InvalidDataException($"Unexpected OpenSSH Agent sign reply opcode: {reply[0]}.");

            int ro = 1;
            return ReadByteString(reply, ref ro);
        });
        if (!task.Wait(TimeSpan.FromMilliseconds(Math.Max(timeoutMs, 1000) + 5000)))
            throw new TimeoutException("OpenSSH Agent sign timed out (check hardware key approval).");
        return task.GetAwaiter().GetResult();
    }

    internal static string ParseKeyType(byte[] keyBlob)
    {
        if (keyBlob.Length < 4) return string.Empty;
        int offset = 0;
        uint len = ReadUInt32(keyBlob, ref offset);
        if (len == 0 || len > 128 || offset + len > keyBlob.Length) return string.Empty;
        return Encoding.ASCII.GetString(keyBlob, offset, (int)len);
    }

    private static async Task<Stream> OpenStreamAsync(string pipeName, Func<Stream>? streamFactory, CancellationToken ct)
    {
        if (streamFactory is not null) return streamFactory();

        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(DefaultConnectTimeoutMs);
            await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
            return pipe;
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException or IOException or UnauthorizedAccessException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            throw new InvalidOperationException(
                $@"Windows OpenSSH Agent pipe (\\.\pipe\{pipeName}) is not reachable. Start ssh-agent, 1Password, Bitwarden or KeeAgent and load a key.",
                ex);
        }
    }

    private static async Task WritePacketWithTimeoutAsync(Stream stream, byte[] body, int timeoutMs, CancellationToken ct)
    {
        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)body.Length);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);
        using CancellationTokenRegistration closeReg = timeoutCts.Token.Register(() =>
        {
            try { stream.Dispose(); } catch { }
        });

        try
        {
            await stream.WriteAsync(header, timeoutCts.Token).AsTask().WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            await stream.WriteAsync(body, timeoutCts.Token).AsTask().WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeoutCts.Token).WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && (timeoutCts.IsCancellationRequested || ex is ObjectDisposedException))
        {
            throw new TimeoutException($"OpenSSH Agent write timed out after {timeoutMs} ms.", ex);
        }
    }

    private static async Task<byte[]> ReadPacketWithTimeoutAsync(Stream stream, int timeoutMs, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);
        using CancellationTokenRegistration closeReg = timeoutCts.Token.Register(() =>
        {
            try { stream.Dispose(); } catch { }
        });

        try
        {
            byte[] lenBuf = new byte[4];
            await ReadExactAsync(stream, lenBuf, 0, 4, timeoutCts.Token).ConfigureAwait(false);
            uint len = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
            if (len == 0 || len > MaxPacketBytes)
                throw new InvalidDataException($"Invalid OpenSSH Agent packet length ({len}).");

            byte[] body = new byte[(int)len];
            await ReadExactAsync(stream, body, 0, (int)len, timeoutCts.Token).ConfigureAwait(false);
            return body;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && (timeoutCts.IsCancellationRequested || ex is ObjectDisposedException))
        {
            throw new TimeoutException($"OpenSSH Agent read timed out after {timeoutMs} ms.", ex);
        }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
    {
        int remaining = count;
        while (remaining > 0)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, remaining), ct).AsTask().WaitAsync(ct).ConfigureAwait(false);
            if (read == 0)
                throw new EndOfStreamException("OpenSSH Agent closed the pipe unexpectedly.");
            offset += read;
            remaining -= read;
        }
    }

    private static uint ReadUInt32(byte[] buf, ref int offset)
    {
        if (offset + 4 > buf.Length) throw new EndOfStreamException("Truncated OpenSSH Agent frame.");
        uint value = BinaryPrimitives.ReadUInt32BigEndian(buf.AsSpan(offset, 4));
        offset += 4;
        return value;
    }

    private static byte[] ReadByteString(byte[] buf, ref int offset)
    {
        uint len = ReadUInt32(buf, ref offset);
        if (len > MaxPacketBytes || offset + len > buf.Length)
            throw new EndOfStreamException("Truncated OpenSSH Agent string.");
        byte[] result = new byte[(int)len];
        Buffer.BlockCopy(buf, offset, result, 0, (int)len);
        offset += (int)len;
        return result;
    }

    private static string ReadUtf8String(byte[] buf, ref int offset) =>
        Encoding.UTF8.GetString(ReadByteString(buf, ref offset));

    private static void WriteByteString(byte[] dest, ref int offset, byte[] value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(dest.AsSpan(offset, 4), (uint)value.Length);
        offset += 4;
        Buffer.BlockCopy(value, 0, dest, offset, value.Length);
        offset += value.Length;
    }
}

/// <summary>
/// Exposes all keys currently loaded in Windows OpenSSH Agent (or an injected stream factory) as <see cref="IPrivateKeySource"/> instances for SSH.NET.
/// </summary>
public sealed class SshAgentKeySource : IPrivateKeySource
{
    public IReadOnlyCollection<HostAlgorithm> HostKeyAlgorithms { get; }

    public SshAgentKeySource(
        AgentIdentity identity,
        string pipeName = SshAgentClient.DefaultPipeName,
        Func<Stream>? streamFactory = null)
    {
        var algos = new List<HostAlgorithm>();
        if (string.Equals(identity.KeyType, "ssh-rsa", StringComparison.Ordinal))
        {
            // Modern OpenSSH servers deprecate SHA-1 ssh-rsa in favour of rsa-sha2-512 / rsa-sha2-256.
            algos.Add(new AgentHostAlgorithm("rsa-sha2-512", identity.KeyBlob, 4, pipeName, streamFactory));
            algos.Add(new AgentHostAlgorithm("rsa-sha2-256", identity.KeyBlob, 2, pipeName, streamFactory));
            algos.Add(new AgentHostAlgorithm("ssh-rsa", identity.KeyBlob, 0, pipeName, streamFactory));
        }
        else if (!string.IsNullOrWhiteSpace(identity.KeyType))
        {
            algos.Add(new AgentHostAlgorithm(identity.KeyType, identity.KeyBlob, 0, pipeName, streamFactory));
        }

        HostKeyAlgorithms = algos.AsReadOnly();
    }

    /// <summary>OpenSSH servers default to MaxAuthTries 6, so offering every agent key locks users with many keys out.</summary>
    public const int MaxOfferedKeys = 5;

    public static IPrivateKeySource[] Connect(
        string pipeName = SshAgentClient.DefaultPipeName,
        Func<Stream>? streamFactory = null,
        string? preferredKey = null,
        int maxKeys = MaxOfferedKeys)
    {
        IReadOnlyList<AgentIdentity> ids = SshAgentClient.ListIdentities(pipeName, streamFactory);
        if (ids.Count == 0)
        {
            throw new InvalidOperationException(
                $@"Windows OpenSSH Agent (\\.\pipe\{pipeName}) has no loaded identities. Add a key (ssh-add / 1Password / Bitwarden / KeeAgent) and retry.");
        }

        return SelectIdentities(ids, preferredKey, maxKeys)
            .Select(id => (IPrivateKeySource)new SshAgentKeySource(id, pipeName, streamFactory))
            .Where(src => src.HostKeyAlgorithms.Count > 0)
            .ToArray();
    }

    /// <summary>
    /// Puts the identity matching <paramref name="preferredKey"/> (SHA256 fingerprint, comment or key file name) first, then caps
    /// the list by total algorithm probes: an RSA key is offered with three signature algorithms, every other key with one.
    /// </summary>
    public static IReadOnlyList<AgentIdentity> SelectIdentities(IReadOnlyList<AgentIdentity> ids, string? preferredKey, int maxKeys)
    {
        string spec = preferredKey?.Trim() ?? string.Empty;
        IEnumerable<AgentIdentity> ordered = spec.Length == 0
            ? ids
            : ids.Where(i => Matches(i, spec)).Concat(ids.Where(i => !Matches(i, spec)));

        int budget = Math.Max(1, maxKeys);
        int used = 0;
        List<AgentIdentity> result = [];
        foreach (AgentIdentity id in ordered)
        {
            if (string.IsNullOrWhiteSpace(id.KeyType)) continue;
            int cost = ProbeCost(id);
            if (result.Count > 0 && used + cost > budget) continue;
            result.Add(id);
            used += cost;
            if (used >= budget) break;
        }

        return result;
    }

    internal static int ProbeCost(AgentIdentity id) =>
        string.Equals(id.KeyType, "ssh-rsa", StringComparison.Ordinal) ? 3 : 1;

    private static string StripFingerprintPrefix(string s) =>
        s.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase) ? s[7..] : s;

    private static bool Matches(AgentIdentity id, string spec)
    {
        if (!string.IsNullOrEmpty(id.FingerprintSha256)
            && string.Equals(StripFingerprintPrefix(id.FingerprintSha256.Trim()), StripFingerprintPrefix(spec), StringComparison.Ordinal))
            return true;
        if (string.IsNullOrWhiteSpace(id.Comment)) return false;
        if (string.Equals(id.Comment.Trim(), spec, StringComparison.OrdinalIgnoreCase)) return true;
        string specName = FileNameOf(spec);
        return specName.Length > 0 && string.Equals(FileNameOf(id.Comment.Trim()), specName, StringComparison.OrdinalIgnoreCase);
    }

    private static string FileNameOf(string path)
    {
        int idx = path.LastIndexOfAny(['/', '\\']);
        return idx >= 0 ? path[(idx + 1)..] : path;
    }

    private sealed class AgentHostAlgorithm(
        string name,
        byte[] keyBlob,
        uint signFlags,
        string pipeName,
        Func<Stream>? streamFactory) : HostAlgorithm(name)
    {
        public override byte[] Data => keyBlob;

        public override byte[] Sign(byte[] data) =>
            SshAgentClient.Sign(keyBlob, data, signFlags, pipeName, streamFactory);

        public override bool VerifySignature(byte[] data, byte[] signature) => false;
    }
}
