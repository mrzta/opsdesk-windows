using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using Renci.SshNet;

namespace OpsDesk.Core.Terminal;

public enum PtyKey
{
    Enter,
    Tab,
    Backspace,
    Delete,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    CtrlC,
    CtrlD,
    CtrlZ,
    CtrlL,
    Insert,
    BackTab,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12
}

/// <summary>
/// Interactive <c>xterm-256color</c> PTY SSH session backed by <see cref="ShellStream"/> and
/// <see cref="AnsiTerminalBuffer"/>.
/// </summary>
public sealed class PtySession : IDisposable
{
    private readonly SshDedicatedSession _session;
    private readonly ShellStream _stream;
    private readonly CancellationTokenSource _cts = new();
    private readonly Lock _writeGate = new();
    private int _disposed;
    private int _closedRaised;

    public Guid HostId { get; }
    public string HostName { get; }
    public AnsiTerminalBuffer Buffer { get; }
    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && _session.Client.IsConnected;

    public event Action? Updated;
    public event Action<string>? TitleChanged;
    private readonly object _closedGate = new();
    private Action<string?>? _closed;
    private bool _closedDone;
    private string? _closedReason;

    /// <summary>Late subscribers of an already-closed session are invoked immediately.</summary>
    public event Action<string?>? Closed
    {
        add
        {
            bool replay;
            string? reason;
            lock (_closedGate)
            {
                replay = _closedDone;
                reason = _closedReason;
                if (!replay) _closed += value;
            }
            if (replay) value?.Invoke(reason);
        }
        remove
        {
            lock (_closedGate) _closed -= value;
        }
    }

    private PtySession(HostConfig host, SshDedicatedSession session, ShellStream stream, int cols, int rows)
    {
        HostId = host.Id;
        HostName = host.Name;
        _session = session;
        _stream = stream;
        Buffer = new AnsiTerminalBuffer(cols, rows);
        Buffer.TitleChanged += t => TitleChanged?.Invoke(t);
        Buffer.Reply += text => SendRaw(text);
        _stream.Closed += (_, _) => RaiseClosed("Shell closed.");
        _stream.ErrorOccurred += (_, e) => RaiseClosed(e.Exception.Message);
        _ = Task.Run(ReadLoopAsync);
    }

    public static async Task<PtySession> OpenAsync(
        HostConfig host,
        Func<HostConfig, CancellationToken, Task<SshDedicatedSession>> openSession,
        int cols = 100,
        int rows = 30,
        CancellationToken ct = default)
    {
        int clampedCols = Math.Clamp(cols, 10, 400);
        int clampedRows = Math.Clamp(rows, 4, 200);
        SshDedicatedSession session = await openSession(host, ct).ConfigureAwait(false);
        try
        {
            ShellStream stream = session.Client.CreateShellStream(
                "xterm-256color",
                (uint)clampedCols,
                (uint)clampedRows,
                (uint)(clampedCols * 8),
                (uint)(clampedRows * 16),
                65536);
            AppLog.Info("Terminal", LogEvents.ActionOk, $"Opened PTY session to '{host.Name}' ({clampedCols}x{clampedRows}).");
            return new PtySession(host, session, stream, clampedCols, clampedRows);
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    public static byte[] EncodeKey(PtyKey key) => EncodeKey(key, applicationCursor: false);

    public static byte[] EncodeKey(PtyKey key, bool applicationCursor)
    {
        string cursorLead = applicationCursor ? "\x1bO" : "\x1b[";
        string? seq = key switch
        {
            PtyKey.Up => cursorLead + "A",
            PtyKey.Down => cursorLead + "B",
            PtyKey.Right => cursorLead + "C",
            PtyKey.Left => cursorLead + "D",
            PtyKey.Home => cursorLead + "H",
            PtyKey.End => cursorLead + "F",
            PtyKey.Delete => "\x1b[3~",
            PtyKey.Insert => "\x1b[2~",
            PtyKey.PageUp => "\x1b[5~",
            PtyKey.PageDown => "\x1b[6~",
            PtyKey.BackTab => "\x1b[Z",
            PtyKey.F1 => "\x1bOP",
            PtyKey.F2 => "\x1bOQ",
            PtyKey.F3 => "\x1bOR",
            PtyKey.F4 => "\x1bOS",
            PtyKey.F5 => "\x1b[15~",
            PtyKey.F6 => "\x1b[17~",
            PtyKey.F7 => "\x1b[18~",
            PtyKey.F8 => "\x1b[19~",
            PtyKey.F9 => "\x1b[20~",
            PtyKey.F10 => "\x1b[21~",
            PtyKey.F11 => "\x1b[23~",
            PtyKey.F12 => "\x1b[24~",
            _ => null
        };
        if (seq is not null) return Encoding.ASCII.GetBytes(seq);

        return key switch
        {
            PtyKey.Enter => [(byte)'\r'],
            PtyKey.Tab => [(byte)'\t'],
            PtyKey.Backspace => [0x7F],
            PtyKey.Escape => [0x1B],
            PtyKey.CtrlC => [0x03],
            PtyKey.CtrlD => [0x04],
            PtyKey.CtrlL => [0x0C],
            PtyKey.CtrlZ => [0x1A],
            _ => []
        };
    }

    /// <summary>Bytes for Ctrl+letter (A-Z), Ctrl+Space and Ctrl+[ \ ] ^ _; empty when not a control combination.</summary>
    public static byte[] EncodeControl(char c)
    {
        char u = char.ToUpperInvariant(c);
        if (u is >= 'A' and <= 'Z') return [(byte)(u - 'A' + 1)];
        return u switch
        {
            ' ' or '@' => [0x00],
            '[' => [0x1B],
            '\\' => [0x1C],
            ']' => [0x1D],
            '^' => [0x1E],
            '_' => [0x1F],
            _ => []
        };
    }

    /// <summary>Wraps pasted text in bracketed-paste markers when enabled, stripping any embedded end marker.</summary>
    public static byte[] EncodePaste(string text, bool bracketed)
    {
        string normalized = text.Replace("\r\n", "\r").Replace('\n', '\r');
        normalized = StripControls(normalized);
        if (bracketed)
            normalized = "\x1b[200~" + normalized + "\x1b[201~";
        return Encoding.UTF8.GetBytes(normalized);
    }

    // Whole escape sequences go first (so "\e[201~" leaves nothing behind), then any stray C0/C1 control except \t \r \n.
    private static readonly System.Text.RegularExpressions.Regex EscapeSequences = new(
        "\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)?|\x1b[P^_X][^\x1b]*(\x1b\\\\)?|\x1b[ -/]*[0-~]?",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static string StripControls(string s)
    {
        s = EscapeSequences.Replace(s, string.Empty);
        StringBuilder sb = new(s.Length);
        foreach (char c in s)
        {
            if (c == '\t' || c == '\r' || c == '\n') sb.Append(c);
            else if (c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f)) continue;
            else sb.Append(c);
        }

        return sb.ToString();
    }

    public void SendPaste(string text)
    {
        if (string.IsNullOrEmpty(text) || Volatile.Read(ref _disposed) != 0) return;
        SendBytes(EncodePaste(text, Buffer.BracketedPasteEnabled));
    }

    public void SendControl(char c)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        byte[] bytes = EncodeControl(c);
        if (bytes.Length > 0) SendBytes(bytes);
    }

    /// <summary>Sends ESC followed by the text (Alt+key / Meta).</summary>
    public void SendAlt(string text)
    {
        if (string.IsNullOrEmpty(text) || Volatile.Read(ref _disposed) != 0) return;
        SendBytes(Encoding.UTF8.GetBytes("\x1b" + text));
    }

    public void SendRaw(string text)
    {
        if (string.IsNullOrEmpty(text) || Volatile.Read(ref _disposed) != 0) return;
        SendBytes(Encoding.UTF8.GetBytes(text));
    }

    public void SendText(string text)
    {
        if (string.IsNullOrEmpty(text) || Volatile.Read(ref _disposed) != 0) return;
        byte[] bytes = Encoding.UTF8.GetBytes(text.Replace("\r\n", "\r").Replace('\n', '\r'));
        SendBytes(bytes);
    }

    public void SendKey(PtyKey key)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        byte[] bytes = EncodeKey(key, Buffer.ApplicationCursorKeys);
        if (bytes.Length > 0) SendBytes(bytes);
    }

    public void Resize(int cols, int rows)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        int c = Math.Clamp(cols, 10, 400);
        int r = Math.Clamp(rows, 4, 200);
        Buffer.Resize(c, r);
        try
        {
            lock (_writeGate)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                _stream.ChangeWindowSize((uint)c, (uint)r, (uint)(c * 8), (uint)(r * 16));
            }
        }
        catch { }
    }

    private void SendBytes(byte[] bytes)
    {
        try
        {
            lock (_writeGate)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                _stream.Write(bytes, 0, bytes.Length);
                _stream.Flush();
            }
        }
        catch (Exception ex)
        {
            if (Volatile.Read(ref _disposed) == 0) RaiseClosed(ex.Message);
        }
    }

    private async Task ReadLoopAsync()
    {
        byte[] byteBuf = new byte[8192];
        char[] charBuf = new char[Encoding.UTF8.GetMaxCharCount(byteBuf.Length)];
        Decoder decoder = Encoding.UTF8.GetDecoder();
        string? closeReason = null;
        CancellationToken token = _cts.Token;

        try
        {
            while (!token.IsCancellationRequested)
            {
                int read = await _stream.ReadAsync(byteBuf.AsMemory(), token).ConfigureAwait(false);
                if (read <= 0)
                {
                    closeReason = "Remote shell ended.";
                    break;
                }

                int chars = decoder.GetChars(byteBuf, 0, read, charBuf, 0, flush: false);
                if (chars > 0)
                {
                    Buffer.Feed(charBuf.AsSpan(0, chars));
                    Updated?.Invoke();
                }
            }
        }
        catch (OperationCanceledException)
        {
            closeReason = null;
        }
        catch (Exception ex)
        {
            closeReason = Volatile.Read(ref _disposed) != 0 ? null : ex.Message;
        }
        finally
        {
            if (closeReason is not null)
                RaiseClosed(closeReason);
            _cts.Dispose();
        }
    }

    private void RaiseClosed(string? reason)
    {
        if (Interlocked.Exchange(ref _closedRaised, 1) != 0) return;
        Action<string?>? handlers;
        lock (_closedGate)
        {
            _closedReason = reason;
            _closedDone = true;
            handlers = _closed;
        }
        handlers?.Invoke(reason);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        // Disposing the stream first unblocks any write stuck on a dead connection; never wait on _writeGate here.
        try { _stream.Dispose(); } catch { }
        _session.Dispose();
    }
}
