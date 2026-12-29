using System.Text.Json;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Terminal;

public readonly record struct TerminalSpan(string Text, uint FgRgb, uint BgRgb, bool Bold, bool Inverse);

/// <summary>WinUI/.NET adapter for the Rust-native VT100/ANSI terminal screen and scrollback buffer.</summary>
public sealed class AnsiTerminalBuffer : IDisposable
{
    public const uint DefaultColor = 0xFF000000;

    private readonly Lock _gate = new();
    private readonly RustCore.TerminalHandle _handle;
    private int _cols;
    private int _rows;
    private bool _disposed;

    public bool ApplicationCursorKeys { get { lock (_gate) { return !_disposed && RustCore.TerminalApplicationCursorKeys(_handle); } } }
    public bool BracketedPasteEnabled { get { lock (_gate) { return !_disposed && RustCore.TerminalBracketedPaste(_handle); } } }
    public bool CursorVisible { get { lock (_gate) { return !_disposed && RustCore.TerminalCursorVisible(_handle); } } }
    public bool IsAlternateScreen { get { lock (_gate) { return !_disposed && RustCore.TerminalAlternateScreen(_handle); } } }
    public int Columns { get { lock (_gate) return _cols; } }
    public int Rows { get { lock (_gate) return _rows; } }
    public string WindowTitle { get; private set; } = string.Empty;

    public event Action<string>? Reply;
    public event Action<string>? TitleChanged;

    public AnsiTerminalBuffer(int cols = 80, int rows = 24)
    {
        _cols = Math.Clamp(cols, 10, 400);
        _rows = Math.Clamp(rows, 4, 200);
        _handle = RustCore.TerminalCreate(_cols, _rows);
        if (_handle.IsInvalid)
            throw new InvalidOperationException("Rust terminal native core could not allocate the buffer.");
    }

    public void Resize(int cols, int rows)
    {
        int newCols = Math.Clamp(cols, 10, 400);
        int newRows = Math.Clamp(rows, 4, 200);
        lock (_gate)
        {
            if (_disposed) return;
            if (newCols == _cols && newRows == _rows) return;
            RustCore.TerminalResize(_handle, newCols, newRows);
            _cols = newCols;
            _rows = newRows;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (!_disposed) RustCore.TerminalClear(_handle);
        }
    }

    public void Feed(string text)
    {
        if (!string.IsNullOrEmpty(text)) Feed(text.AsSpan());
    }

    public void Feed(ReadOnlySpan<char> text)
    {
        if (text.IsEmpty) return;
        string? reply = null;
        string? title = null;
        lock (_gate)
        {
            if (_disposed) return;
            string events = RustCore.TerminalFeed(_handle, text.ToString());
            try
            {
                using JsonDocument document = JsonDocument.Parse(events);
                JsonElement root = document.RootElement;
                if (root.TryGetProperty("reply", out JsonElement replyElement))
                    reply = replyElement.GetString();
                if (root.TryGetProperty("title", out JsonElement titleElement))
                    title = titleElement.GetString();
            }
            catch (JsonException) { }
        }
        if (reply is not null) Reply?.Invoke(reply);
        if (title is not null)
        {
            WindowTitle = title;
            TitleChanged?.Invoke(title);
        }
    }

    public string RenderVisibleText()
    {
        lock (_gate)
        {
            if (_disposed) return string.Empty;
            return RustCore.TerminalRenderVisible(_handle);
        }
    }

    public string RenderAllText()
    {
        lock (_gate)
        {
            if (_disposed) return string.Empty;
            return RustCore.TerminalRenderAll(_handle);
        }
    }

    /// <summary>How many lines there are above the screen. A full-screen program has none.</summary>
    public int HistoryLines { get { lock (_gate) return _disposed ? 0 : RustCore.TerminalHistory(_handle); } }

    /// <param name="back">How many lines above the end the view is.</param>
    public IReadOnlyList<IReadOnlyList<TerminalSpan>> GetVisibleRowSpans(bool showCursor = false, int back = 0)
    {
        lock (_gate)
        {
            if (_disposed) return [];
            string json = RustCore.TerminalSpans(_handle, back, showCursor);
            try
            {
                using JsonDocument document = JsonDocument.Parse(json);
                var rows = new List<IReadOnlyList<TerminalSpan>>(document.RootElement.GetArrayLength());
                foreach (JsonElement row in document.RootElement.EnumerateArray())
                {
                    var spans = new List<TerminalSpan>();
                    foreach (JsonElement item in row.EnumerateArray())
                    {
                        spans.Add(new TerminalSpan(
                            item.GetProperty("text").GetString() ?? string.Empty,
                            item.GetProperty("fgRgb").GetUInt32(),
                            item.GetProperty("bgRgb").GetUInt32(),
                            item.GetProperty("bold").GetBoolean(),
                            item.GetProperty("inverse").GetBoolean()));
                    }
                    rows.Add(spans);
                }
                return rows;
            }
            catch (JsonException) { return []; }
        }
    }

    public (int MatchCount, IReadOnlyList<int> LineIndices) Search(string query)
    {
        if (string.IsNullOrEmpty(query)) return (0, []);
        lock (_gate)
        {
            if (_disposed) return (0, []);
            string json = RustCore.TerminalSearch(_handle, query);
            try
            {
                using JsonDocument document = JsonDocument.Parse(json);
                int count = document.RootElement.GetProperty("match_count").GetInt32();
                var indices = new List<int>();
                foreach (JsonElement item in document.RootElement.GetProperty("line_indices").EnumerateArray())
                    indices.Add(item.GetInt32());
                return (count, indices);
            }
            catch (JsonException) { return (0, []); }
        }
    }

    public IReadOnlyList<string> GetLinesMatching(string query, int maxLines = 5000)
    {
        lock (_gate)
        {
            if (_disposed) return [];
            string json = RustCore.TerminalLines(_handle, query ?? string.Empty, Math.Max(0, maxLines));
            try
            {
                using JsonDocument document = JsonDocument.Parse(json);
                var lines = new List<string>();
                foreach (JsonElement item in document.RootElement.EnumerateArray())
                    if (item.GetString() is { } line) lines.Add(line);
                return lines;
            }
            catch (JsonException) { return []; }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _handle.Dispose();
        }
    }
}
