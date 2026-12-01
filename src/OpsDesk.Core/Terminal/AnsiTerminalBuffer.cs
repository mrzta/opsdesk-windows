using System.Globalization;
using System.Text;

namespace OpsDesk.Core.Terminal;

public readonly record struct TerminalSpan(string Text, uint FgRgb, uint BgRgb, bool Bold, bool Inverse);

/// <summary>
/// Thread-safe VT100/ANSI/24-bit-colour terminal screen &amp; scrollback buffer capable of rendering
/// interactive TUIs (<c>htop</c>, <c>btop</c>, <c>top</c>, <c>tmux</c>, <c>nano</c>, <c>vim</c>).
/// </summary>
public sealed class AnsiTerminalBuffer
{
    public const uint DefaultColor = 0xFF000000;
    private const int MaxScrollbackLines = 2000;

    private readonly record struct Cell(char Ch, uint Fg, uint Bg, bool Bold, bool Inverse)
    {
        public static Cell Blank(uint fg, uint bg) => new(' ', fg, bg, false, false);
        public static readonly Cell Empty = new(' ', DefaultColor, DefaultColor, false, false);
    }

    private enum ParseState { Normal, Escape, Csi, Osc, OscEscape, Charset, Dcs, DcsEscape }

    private const int MaxCsiParam = 65535;

    private static readonly uint[] StandardPalette =
    [
        0x1E293B, 0xF87171, 0x4ADE80, 0xFACC15, 0x60A5FA, 0xC084FC, 0x22D3EE, 0xE6EDF3,
        0x64748B, 0xFCA5A5, 0x86EFAC, 0xFDE047, 0x93C5FD, 0xD8B4FE, 0x67E8F9, 0xFFFFFF
    ];

    private readonly Lock _gate = new();
    private Cell[,] _screen;
    private Cell[,]? _savedScreen;
    private readonly List<Cell[]> _scrollback = [];
    private int _cols;
    private int _rows;
    private int _cursorRow;
    private int _cursorCol;
    private bool _wrapPending;
    private int _savedRow;
    private int _savedCol;
    private int _altSavedRow;
    private int _altSavedCol;
    private bool _usingAltScreen;
    private int _scrollTop;
    private int _scrollBottom;

    private uint _curFg = DefaultColor;
    private uint _curBg = DefaultColor;
    private bool _curBold;
    private bool _curInverse;

    private ParseState _state = ParseState.Normal;
    private readonly StringBuilder _escBuf = new(64);
    private readonly StringBuilder _oscBuf = new(128);
    private readonly StringBuilder _pendingReply = new();

    private bool _appCursorKeys;
    private bool _bracketedPaste;
    private bool _cursorVisible = true;
    private bool _autoWrap = true;
    private bool _g0Graphics;
    private bool _g1Graphics;
    private bool _shiftOut;
    private char _charsetTarget = '(';
    private char _lastPrinted = ' ';

    /// <summary>True when the remote enabled application cursor keys (DECCKM, <c>CSI ?1h</c>).</summary>
    public bool ApplicationCursorKeys { get { lock (_gate) return _appCursorKeys; } }

    /// <summary>True when the remote enabled bracketed paste (<c>CSI ?2004h</c>).</summary>
    public bool BracketedPasteEnabled { get { lock (_gate) return _bracketedPaste; } }

    public bool CursorVisible { get { lock (_gate) return _cursorVisible; } }

    public bool IsAlternateScreen { get { lock (_gate) return _usingAltScreen; } }

    /// <summary>Raised with terminal-generated replies (device attributes, cursor position report) to send to the host.</summary>
    public event Action<string>? Reply;

    public AnsiTerminalBuffer(int cols = 80, int rows = 24)
    {
        _cols = Math.Clamp(cols, 10, 400);
        _rows = Math.Clamp(rows, 4, 200);
        _screen = new Cell[_rows, _cols];
        _scrollBottom = _rows - 1;
        FillGrid(_screen, Cell.Empty);
    }

    public int Columns { get { lock (_gate) return _cols; } }
    public int Rows { get { lock (_gate) return _rows; } }
    public string WindowTitle { get; private set; } = string.Empty;

    public event Action<string>? TitleChanged;

    public void Resize(int cols, int rows)
    {
        int newCols = Math.Clamp(cols, 10, 400);
        int newRows = Math.Clamp(rows, 4, 200);
        lock (_gate)
        {
            if (newCols == _cols && newRows == _rows) return;

            var next = new Cell[newRows, newCols];
            FillGrid(next, Cell.Empty);
            int copyRows = Math.Min(_rows, newRows);
            int copyCols = Math.Min(_cols, newCols);
            int srcRowOffset = _rows > newRows ? Math.Min(_rows - newRows, Math.Max(0, _cursorRow - newRows + 1)) : 0;

            for (int r = 0; r < copyRows; r++)
            {
                for (int c = 0; c < copyCols; c++)
                    next[r, c] = _screen[srcRowOffset + r, c];
            }

            _screen = next;
            _cols = newCols;
            _rows = newRows;
            _cursorRow = Math.Clamp(_cursorRow - srcRowOffset, 0, newRows - 1);
            _cursorCol = Math.Clamp(_cursorCol, 0, newCols - 1);
            _scrollTop = 0;
            _scrollBottom = newRows - 1;
            _wrapPending = false;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            FillGrid(_screen, Cell.Empty);
            _scrollback.Clear();
            _cursorRow = 0;
            _cursorCol = 0;
            _wrapPending = false;
        }
    }

    public void Feed(string text)
    {
        if (!string.IsNullOrEmpty(text)) Feed(text.AsSpan());
    }

    public void Feed(ReadOnlySpan<char> text)
    {
        string? emittedTitle = null;
        string? reply = null;
        lock (_gate)
        {
            foreach (char ch in text)
            {
                switch (_state)
                {
                    case ParseState.Normal:
                        ProcessNormalChar(ch);
                        break;

                    case ParseState.Escape:
                        ProcessEscapeChar(ch);
                        break;

                    case ParseState.Charset:
                        if (_charsetTarget == '(') _g0Graphics = ch == '0';
                        else if (_charsetTarget == ')') _g1Graphics = ch == '0';
                        _state = ParseState.Normal;
                        break;

                    case ParseState.Dcs:
                        if (ch == '\x1b') _state = ParseState.DcsEscape;
                        else if (ch == '\x07') _state = ParseState.Normal;
                        break;

                    case ParseState.DcsEscape:
                        if (ch == '\\')
                        {
                            _state = ParseState.Normal;
                        }
                        else
                        {
                            _state = ParseState.Escape;
                            ProcessEscapeChar(ch);
                        }
                        break;

                    case ParseState.Csi:
                        if (ch >= '@' && ch <= '~')
                        {
                            ExecuteCsi(ch, _escBuf.ToString());
                            _escBuf.Clear();
                            _state = ParseState.Normal;
                        }
                        else if (ch == '\x1b')
                        {
                            _escBuf.Clear();
                            _state = ParseState.Escape;
                        }
                        else if (_escBuf.Length < 128)
                        {
                            _escBuf.Append(ch);
                        }
                        break;

                    case ParseState.Osc:
                        if (ch == '\x07')
                        {
                            emittedTitle = FinalizeOsc(_oscBuf.ToString()) ?? emittedTitle;
                            _oscBuf.Clear();
                            _state = ParseState.Normal;
                        }
                        else if (ch == '\x1b')
                        {
                            _state = ParseState.OscEscape;
                        }
                        else if (_oscBuf.Length < 512)
                        {
                            _oscBuf.Append(ch);
                        }
                        break;

                    case ParseState.OscEscape:
                        if (ch == '\\')
                        {
                            emittedTitle = FinalizeOsc(_oscBuf.ToString()) ?? emittedTitle;
                            _oscBuf.Clear();
                            _state = ParseState.Normal;
                        }
                        else
                        {
                            _oscBuf.Clear();
                            _state = ParseState.Escape;
                            ProcessEscapeChar(ch);
                        }
                        break;
                }
            }

            if (_pendingReply.Length > 0)
            {
                reply = _pendingReply.ToString();
                _pendingReply.Clear();
            }
        }

        if (reply is not null) Reply?.Invoke(reply);

        if (emittedTitle is not null)
        {
            WindowTitle = emittedTitle;
            TitleChanged?.Invoke(emittedTitle);
        }
    }

    private string? FinalizeOsc(string payload)
    {
        int semi = payload.IndexOf(';');
        if (semi <= 0) return null;
        string code = payload[..semi];
        // Only title codes are honoured; OSC 52 (clipboard), OSC 8 and the rest are deliberately ignored.
        if (code is not ("0" or "2")) return null;
        string title = payload[(semi + 1)..];
        if (title.Length > 256) title = title[..256];
        return string.Concat(title.Where(c => !char.IsControl(c)));
    }

    private void ProcessNormalChar(char ch)
    {
        switch (ch)
        {
            case '\x1b':
                _state = ParseState.Escape;
                _escBuf.Clear();
                break;
            case '\r':
                _cursorCol = 0;
                _wrapPending = false;
                break;
            case '\n':
            case '\v':
            case '\f':
                LineFeed();
                _wrapPending = false;
                break;
            case '\b':
                if (_wrapPending) _wrapPending = false;
                else if (_cursorCol > 0) _cursorCol--;
                break;
            case '\t':
                _wrapPending = false;
                int nextTab = Math.Min(_cols - 1, ((_cursorCol / 8) + 1) * 8);
                _cursorCol = nextTab;
                break;
            case '\x0e':
                _shiftOut = true;
                break;
            case '\x0f':
                _shiftOut = false;
                break;
            case '\x07':
            case '\0':
                break;
            default:
                if (!char.IsControl(ch))
                {
                    if (_wrapPending)
                    {
                        _cursorCol = 0;
                        LineFeed();
                        _wrapPending = false;
                    }

                    PutChar(ch);
                }
                break;
        }
    }

    private void PutChar(char ch)
    {
        bool graphics = _shiftOut ? _g1Graphics : _g0Graphics;
        if (graphics) ch = MapGraphics(ch);
        _lastPrinted = ch;
        _screen[_cursorRow, _cursorCol] = new Cell(ch, _curFg, _curBg, _curBold, _curInverse);
        if (_cursorCol >= _cols - 1)
        {
            if (_autoWrap) _wrapPending = true;
        }
        else
        {
            _cursorCol++;
        }
    }

    private static char MapGraphics(char ch) => ch switch
    {
        'j' => '┘',
        'k' => '┐',
        'l' => '┌',
        'm' => '└',
        'n' => '┼',
        'q' => '─',
        't' => '├',
        'u' => '┤',
        'v' => '┴',
        'w' => '┬',
        'x' => '│',
        'a' => '▒',
        '`' => '◆',
        'f' => '°',
        'g' => '±',
        'o' or 'p' => '─',
        'r' or 's' => '─',
        'y' => '≤',
        'z' => '≥',
        '{' => 'π',
        '|' => '≠',
        '}' => '£',
        '~' => '·',
        _ => ch
    };

    private void ProcessEscapeChar(char ch)
    {
        switch (ch)
        {
            case '[':
                _escBuf.Clear();
                _state = ParseState.Csi;
                break;
            case ']':
                _oscBuf.Clear();
                _state = ParseState.Osc;
                break;
            case '(':
            case ')':
                _charsetTarget = ch;
                _state = ParseState.Charset;
                break;
            case '*':
            case '+':
            case '#':
                _charsetTarget = ch;
                _state = ParseState.Charset;
                break;
            case 'P':
            case '^':
            case '_':
            case 'X':
                _state = ParseState.Dcs;
                break;
            case '7':
                _savedRow = _cursorRow;
                _savedCol = _cursorCol;
                _state = ParseState.Normal;
                break;
            case '8':
                _cursorRow = Math.Clamp(_savedRow, 0, _rows - 1);
                _cursorCol = Math.Clamp(_savedCol, 0, _cols - 1);
                _wrapPending = false;
                _state = ParseState.Normal;
                break;
            case 'D':
                LineFeed();
                _state = ParseState.Normal;
                break;
            case 'E':
                _cursorCol = 0;
                LineFeed();
                _wrapPending = false;
                _state = ParseState.Normal;
                break;
            case 'M':
                ReverseIndex();
                _state = ParseState.Normal;
                break;
            case 'c':
                ResetTerminal();
                _state = ParseState.Normal;
                break;
            default:
                _state = ParseState.Normal;
                break;
        }
    }

    private void ExecuteCsi(char final, string raw)
    {
        char lead = raw.Length > 0 && raw[0] is '?' or '>' or '=' or '<' or '!' ? raw[0] : '\0';
        string cleaned = lead != '\0' ? raw[1..] : raw;
        if (cleaned.Any(c => c is >= ' ' and <= '/')) return; // intermediate bytes (cursor style, rect ops...) are unsupported
        int[] p = ParseParams(cleaned);

        if (lead == '?')
        {
            if (final is 'h' or 'l')
            {
                bool enable = final == 'h';
                foreach (int code in p)
                    ApplyPrivateMode(code, enable);
            }
            return;
        }

        if (lead != '\0')
        {
            if (lead == '>' && final == 'c') _pendingReply.Append("\x1b[>0;276;0c");
            return;
        }

        int P0(int def) => p.Length > 0 && p[0] > 0 ? p[0] : def;
        int P1(int def) => p.Length > 1 && p[1] > 0 ? p[1] : def;

        switch (final)
        {
            case 'A': // CUU
                _cursorRow = Math.Max(0, _cursorRow - P0(1));
                _wrapPending = false;
                break;
            case 'B': // CUD
                _cursorRow = Math.Min(_rows - 1, _cursorRow + P0(1));
                _wrapPending = false;
                break;
            case 'C': // CUF
                _cursorCol = Math.Min(_cols - 1, _cursorCol + P0(1));
                _wrapPending = false;
                break;
            case 'D': // CUB
                _cursorCol = Math.Max(0, _cursorCol - P0(1));
                _wrapPending = false;
                break;
            case 'E': // CNL
                _cursorRow = Math.Min(_rows - 1, _cursorRow + P0(1));
                _cursorCol = 0;
                _wrapPending = false;
                break;
            case 'F': // CPL
                _cursorRow = Math.Max(0, _cursorRow - P0(1));
                _cursorCol = 0;
                _wrapPending = false;
                break;
            case 'G': // CHA
                _cursorCol = Math.Clamp(P0(1) - 1, 0, _cols - 1);
                _wrapPending = false;
                break;
            case 'd': // VPA
                _cursorRow = Math.Clamp(P0(1) - 1, 0, _rows - 1);
                _wrapPending = false;
                break;
            case 'H': // CUP
            case 'f': // HVP
                _cursorRow = Math.Clamp(P0(1) - 1, 0, _rows - 1);
                _cursorCol = Math.Clamp(P1(1) - 1, 0, _cols - 1);
                _wrapPending = false;
                break;
            case 'J': // ED
                EraseInDisplay(p.Length > 0 ? p[0] : 0);
                break;
            case 'K': // EL
                EraseInLine(p.Length > 0 ? p[0] : 0);
                break;
            case 'L': // IL
                InsertLines(P0(1));
                break;
            case 'M': // DL
                DeleteLines(P0(1));
                break;
            case 'P': // DCH
                DeleteChars(P0(1));
                break;
            case '@': // ICH
                InsertChars(P0(1));
                break;
            case 'X': // ECH
                int echCount = Math.Min(P0(1), _cols - _cursorCol);
                Cell blank = Cell.Blank(_curFg, _curBg);
                for (int i = 0; i < echCount; i++) _screen[_cursorRow, _cursorCol + i] = blank;
                break;
            case 'S': // SU
                ScrollRegionUp(_scrollTop, _scrollBottom, P0(1), recordScrollback: !_usingAltScreen && _scrollTop == 0);
                break;
            case 'T': // SD
                ScrollRegionDown(_scrollTop, _scrollBottom, P0(1));
                break;
            case 'r': // DECSTBM
                int top = Math.Clamp(P0(1) - 1, 0, _rows - 1);
                int bottom = Math.Clamp(P1(_rows) - 1, 0, _rows - 1);
                if (top < bottom) { _scrollTop = top; _scrollBottom = bottom; }
                else { _scrollTop = 0; _scrollBottom = _rows - 1; }
                _cursorRow = 0;
                _cursorCol = 0;
                _wrapPending = false;
                break;
            case 's':
                _savedRow = _cursorRow;
                _savedCol = _cursorCol;
                break;
            case 'u':
                _cursorRow = Math.Clamp(_savedRow, 0, _rows - 1);
                _cursorCol = Math.Clamp(_savedCol, 0, _cols - 1);
                _wrapPending = false;
                break;
            case 'm': // SGR
                ApplySgr(cleaned.Contains(':') ? NormalizeColonSgr(cleaned) : p);
                break;
            case 'c': // DA1
                if (p.Length == 0 || p[0] == 0) _pendingReply.Append("\x1b[?1;2c");
                break;
            case 'n': // DSR
                if (p.Length > 0 && p[0] == 5) _pendingReply.Append("\x1b[0n");
                else if (p.Length > 0 && p[0] == 6)
                    _pendingReply.Append(CultureInfo.InvariantCulture, $"\x1b[{_cursorRow + 1};{_cursorCol + 1}R");
                break;
            case 'b': // REP
                int rep = Math.Min(P0(1), 4096);
                for (int i = 0; i < rep; i++)
                {
                    if (_wrapPending)
                    {
                        if (!_autoWrap) break;
                        _cursorCol = 0;
                        LineFeed();
                        _wrapPending = false;
                    }
                    PutChar(_lastPrinted);
                }
                break;
        }
    }

    private void ApplyPrivateMode(int code, bool enable)
    {
        switch (code)
        {
            case 1049:
            case 47:
            case 1047:
                SwitchAltScreen(enable);
                break;
            case 1:
                _appCursorKeys = enable;
                break;
            case 7:
                _autoWrap = enable;
                if (!enable) _wrapPending = false;
                break;
            case 25:
                _cursorVisible = enable;
                break;
            case 2004:
                _bracketedPaste = enable;
                break;
            case 1048:
                if (enable)
                {
                    _savedRow = _cursorRow;
                    _savedCol = _cursorCol;
                }
                else
                {
                    _cursorRow = Math.Clamp(_savedRow, 0, _rows - 1);
                    _cursorCol = Math.Clamp(_savedCol, 0, _cols - 1);
                    _wrapPending = false;
                }
                break;
        }
    }

    // Converts "38:2::R:G:B" / "38:5:N" / "4:3" sub-parameter forms into the classic ';' parameter list.
    private static int[] NormalizeColonSgr(string s)
    {
        var result = new List<int>();
        foreach (string part in s.Split(';'))
        {
            string[] sub = part.Split(':');
            int[] v = new int[sub.Length];
            for (int i = 0; i < sub.Length; i++)
                v[i] = ParseParam(sub[i]);

            if (v[0] is 38 or 48 && v.Length >= 3 && v[1] == 2 && v.Length >= 5)
            {
                result.AddRange([v[0], 2, v[^3], v[^2], v[^1]]);
            }
            else if (v[0] is 38 or 48 && v.Length >= 3 && v[1] == 5)
            {
                result.AddRange([v[0], 5, v[2]]);
            }
            else
            {
                result.Add(v[0]);
            }
        }
        return [.. result];
    }

    private static int ParseParam(string s) =>
        int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int v)
            ? Math.Min(v, MaxCsiParam)
            : s.Length > 0 && s.All(char.IsAsciiDigit) ? MaxCsiParam : 0;

    private static int[] ParseParams(string s)
    {
        if (string.IsNullOrEmpty(s)) return [0];
        string[] parts = s.Split(';');
        int[] result = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
            result[i] = ParseParam(parts[i]);
        return result;
    }

    private void ApplySgr(int[] p)
    {
        if (p.Length == 0) { ResetAttributes(); return; }

        for (int i = 0; i < p.Length; i++)
        {
            int code = p[i];
            switch (code)
            {
                case 0: ResetAttributes(); break;
                case 1: _curBold = true; break;
                case 7: _curInverse = true; break;
                case 22: _curBold = false; break;
                case 27: _curInverse = false; break;
                case >= 30 and <= 37: _curFg = StandardPalette[code - 30]; break;
                case 39: _curFg = DefaultColor; break;
                case >= 40 and <= 47: _curBg = StandardPalette[code - 40]; break;
                case 49: _curBg = DefaultColor; break;
                case >= 90 and <= 97: _curFg = StandardPalette[8 + (code - 90)]; break;
                case >= 100 and <= 107: _curBg = StandardPalette[8 + (code - 100)]; break;
                case 38:
                case 48:
                    bool isFg = code == 38;
                    if (i + 2 < p.Length && p[i + 1] == 5)
                    {
                        uint col = Palette256(p[i + 2]);
                        if (isFg) _curFg = col; else _curBg = col;
                        i += 2;
                    }
                    else if (i + 4 < p.Length && p[i + 1] == 2)
                    {
                        uint r = (uint)Math.Clamp(p[i + 2], 0, 255);
                        uint g = (uint)Math.Clamp(p[i + 3], 0, 255);
                        uint b = (uint)Math.Clamp(p[i + 4], 0, 255);
                        uint col = (r << 16) | (g << 8) | b;
                        if (isFg) _curFg = col; else _curBg = col;
                        i += 4;
                    }
                    break;
            }
        }
    }

    private static uint Palette256(int n)
    {
        if (n is >= 0 and < 16) return StandardPalette[n];
        if (n is >= 16 and < 232)
        {
            int v = n - 16;
            int r = (v / 36) % 6;
            int g = (v / 6) % 6;
            int b = v % 6;
            static uint Level(int c) => c == 0 ? 0u : (uint)(55 + c * 40);
            return (Level(r) << 16) | (Level(g) << 8) | Level(b);
        }
        if (n is >= 232 and <= 255)
        {
            uint gray = (uint)(8 + (n - 232) * 10);
            return (gray << 16) | (gray << 8) | gray;
        }
        return DefaultColor;
    }

    private void ResetAttributes()
    {
        _curFg = DefaultColor;
        _curBg = DefaultColor;
        _curBold = false;
        _curInverse = false;
    }

    private void ResetTerminal()
    {
        _usingAltScreen = false;
        _savedScreen = null;
        _scrollTop = 0;
        _scrollBottom = _rows - 1;
        _cursorRow = 0;
        _cursorCol = 0;
        _wrapPending = false;
        _appCursorKeys = false;
        _bracketedPaste = false;
        _cursorVisible = true;
        _autoWrap = true;
        _g0Graphics = false;
        _g1Graphics = false;
        _shiftOut = false;
        ResetAttributes();
        FillGrid(_screen, Cell.Empty);
    }

    private void SwitchAltScreen(bool enable)
    {
        if (enable == _usingAltScreen) return;
        if (enable)
        {
            _savedScreen = (Cell[,])_screen.Clone();
            _altSavedRow = _cursorRow;
            _altSavedCol = _cursorCol;
            FillGrid(_screen, Cell.Empty);
            _cursorRow = 0;
            _cursorCol = 0;
            _scrollTop = 0;
            _scrollBottom = _rows - 1;
            _wrapPending = false;
            _usingAltScreen = true;
        }
        else
        {
            if (_savedScreen is not null)
            {
                FillGrid(_screen, Cell.Empty);
                int rMax = Math.Min(_rows, _savedScreen.GetLength(0));
                int cMax = Math.Min(_cols, _savedScreen.GetLength(1));
                for (int r = 0; r < rMax; r++)
                    for (int c = 0; c < cMax; c++)
                        _screen[r, c] = _savedScreen[r, c];
                _savedScreen = null;
            }
            _cursorRow = Math.Clamp(_altSavedRow, 0, _rows - 1);
            _cursorCol = Math.Clamp(_altSavedCol, 0, _cols - 1);
            _scrollTop = 0;
            _scrollBottom = _rows - 1;
            _wrapPending = false;
            _usingAltScreen = false;
        }
    }

    private void LineFeed()
    {
        if (_cursorRow == _scrollBottom)
            ScrollRegionUp(_scrollTop, _scrollBottom, 1, recordScrollback: !_usingAltScreen && _scrollTop == 0 && _scrollBottom == _rows - 1);
        else if (_cursorRow < _rows - 1)
            _cursorRow++;
    }

    private void ReverseIndex()
    {
        if (_cursorRow == _scrollTop)
            ScrollRegionDown(_scrollTop, _scrollBottom, 1);
        else if (_cursorRow > 0)
            _cursorRow--;
    }

    private void ScrollRegionUp(int top, int bottom, int lines, bool recordScrollback)
    {
        int count = Math.Clamp(lines, 1, bottom - top + 1);
        if (recordScrollback)
        {
            for (int r = 0; r < count; r++)
            {
                var line = new Cell[_cols];
                for (int c = 0; c < _cols; c++) line[c] = _screen[top + r, c];
                _scrollback.Add(line);
                if (_scrollback.Count > MaxScrollbackLines)
                    _scrollback.RemoveAt(0);
            }
        }

        for (int r = top; r <= bottom - count; r++)
            for (int c = 0; c < _cols; c++)
                _screen[r, c] = _screen[r + count, c];

        Cell blank = Cell.Blank(_curFg, _curBg);
        for (int r = bottom - count + 1; r <= bottom; r++)
            for (int c = 0; c < _cols; c++)
                _screen[r, c] = blank;
    }

    private void ScrollRegionDown(int top, int bottom, int lines)
    {
        int count = Math.Clamp(lines, 1, bottom - top + 1);
        for (int r = bottom; r >= top + count; r--)
            for (int c = 0; c < _cols; c++)
                _screen[r, c] = _screen[r - count, c];

        Cell blank = Cell.Blank(_curFg, _curBg);
        for (int r = top; r < top + count; r++)
            for (int c = 0; c < _cols; c++)
                _screen[r, c] = blank;
    }

    private void EraseInDisplay(int mode)
    {
        Cell blank = Cell.Blank(_curFg, _curBg);
        if (mode == 2 || mode == 3)
        {
            FillGrid(_screen, blank);
            if (mode == 3) _scrollback.Clear();
            return;
        }
        if (mode == 0)
        {
            for (int c = _cursorCol; c < _cols; c++) _screen[_cursorRow, c] = blank;
            for (int r = _cursorRow + 1; r < _rows; r++)
                for (int c = 0; c < _cols; c++) _screen[r, c] = blank;
        }
        else if (mode == 1)
        {
            for (int r = 0; r < _cursorRow; r++)
                for (int c = 0; c < _cols; c++) _screen[r, c] = blank;
            for (int c = 0; c <= _cursorCol; c++) _screen[_cursorRow, c] = blank;
        }
    }

    private void EraseInLine(int mode)
    {
        Cell blank = Cell.Blank(_curFg, _curBg);
        if (mode == 0)
        {
            for (int c = _cursorCol; c < _cols; c++) _screen[_cursorRow, c] = blank;
        }
        else if (mode == 1)
        {
            for (int c = 0; c <= _cursorCol; c++) _screen[_cursorRow, c] = blank;
        }
        else if (mode == 2)
        {
            for (int c = 0; c < _cols; c++) _screen[_cursorRow, c] = blank;
        }
    }

    private void InsertLines(int count)
    {
        if (_cursorRow < _scrollTop || _cursorRow > _scrollBottom) return;
        ScrollRegionDown(_cursorRow, _scrollBottom, count);
    }

    private void DeleteLines(int count)
    {
        if (_cursorRow < _scrollTop || _cursorRow > _scrollBottom) return;
        ScrollRegionUp(_cursorRow, _scrollBottom, count, recordScrollback: false);
    }

    private void InsertChars(int count)
    {
        int n = Math.Clamp(count, 1, _cols - _cursorCol);
        for (int c = _cols - 1; c >= _cursorCol + n; c--)
            _screen[_cursorRow, c] = _screen[_cursorRow, c - n];
        Cell blank = Cell.Blank(_curFg, _curBg);
        for (int c = _cursorCol; c < _cursorCol + n; c++)
            _screen[_cursorRow, c] = blank;
    }

    private void DeleteChars(int count)
    {
        int n = Math.Clamp(count, 1, _cols - _cursorCol);
        for (int c = _cursorCol; c < _cols - n; c++)
            _screen[_cursorRow, c] = _screen[_cursorRow, c + n];
        Cell blank = Cell.Blank(_curFg, _curBg);
        for (int c = _cols - n; c < _cols; c++)
            _screen[_cursorRow, c] = blank;
    }

    private static void FillGrid(Cell[,] grid, Cell cell)
    {
        int rLen = grid.GetLength(0);
        int cLen = grid.GetLength(1);
        for (int r = 0; r < rLen; r++)
            for (int c = 0; c < cLen; c++)
                grid[r, c] = cell;
    }

    public string RenderVisibleText()
    {
        lock (_gate)
        {
            var sb = new StringBuilder(_rows * (_cols + 1));
            for (int r = 0; r < _rows; r++)
            {
                if (r > 0) sb.AppendLine();
                AppendTrimmedRow(sb, r);
            }
            return sb.ToString().TrimEnd('\r', '\n');
        }
    }

    public string RenderAllText()
    {
        lock (_gate)
        {
            var sb = new StringBuilder((_scrollback.Count + _rows) * 64);
            foreach (Cell[] row in _scrollback)
            {
                AppendTrimmedCells(sb, row);
                sb.AppendLine();
            }
            for (int r = 0; r < _rows; r++)
            {
                if (r > 0) sb.AppendLine();
                AppendTrimmedRow(sb, r);
            }
            return sb.ToString().TrimEnd('\r', '\n');
        }
    }

    public IReadOnlyList<IReadOnlyList<TerminalSpan>> GetVisibleRowSpans(bool showCursor = false)
    {
        lock (_gate)
        {
            var rows = new List<IReadOnlyList<TerminalSpan>>(_rows);
            var sb = new StringBuilder(64);
            int curRow = showCursor && _cursorVisible ? _cursorRow : -1;
            int curCol = _wrapPending ? _cols - 1 : _cursorCol;

            Cell At(int r, int c)
            {
                Cell cell = _screen[r, c];
                return r == curRow && c == curCol ? cell with { Inverse = !cell.Inverse } : cell;
            }

            for (int r = 0; r < _rows; r++)
            {
                int lastCol = -1;
                for (int c = _cols - 1; c >= 0; c--)
                {
                    Cell cell = At(r, c);
                    if (cell.Ch != ' ' || cell.Bg != DefaultColor || cell.Inverse)
                    {
                        lastCol = c;
                        break;
                    }
                }

                if (lastCol < 0)
                {
                    rows.Add([]);
                    continue;
                }

                var spans = new List<TerminalSpan>();
                sb.Clear();
                Cell first = At(r, 0);
                uint fg = first.Fg, bg = first.Bg;
                bool bold = first.Bold, inv = first.Inverse;

                for (int c = 0; c <= lastCol; c++)
                {
                    Cell cell = At(r, c);
                    if (cell.Fg != fg || cell.Bg != bg || cell.Bold != bold || cell.Inverse != inv)
                    {
                        spans.Add(new TerminalSpan(sb.ToString(), fg, bg, bold, inv));
                        sb.Clear();
                        fg = cell.Fg;
                        bg = cell.Bg;
                        bold = cell.Bold;
                        inv = cell.Inverse;
                    }
                    sb.Append(cell.Ch);
                }

                if (sb.Length > 0)
                    spans.Add(new TerminalSpan(sb.ToString(), fg, bg, bold, inv));

                rows.Add(spans);
            }

            return rows;
        }
    }

    public (int MatchCount, IReadOnlyList<int> LineIndices) Search(string query)
    {
        if (string.IsNullOrEmpty(query)) return (0, []);
        string text = RenderAllText();
        string[] lines = text.Split(["\r\n", "\n"], StringSplitOptions.None);
        var indices = new List<int>();
        int count = 0;

        for (int i = 0; i < lines.Length; i++)
        {
            int pos = 0;
            bool lineAdded = false;
            while ((pos = lines[i].IndexOf(query, pos, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                count++;
                if (!lineAdded) { indices.Add(i); lineAdded = true; }
                pos += query.Length;
            }
        }
        return (count, indices);
    }

    /// <summary>Lines (scrollback + screen) containing <paramref name="query"/> as "number: text"; all lines when the query is empty.</summary>
    public IReadOnlyList<string> GetLinesMatching(string query, int maxLines = 5000)
    {
        string[] lines = RenderAllText().Split(["\r\n", "\n"], StringSplitOptions.None);
        var result = new List<string>();
        for (int i = 0; i < lines.Length && result.Count < maxLines; i++)
        {
            if (string.IsNullOrEmpty(query))
                result.Add(lines[i]);
            else if (lines[i].Contains(query, StringComparison.OrdinalIgnoreCase))
                result.Add($"{i + 1}: {lines[i]}");
        }
        return result;
    }

    private void AppendTrimmedRow(StringBuilder sb, int r)
    {
        int end = _cols - 1;
        while (end >= 0 && _screen[r, end].Ch == ' ') end--;
        for (int c = 0; c <= end; c++) sb.Append(_screen[r, c].Ch);
    }

    private static void AppendTrimmedCells(StringBuilder sb, Cell[] row)
    {
        int end = row.Length - 1;
        while (end >= 0 && row[end].Ch == ' ') end--;
        for (int c = 0; c <= end; c++) sb.Append(row[c].Ch);
    }
}
