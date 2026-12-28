using System.Runtime.InteropServices;

namespace OpsDesk.App;

/// <summary>Win32 notification-area icon: keeps OpsDesk reachable while the window is hidden and shows alert state.</summary>
public sealed class TrayService : IDisposable
{
    private const uint WmTray = 0x8001;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmRButtonUp = 0x0205;
    private const uint NimAdd = 0, NimModify = 1, NimDelete = 2;
    private const uint NifMessage = 1, NifIcon = 2, NifTip = 4, NifInfo = 0x10;
    private const uint NiifWarning = 2;
    private const int CmdOpen = 1, CmdQuit = 2;

    private readonly IntPtr _hwnd;
    private readonly Action _open;
    private readonly Action _quit;
    private readonly SubclassProc _proc;
    private readonly uint _taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
    private readonly IntPtr _normal = BuildIcon(37, 99, 235);
    private readonly IntPtr _alert = BuildIcon(220, 38, 38);
    private NotifyIconData _data;

    public TrayService(IntPtr hwnd, Action open, Action quit)
    {
        _hwnd = hwnd;
        _open = open;
        _quit = quit;
        _proc = WindowProc;
        SetWindowSubclass(hwnd, _proc, 1, IntPtr.Zero);

        _data = new NotifyIconData
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
            hWnd = hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip,
            uCallbackMessage = WmTray,
            hIcon = _normal,
            szTip = "OpsDesk",
            szInfo = "",
            szInfoTitle = ""
        };
        Shell_NotifyIconW(NimAdd, ref _data);
    }

    public void SetAlertCount(int count)
    {
        _data.uFlags = NifIcon | NifTip;
        _data.hIcon = count > 0 ? _alert : _normal;
        _data.szTip = count > 0 ? $"OpsDesk - {count} active alert(s)" : "OpsDesk";
        Shell_NotifyIconW(NimModify, ref _data);
    }

    public void Balloon(string title, string text)
    {
        title ??= string.Empty;
        text ??= string.Empty;
        _data.uFlags = NifInfo;
        _data.szInfoTitle = TruncateUtf16(title, 63);
        _data.szInfo = TruncateUtf16(text, 255);
        _data.dwInfoFlags = NiifWarning;
        Shell_NotifyIconW(NimModify, ref _data);
        _data.szInfoTitle = "";
        _data.szInfo = "";
        _data.uFlags = 0;
    }

    private static string TruncateUtf16(string value, int maxChars)
    {
        if (value.Length <= maxChars) return value;
        if (char.IsHighSurrogate(value[maxChars - 1])) maxChars--;
        return value[..maxChars];
    }

    private IntPtr WindowProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, nuint id, IntPtr data)
    {
        if (msg == WmTray)
        {
            uint evt = (uint)(lParam.ToInt64() & 0xFFFF);
            if (evt == WmLButtonUp) _open();
            else if (evt == WmRButtonUp) ShowMenu();
            return IntPtr.Zero;
        }

        if (_taskbarCreated != 0 && msg == _taskbarCreated)
        {
            // Explorer restarted: the icon is gone, add it again.
            _data.uFlags = NifMessage | NifIcon | NifTip;
            Shell_NotifyIconW(NimAdd, ref _data);
            return DefSubclassProc(hWnd, msg, wParam, lParam);
        }

        return DefSubclassProc(hWnd, msg, wParam, lParam);
    }

    private void ShowMenu()
    {
        IntPtr menu = CreatePopupMenu();
        AppendMenuW(menu, 0, CmdOpen, "Open OpsDesk");
        AppendMenuW(menu, 0x800, 0, null);
        AppendMenuW(menu, 0, CmdQuit, "Quit");

        GetCursorPos(out Point pt);
        SetForegroundWindow(_hwnd);
        int cmd = TrackPopupMenu(menu, 0x100 | 0x20, pt.X, pt.Y, 0, _hwnd, IntPtr.Zero);
        // Required after TrackPopupMenu on a notification-icon menu so it closes when clicking elsewhere.
        PostMessageW(_hwnd, 0, IntPtr.Zero, IntPtr.Zero);
        DestroyMenu(menu);

        if (cmd == CmdOpen) _open();
        else if (cmd == CmdQuit) _quit();
    }

    // Draws a filled disc with a white ring straight from pixel data.
    private static IntPtr BuildIcon(byte r, byte g, byte b)
    {
        const int size = 32;
        byte[] pixels = new byte[size * size * 4];
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                double d = Math.Sqrt(Math.Pow(x - 15.5, 2) + Math.Pow(y - 15.5, 2));
                int i = (y * size + x) * 4;
                if (d > 15.5) continue;
                bool ring = d is > 5 and < 9.5;
                pixels[i] = ring ? (byte)255 : b;
                pixels[i + 1] = ring ? (byte)255 : g;
                pixels[i + 2] = ring ? (byte)255 : r;
                pixels[i + 3] = 255;
            }
        }

        IntPtr color = CreateBitmap(size, size, 1, 32, pixels);
        IntPtr mask = CreateBitmap(size, size, 1, 1, new byte[size * size / 8]);
        IconInfo info = new() { fIcon = true, hbmColor = color, hbmMask = mask };
        IntPtr icon = CreateIconIndirect(ref info);
        DeleteObject(color);
        DeleteObject(mask);
        return icon;
    }

    public void Dispose()
    {
        Shell_NotifyIconW(NimDelete, ref _data);
        RemoveWindowSubclass(_hwnd, _proc, 1);
        DestroyIcon(_normal);
        DestroyIcon(_alert);
    }

    private delegate IntPtr SubclassProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, nuint id, IntPtr data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public uint uVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        public bool fIcon;
        public uint xHotspot;
        public uint yHotspot;
        public IntPtr hbmMask;
        public IntPtr hbmColor;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint message, ref NotifyIconData data);

    [DllImport("comctl32.dll")]
    private static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProc proc, nuint id, IntPtr data);

    [DllImport("comctl32.dll")]
    private static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProc proc, nuint id);

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")] private static extern IntPtr CreatePopupMenu();
    [DllImport("user32.dll")] private static extern bool DestroyMenu(IntPtr menu);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool AppendMenuW(IntPtr menu, uint flags, nuint id, string? text);
    [DllImport("user32.dll")] private static extern int TrackPopupMenu(IntPtr menu, uint flags, int x, int y, int reserved, IntPtr hWnd, IntPtr rect);
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out Point point);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterWindowMessageW(string name);
    [DllImport("user32.dll")] private static extern IntPtr CreateIconIndirect(ref IconInfo info);
    [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr icon);
    [DllImport("gdi32.dll")] private static extern IntPtr CreateBitmap(int width, int height, uint planes, uint bitsPerPixel, byte[] bits);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr obj);
}
