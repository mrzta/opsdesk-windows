using System.Runtime.InteropServices;

namespace OpsDesk.App;

/// <summary>Stops the window being dragged smaller than the layouts can cope with.</summary>
public sealed class WindowMinSize : IDisposable
{
    private const uint WmGetMinMaxInfo = 0x0024;
    private readonly IntPtr _hwnd;
    private readonly int _minWidth;
    private readonly int _minHeight;
    private readonly SubclassProc _proc;

    public WindowMinSize(IntPtr hwnd, int minWidthDip, int minHeightDip)
    {
        _hwnd = hwnd;
        _minWidth = minWidthDip;
        _minHeight = minHeightDip;
        _proc = WindowProc;
        SetWindowSubclass(hwnd, _proc, 2, IntPtr.Zero);
    }

    /// <summary>Screen pixels per layout unit, for example 1.5 on a screen that Windows shows at 150%.</summary>
    public static double ScaleOf(IntPtr hwnd) => GetDpiForWindow(hwnd) is > 0 and uint dpi ? dpi / 96.0 : 1;

    public void Dispose() => RemoveWindowSubclass(_hwnd, _proc, 2);

    private IntPtr WindowProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, nuint id, IntPtr data)
    {
        if (msg == WmGetMinMaxInfo)
        {
            double scale = GetDpiForWindow(hWnd) / 96.0;
            MinMaxInfo info = Marshal.PtrToStructure<MinMaxInfo>(lParam);
            info.MinTrackSize = new Point { X = (int)(_minWidth * scale), Y = (int)(_minHeight * scale) };
            Marshal.StructureToPtr(info, lParam, false);
            return IntPtr.Zero;
        }

        return DefSubclassProc(hWnd, msg, wParam, lParam);
    }

    private delegate IntPtr SubclassProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, nuint id, IntPtr data);

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MinMaxInfo
    {
        public Point Reserved;
        public Point MaxSize;
        public Point MaxPosition;
        public Point MinTrackSize;
        public Point MaxTrackSize;
    }

    [DllImport("comctl32.dll")]
    private static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProc proc, nuint id, IntPtr data);

    [DllImport("comctl32.dll")]
    private static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProc proc, nuint id);

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hWnd);
}
