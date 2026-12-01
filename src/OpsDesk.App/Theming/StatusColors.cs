using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Theming;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace OpsDesk.App.Theming;

/// <summary>Resolves the status tokens for the active theme. High contrast drops hue entirely: state is carried by glyph + word.</summary>
public static class StatusColors
{
    private static PaletteMode _mode = PaletteMode.Dark;
    private static bool _highContrast;

    public static void Apply(bool dark, bool highContrast)
    {
        _mode = dark ? PaletteMode.Dark : PaletteMode.Light;
        _highContrast = highContrast;
    }

    public static Color Ok => Resolve(StatusPalette.For(_mode).Ok);
    public static Color Warning => Resolve(StatusPalette.For(_mode).Warning);
    public static Color Critical => Resolve(StatusPalette.For(_mode).Critical);
    public static Color Neutral => Resolve(StatusPalette.For(_mode).Neutral);

    private static Color Resolve(Rgb rgb)
    {
        if (!_highContrast) return Color.FromArgb(255, rgb.R, rgb.G, rgb.B);
        try { return new UISettings().GetColorValue(UIColorType.Foreground); }
        catch { return Color.FromArgb(255, rgb.R, rgb.G, rgb.B); }
    }
}
