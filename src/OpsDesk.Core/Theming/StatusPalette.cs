namespace OpsDesk.Core.Theming;

public readonly record struct Rgb(byte R, byte G, byte B)
{
    /// <summary>WCAG relative luminance.</summary>
    public double Luminance
    {
        get
        {
            static double Lin(byte c)
            {
                double s = c / 255.0;
                return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
            }
            return 0.2126 * Lin(R) + 0.7152 * Lin(G) + 0.0722 * Lin(B);
        }
    }

    /// <summary>WCAG contrast ratio, 1 to 21.</summary>
    public static double Contrast(Rgb a, Rgb b)
    {
        double hi = Math.Max(a.Luminance, b.Luminance), lo = Math.Min(a.Luminance, b.Luminance);
        return (hi + 0.05) / (lo + 0.05);
    }
}

public enum PaletteMode { Dark, Light }

/// <summary>
/// Status colours, separate from the accent (which is for interaction only). Each token is used as text and as a
/// meter fill, so it has to reach 4.5:1 against the card surface of its theme. Status is also always glyph + word.
/// </summary>
public sealed record StatusPalette(Rgb Ok, Rgb Warning, Rgb Critical, Rgb Neutral, Rgb Surface)
{
    public const double MinimumTextContrast = 4.5;

    public static StatusPalette For(PaletteMode mode) => mode == PaletteMode.Light ? Light : Dark;

    // Surfaces match the WinUI card fills the cards sit on.
    public static StatusPalette Dark { get; } = new(
        Ok: new(0x34, 0xD3, 0x99), Warning: new(0xFB, 0xBF, 0x24), Critical: new(0xF8, 0x71, 0x71), Neutral: new(0xA3, 0xAE, 0xC2),
        Surface: new(0x2B, 0x2B, 0x2B));

    public static StatusPalette Light { get; } = new(
        Ok: new(0x04, 0x78, 0x57), Warning: new(0xB4, 0x53, 0x09), Critical: new(0xB9, 0x1C, 0x1C), Neutral: new(0x47, 0x55, 0x69),
        Surface: new(0xFF, 0xFF, 0xFF));

    public IEnumerable<(string Name, Rgb Colour)> Tokens =>
        [("Ok", Ok), ("Warning", Warning), ("Critical", Critical), ("Neutral", Neutral)];
}
