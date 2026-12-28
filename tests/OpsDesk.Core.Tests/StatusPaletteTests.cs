using OpsDesk.Core.Theming;
using Xunit;

namespace OpsDesk.Core.Tests;

public class StatusPaletteTests
{
    [Theory]
    [InlineData(PaletteMode.Dark)]
    [InlineData(PaletteMode.Light)]
    public void Every_status_colour_is_readable_as_text_on_its_surface(PaletteMode mode)
    {
        StatusPalette p = StatusPalette.For(mode);
        foreach ((string name, Rgb colour) in p.Tokens)
            Assert.True(Rgb.Contrast(colour, p.Surface) >= StatusPalette.MinimumTextContrast,
                $"{mode} {name} is only {Rgb.Contrast(colour, p.Surface):F2}:1");
    }

    [Fact]
    public void Contrast_matches_the_wcag_reference_values()
    {
        Assert.Equal(21, Rgb.Contrast(new Rgb(0, 0, 0), new Rgb(255, 255, 255)), 1);
        Assert.Equal(1, Rgb.Contrast(new Rgb(10, 20, 30), new Rgb(10, 20, 30)), 3);
    }
}
