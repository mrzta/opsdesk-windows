using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Foundation;

namespace OpsDesk.App.Views;

/// <summary>
/// The content column of a page: as wide as the window allows, up to <see cref="ContentWidth"/>, and always starting at the left edge, so
/// titles stay in place when the user switches pages.
/// </summary>
/// <remarks>
/// Do not use a StackPanel with MaxWidth in a ScrollViewer for this. WinUI gives it the full width but centres it as if it were only as
/// wide as its widest row, which pushes the right side out of the window.
/// </remarks>
public sealed partial class PageStack : StackPanel
{
    public PageStack()
    {
        Padding = new Thickness(24, 16, 24, 24);
        Spacing = 16;
        HorizontalAlignment = HorizontalAlignment.Left;
    }

    public double ContentWidth { get; set; } = 1100;

    protected override Size MeasureOverride(Size availableSize)
    {
        double width = Math.Min(availableSize.Width, ContentWidth);
        Size needed = base.MeasureOverride(new Size(width, availableSize.Height));
        return new Size(double.IsInfinity(width) ? needed.Width : width, needed.Height);
    }
}
