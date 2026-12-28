using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Foundation;

namespace OpsDesk.App.Views;

/// <summary>
/// Cards in equal columns, where each row is as high as its highest card. UniformGridLayout measures only the first card, once, so a card that grows
/// later, for example with an error, is cut off.
/// </summary>
public sealed partial class CardGridLayout : NonVirtualizingLayout
{
    public double MinItemWidth { get; set; } = 340;
    public double Spacing { get; set; } = 14;

    private (int Columns, double Width) Columns(double available)
    {
        if (double.IsInfinity(available)) return (1, MinItemWidth);
        int columns = Math.Max(1, (int)((available + Spacing) / (MinItemWidth + Spacing)));
        return (columns, Math.Max(0, (available - Spacing * (columns - 1)) / columns));
    }

    private double RowHeight(IReadOnlyList<UIElement> cards, int first, int columns)
    {
        double height = 0;
        for (int i = first; i < Math.Min(cards.Count, first + columns); i++) height = Math.Max(height, cards[i].DesiredSize.Height);
        return height;
    }

    protected override Size MeasureOverride(NonVirtualizingLayoutContext context, Size availableSize)
    {
        (int columns, double width) = Columns(availableSize.Width);
        double height = 0;
        foreach (UIElement card in context.Children) card.Measure(new Size(width, double.PositiveInfinity));
        for (int first = 0; first < context.Children.Count; first += columns)
            height += RowHeight(context.Children, first, columns) + (first > 0 ? Spacing : 0);
        return new Size(double.IsInfinity(availableSize.Width) ? width : availableSize.Width, height);
    }

    protected override Size ArrangeOverride(NonVirtualizingLayoutContext context, Size finalSize)
    {
        (int columns, double width) = Columns(finalSize.Width);
        double top = 0;
        for (int first = 0; first < context.Children.Count; first += columns)
        {
            double height = RowHeight(context.Children, first, columns);
            for (int i = first; i < Math.Min(context.Children.Count, first + columns); i++)
                context.Children[i].Arrange(new Rect((i - first) * (width + Spacing), top, width, height));
            top += height + Spacing;
        }
        return finalSize;
    }
}
