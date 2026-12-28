using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

/// <summary>The rows, menus and empty states that pages share. Import it with <c>using static</c>.</summary>
internal static class RowKit
{
    public static Brush Resource(string name) => Theming.ThemeBrushes.Get(name);

    public static Brush Brush(Tone tone) => tone switch
    {
        Tone.Good => PageKit.Good,
        Tone.Warn => PageKit.Warn,
        Tone.Bad => PageKit.Bad,
        _ => PageKit.Muted
    };

    /// <summary>One line that is cut off when it does not fit; the full text is in the tooltip.</summary>
    public static TextBlock Trimmed(string text, double size = 13, bool bold = false)
    {
        TextBlock block = PageKit.Text(text, size, bold, wrap: false);
        block.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(block, text);
        return block;
    }

    /// <summary>A name, a status in its colour and one line of details. Empty parts are left out.</summary>
    public static StackPanel Lines(string title, string status, Tone tone, string details, double titleSize = 14)
    {
        var text = new StackPanel { Spacing = 1 };
        if (title.Length > 0) text.Children.Add(Trimmed(title, titleSize, true));
        if (status.Length > 0) text.Children.Add(PageKit.Text(status, 12, fg: Brush(tone)));
        if (details.Length > 0) text.Children.Add(PageKit.Text(details, 12, fg: PageKit.Muted));
        return text;
    }

    /// <summary>A status icon, text that takes the free width, one main action and a menu for the rest.</summary>
    public static Grid Line(Tone tone, UIElement text, Button? action, MenuFlyout menu, string name)
    {
        var line = new Grid { ColumnSpacing = 12 };
        foreach (GridLength width in new[] { new GridLength(16), new(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto })
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = width });
        string glyph = tone switch { Tone.Good => "\uE73E", Tone.Warn => "\uE7BA", Tone.Bad => "\uEA39", _ => "\uE738" };
        line.Children.Add(new FontIcon { Glyph = glyph, FontSize = 14, Foreground = Brush(tone), VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 3, 0, 0) });
        Place(text, 1);
        if (action is not null) Place(action, 2);
        if (menu.Items.Count > 0)
        {
            var more = new Button { Content = new FontIcon { Glyph = "\uE712", FontSize = 14 }, Flyout = menu, VerticalAlignment = VerticalAlignment.Center };
            AutomationProperties.SetName(more, "More actions for " + name);
            ToolTipService.SetToolTip(more, "More actions");
            Place(more, 3);
        }
        return line;

        void Place(UIElement element, int column)
        {
            Grid.SetColumn((FrameworkElement)element, column);
            line.Children.Add(element);
        }
    }

    /// <param name="name">What a screen reader says, for example "Check repository nas".</param>
    public static Button Action(string label, Func<Task> run, string name)
    {
        var button = new Button { Content = label, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(button, name);
        button.Click += (_, _) => UiSafe.Fire(run(), label);
        return button;
    }

    public static void Add(MenuFlyout menu, string label, Func<Task> run) => Add(menu, label, () => UiSafe.Fire(run(), label));

    public static void Add(MenuFlyout menu, string label, Action run)
    {
        var item = new MenuFlyoutItem { Text = label };
        item.Click += (_, _) => run();
        menu.Items.Add(item);
    }

    public static Border Divider() => new() { Height = 1, Background = Resource("DividerStrokeColorDefaultBrush") };

    /// <summary>What to show when there is nothing to list: why, and what to do about it.</summary>
    public static Border Empty(string title, string text, Button? action = null)
    {
        var panel = new StackPanel { Spacing = 6 };
        panel.Children.Add(PageKit.Text(title, 14, true));
        if (text.Length > 0) panel.Children.Add(PageKit.Text(text, fg: PageKit.Muted));
        if (action is not null) panel.Children.Add(action);
        return PageKit.Card(panel);
    }

    /// <summary>Commands or output that can be selected but not changed.</summary>
    public static TextBox Code(string text, double maxHeight = 180)
    {
        var box = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12,
            MaxHeight = maxHeight
        };
        // WinUI cuts the text at the first line break when it is set before AcceptsReturn.
        box.Text = text;
        ScrollViewer.SetHorizontalScrollBarVisibility(box, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(box, ScrollBarVisibility.Auto);
        return box;
    }

    public static Task ShowTextAsync(XamlRoot root, string title, UIElement content) =>
        DialogGate.ShowAsync(new ContentDialog { XamlRoot = root, Title = title, Content = new ScrollViewer { Content = content, MaxHeight = 540 }, CloseButtonText = "Close" });
}
