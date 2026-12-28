using System.Collections.ObjectModel;
using System.Collections.Specialized;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;

namespace OpsDesk.App.Views;

/// <summary>One page of <see cref="TabPages"/>.</summary>
public sealed partial class TabPage : ContentControl
{
    public static readonly DependencyProperty HeaderProperty = DependencyProperty.Register(nameof(Header), typeof(string), typeof(TabPage),
        new PropertyMetadata("", (page, e) => { ((TabPage)page).Tab.Text = (string)e.NewValue; AutomationProperties.SetName(page, (string)e.NewValue); }));

    internal SelectorBarItem Tab { get; } = new();

    public string Header { get => (string)GetValue(HeaderProperty); set => SetValue(HeaderProperty, value); }

    public TabPage()
    {
        HorizontalContentAlignment = HorizontalAlignment.Stretch;
        VerticalContentAlignment = VerticalAlignment.Stretch;
        IsTabStop = false;
        Visibility = Visibility.Collapsed;
    }
}

/// <summary>Tabs with their pages, in the same style on every page of the app. The page fills the space that is left.</summary>
[ContentProperty(Name = nameof(Items))]
public sealed partial class TabPages : Grid
{
    private readonly SelectorBar _bar = new();

    public ObservableCollection<TabPage> Items { get; } = [];

    public event EventHandler? SelectionChanged;

    public TabPages()
    {
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        Children.Add(_bar);
        Items.CollectionChanged += OnItemsChanged;
        _bar.SelectionChanged += (_, _) =>
        {
            foreach (TabPage page in Items) page.Visibility = page.Tab == _bar.SelectedItem ? Visibility.Visible : Visibility.Collapsed;
            SelectionChanged?.Invoke(this, EventArgs.Empty);
        };
    }

    public TabPage? SelectedItem
    {
        get => Items.FirstOrDefault(page => page.Tab == _bar.SelectedItem);
        set { if (value is not null) _bar.SelectedItem = value.Tab; }
    }

    public int SelectedIndex
    {
        get => SelectedItem is { } page ? Items.IndexOf(page) : -1;
        set => SelectedItem = Items[value];
    }

    private void OnItemsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        foreach (TabPage page in e.NewItems ?? Array.Empty<TabPage>())
        {
            SetRow(page, 1);
            Children.Add(page);
            _bar.Items.Add(page.Tab);
            _bar.SelectedItem ??= page.Tab;
        }
    }
}
