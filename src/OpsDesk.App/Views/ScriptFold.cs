using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace OpsDesk.App.Views;

/// <summary>
/// The exact command behind a question. Folded behind a link, so the question stays short; open where the command
/// itself is what the user approves (AI commands, the user's own commands).
/// </summary>
public sealed partial class ScriptFold : StackPanel
{
    private readonly TextBox _box;
    private string _script;

    public ScriptFold(string script = "", bool open = false, string what = "script")
    {
        Spacing = 6;
        _script = script;
        _box = RowKit.Code(script, 260);
        // Long lines wrap: a script that is cut off at the edge cannot be read.
        _box.TextWrapping = TextWrapping.Wrap;
        AutomationProperties.SetName(_box, "The " + what);

        var links = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        HyperlinkButton copy = PageKit.LinkButton("Copy", () => ClipboardHelper.Copy(_script));
        AutomationProperties.SetName(copy, "Copy the " + what);
        if (!open)
        {
            HyperlinkButton? toggle = null;
            toggle = PageKit.LinkButton("Show " + what, () =>
            {
                bool show = _box.Visibility == Visibility.Collapsed;
                _box.Visibility = copy.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
                toggle!.Content = (show ? "Hide " : "Show ") + what;
            });
            _box.Visibility = copy.Visibility = Visibility.Collapsed;
            links.Children.Add(toggle);
        }
        links.Children.Add(copy);
        Children.Add(links);
        Children.Add(_box);
    }

    public string Script
    {
        get => _script;
        set => _box.Text = _script = value;
    }
}
