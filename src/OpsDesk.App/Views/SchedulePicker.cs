using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace OpsDesk.App.Views;

/// <summary>Picks "every day" or a weekday and a time. Anything else can be typed as a systemd calendar expression.</summary>
internal sealed partial class SchedulePicker
{
    private static readonly string[] Days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    private static readonly string[] Names = ["Every Monday", "Every Tuesday", "Every Wednesday", "Every Thursday", "Every Friday", "Every Saturday", "Every Sunday"];

    [GeneratedRegex(@"^(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?\*-\*-\* ([01]\d|2[0-3]):([0-5]\d)(?::00)?$")]
    private static partial Regex Simple();

    private readonly ComboBox _repeat = new() { Header = "Runs", MinWidth = 180 };
    private readonly TimePicker _time = new() { Header = "At", ClockIdentifier = "24HourClock" };
    private readonly TextBox _custom = new() { Header = "Calendar expression (systemd)", MinWidth = 260 };

    public SchedulePicker(string schedule)
    {
        _repeat.Items.Add("Every day");
        foreach (string name in Names) _repeat.Items.Add(name);
        _repeat.Items.Add("Something else…");
        AutomationProperties.SetName(_time, "Time of the backup");
        Match match = Simple().Match(schedule.Trim());
        _time.Time = match.Success ? new TimeSpan(int.Parse(match.Groups[2].Value), int.Parse(match.Groups[3].Value), 0) : new TimeSpan(2, 30, 0);
        _custom.Text = schedule;
        _repeat.SelectedIndex = !match.Success ? Days.Length + 1 : match.Groups[1].Success ? Array.IndexOf(Days, match.Groups[1].Value) + 1 : 0;
        _repeat.SelectionChanged += (_, _) => Update();
        Update();
        View = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { _repeat, _time, _custom } };
    }

    public StackPanel View { get; }

    private bool IsCustom => _repeat.SelectedIndex > Days.Length;

    public string Value => IsCustom ? _custom.Text.Trim()
        : (_repeat.SelectedIndex > 0 ? Days[_repeat.SelectedIndex - 1] + " " : "") + $"*-*-* {_time.Time:hh\\:mm}:00";

    private void Update()
    {
        _custom.Visibility = IsCustom ? Visibility.Visible : Visibility.Collapsed;
        _time.Visibility = IsCustom ? Visibility.Collapsed : Visibility.Visible;
    }
}
