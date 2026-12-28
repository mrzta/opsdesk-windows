using System.Text.RegularExpressions;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>Checks the markup of every page, so all pages start at the same place and fit in the window.</summary>
public class PageStandardTests
{
    private static readonly Regex Width = new("(?:MaxWidth|ContentWidth)=\"(\\d+)\"", RegexOptions.Compiled);
    private static readonly Regex Column = new(@"<ScrollViewer[^<>]*>\s*<StackPanel\b[^<>]*(?:Padding=""24,16,24,24""|MaxWidth=)", RegexOptions.Compiled);

    private static string AppFolder()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "OpsDesk.slnx"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        return Path.Combine(dir, "src", "OpsDesk.App");
    }

    private static IEnumerable<(string Name, string Markup)> Pages() =>
        Directory.EnumerateFiles(Path.Combine(AppFolder(), "Views"), "*Page.xaml")
            .Select(file => (Path.GetFileName(file), Regex.Replace(File.ReadAllText(file), "<!--.*?-->", "", RegexOptions.Singleline)));

    [Fact]
    public void NoPageIsWiderThan1100()
    {
        string[] wide = [.. Pages().Where(page => Width.Matches(page.Markup).Any(match => int.Parse(match.Groups[1].Value) > 1100)).Select(page => page.Name)];
        Assert.Empty(wide);
    }

    /// <summary>WinUI pushes a StackPanel with MaxWidth out of the window when it is the content of a ScrollViewer. PageStack does not have that problem.</summary>
    [Fact]
    public void ScrollingPagesUseThePageStack()
    {
        string[] own = [.. Pages().Where(page => Column.IsMatch(page.Markup)).Select(page => page.Name)];
        Assert.Empty(own);
        Assert.True(Pages().Count(page => page.Markup.Contains("<local:PageStack")) >= 14);
    }

    /// <summary>
    /// WinUI cuts the text of a TextBox at the first line break when Text is set before AcceptsReturn. That hid most of a script in approval dialogs, and
    /// an editor would have saved only the first line of a file.
    /// </summary>
    [Fact]
    public void MultiLineTextIsSetAfterAcceptsReturn()
    {
        Regex tooEarly = new(@"new TextBox\s*\{(?:(?!AcceptsReturn|new TextBox\b|;).)*?[\s,{]Text\s*=(?:(?!new TextBox\b|;).)*?AcceptsReturn\s*=\s*true", RegexOptions.Singleline);
        string[] wrong = [.. Directory.EnumerateFiles(AppFolder(), "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar))
            .Where(file => tooEarly.IsMatch(File.ReadAllText(file))).Select(file => Path.GetFileName(file))];
        Assert.Empty(wrong);
        Assert.Matches(tooEarly, "new TextBox { Header = \"a\", Text = body, IsReadOnly = true, AcceptsReturn = true }");
        Assert.DoesNotMatch(tooEarly, "new TextBox { AcceptsReturn = true, Text = body }");
    }
}
