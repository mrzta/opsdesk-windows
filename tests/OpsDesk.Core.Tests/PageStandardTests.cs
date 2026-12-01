using System.Text.RegularExpressions;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>Page Standard lint gate: no page may exceed the shared 1100 px content width.</summary>
public class PageStandardTests
{
    private static readonly Regex MaxWidth = new("MaxWidth=\"(\\d+)\"", RegexOptions.Compiled);

    [Fact]
    public void PagesDoNotExceedTheStandardContentWidth()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "OpsDesk.slnx"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        string views = Path.Combine(dir!, "src", "OpsDesk.App", "Views");
        List<string> violations = [];
        foreach (string file in Directory.EnumerateFiles(views, "*Page.xaml"))
        {
            foreach (Match match in MaxWidth.Matches(File.ReadAllText(file)))
            {
                if (int.TryParse(match.Groups[1].Value, out int width) && width > 1100)
                    violations.Add($"{Path.GetFileName(file)}: MaxWidth={width}");
            }
        }

        Assert.True(violations.Count == 0, "Pages above the 1100 px Page Standard: " + string.Join(", ", violations));
    }

    [Fact]
    public void CertificatesPageUsesTheStandardPaddingAndWidth()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "OpsDesk.slnx"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        string xaml = File.ReadAllText(Path.Combine(dir!, "src", "OpsDesk.App", "Views", "CertificatesPage.xaml"));
        Assert.Contains("Padding=\"24,16,24,24\"", xaml);
        Assert.Contains("MaxWidth=\"1100\"", xaml);
    }
}
