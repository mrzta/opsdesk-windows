using OpsDesk.Core.Backups;
using OpsDesk.Core.Snippets;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewFinalRemoteTests
{
    [Theory]
    [InlineData("echo \\{{service}}")]
    [InlineData("echo `{{service}}`")]
    [InlineData("echo $'a {{service}}'")]
    public void Snippet_rejects_unsafe_contexts(string template) =>
        Assert.Throws<ArgumentException>(() =>
            SnippetTemplate.Render(template, null, new Dictionary<string, string> { ["service"] = "nginx" }));

    [Fact]
    public void Snippet_double_dash_must_be_a_standalone_token()
    {
        Dictionary<string, string> vars = new() { ["v"] = "-x" };
        Assert.Throws<ArgumentException>(() => SnippetTemplate.Render("cmd foo-- {{v}}", null, vars));
        Assert.Equal("cmd -- '-x'", SnippetTemplate.Render("cmd -- {{v}}", null, vars));
    }

    [Fact]
    public void ParseSnapshots_handles_null_and_leading_warning_lines()
    {
        Assert.Empty(BackupParser.ParseSnapshots("null"));
        Assert.Empty(BackupParser.ParseSnapshots("[WARNING] something odd\n[]"));
        Assert.Throws<FormatException>(() => BackupParser.ParseSnapshots(null));
        Assert.Throws<FormatException>(() => BackupParser.ParseSnapshots("{}"));
    }

    [Fact]
    public void Snippet_closed_ansi_c_with_escaped_quote_allows_placeholder_after()
    {
        Dictionary<string, string> vars = new() { ["arg"] = "v" };
        Assert.Equal("echo $'a\\'b' 'v'", SnippetTemplate.Render("echo $'a\\'b' {{arg}}", null, vars));
    }

    [Fact]
    public void Snippet_double_dash_followed_by_newline_is_not_a_separator()
    {
        Dictionary<string, string> vars = new() { ["arg"] = "-x" };
        Assert.Throws<ArgumentException>(() => SnippetTemplate.Render("cmd --\n{{arg}}", null, vars));
        Assert.Equal("cmd --\t'-x'", SnippetTemplate.Render("cmd --\t{{arg}}", null, vars));
    }
}
