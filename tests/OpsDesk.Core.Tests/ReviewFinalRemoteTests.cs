using OpsDesk.Core.Backups;
using OpsDesk.Core.Security;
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
    public void Fixes_validate_inputs()
    {
        Assert.Throws<ArgumentException>(() => Fixes.EnableService("a; rm -rf /"));
        Assert.Throws<ArgumentException>(() => Fixes.SshdSetting("Port 1\nX", "no", "t"));
        Assert.Throws<ArgumentException>(() => Fixes.SshdSetting("Port", "1; id", "t"));
        Assert.Throws<ArgumentOutOfRangeException>(() => Fixes.EnableUfw([22], [70000]));
        Assert.Contains("/usr/sbin/sshd -t", Fixes.SshdSetting("MaxAuthTries", "3", "t").Script);
        Assert.Contains("chmod 644 /etc/apt/keyrings/crowdsec.gpg", Fixes.InstallCrowdSec().Script);
    }

    [Fact]
    public void Root_and_kbdint_fixes_not_offered_when_pubkey_disabled()
    {
        var f = SecurityParser.Parse("root=1\npriv=1\nsshd_permitrootlogin=yes\nsshd_kbdinteractiveauthentication=yes\nsshd_pubkeyauthentication=no\n");
        var findings = SecurityAdvisor.Evaluate(f).Findings;
        Assert.Empty(findings.Single(x => x.Id == "ssh-root").Fixes);
        Assert.Empty(findings.Single(x => x.Id == "ssh-kbdint").Fixes);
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

    [Fact]
    public void Password_auth_fix_not_offered_when_pubkey_disabled()
    {
        var f = SecurityParser.Parse("root=1\npriv=1\nsshd_passwordauthentication=yes\nsshd_pubkeyauthentication=no\n");
        Assert.DoesNotContain(SecurityAdvisor.Evaluate(f).Findings, x => x.Id == "ssh-password");
    }
}
