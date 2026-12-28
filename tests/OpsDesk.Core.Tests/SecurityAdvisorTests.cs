using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SecurityAdvisorTests
{
    private const string Sample = """
        os=Debian GNU/Linux 13 (trixie)
        root=1
        apt=1
        f2b_installed=0
        f2b_active=inactive
        cs_installed=0
        cs_active=inactive
        ufw_installed=1
        ufw_state=Status: inactive
        nft_lines=0
        input_drop=0
        sshd_port=2222
        sshd_permitrootlogin=yes
        sshd_passwordauthentication=yes
        sshd_maxauthtries=6
        unattended=0
        pending=14
        sec_updates=12
        reboot=1
        failed_logins=420
        accepted_logins=3
        attacker=1.2.3.4:200
        attacker=2001:db8::1:30
        listen=tcp 0.0.0.0:2222
        listen=tcp 127.0.0.1:5432
        listen=tcp [::]:443
        listen=udp 0.0.0.0:51820
        """;

    [Fact]
    public void Parser_reads_facts_and_ignores_loopback_listeners()
    {
        var f = SecurityParser.Parse(Sample);
        Assert.Equal(2222, f.SshPort);
        Assert.Equal(420, f.FailedLogins24h);
        Assert.Equal(("2001:db8::1", 30), f.TopAttackers[1]);
        Assert.DoesNotContain(f.Ports, p => p.Port == 5432);
        Assert.Contains(f.Ports, p => p.Port == 51820 && p.Public);
    }

    [Fact]
    public void Bare_server_scores_poorly_with_actionable_fixes()
    {
        var r = SecurityAdvisor.Evaluate(SecurityParser.Parse(Sample));
        Assert.Equal("F", r.Grade);
        var ids = r.Findings.Select(x => x.Id).ToHashSet();
        Assert.Superset(new HashSet<string> { "no-bruteforce", "no-firewall", "ssh-root", "ssh-password", "ssh-tries", "no-unattended", "sec-updates", "reboot" }, ids);
        Assert.All(r.Findings.Where(x => x.Penalty > 0 && x.Id is not ("reboot" or "exposed-ports")), x => Assert.NotEmpty(x.Fixes));
    }

    [Fact]
    public void Firewall_fix_allows_ssh_before_enabling()
    {
        var f = SecurityParser.Parse(Sample);
        var fix = SecurityAdvisor.Evaluate(f).Findings.Single(x => x.Id == "no-firewall").Fixes[0];
        Assert.True(fix.Risky);
        Assert.True(fix.Script.IndexOf("allow 2222/tcp") < fix.Script.IndexOf("ufw --force enable"));
        Assert.Contains("allow 443/tcp", fix.Script);
    }

    [Fact]
    public void Parser_accepts_nonce_prefixed_lines_and_rejects_foreign_lines()
    {
        SecurityFacts f = SecurityParser.Parse("""
            abc12345:root=1
            abc12345:sshd_port=2222
            foreign:root=0
            foreign:sshd_port=22
            """, "abc12345");

        Assert.True(f.IsRoot);
        Assert.Equal([2222], f.SshPorts);
    }

    [Fact]
    public void Hardened_server_gets_top_grade()
    {
        var f = SecurityParser.Parse("""
            root=1
            apt=1
            cs_installed=1
            cs_active=active
            cs_bouncers=1
            ufw_state=Status: active
            sshd_permitrootlogin=prohibit-password
            sshd_passwordauthentication=no
            sshd_maxauthtries=3
            unattended=1
            pending=0
            sec_updates=0
            """);
        var r = SecurityAdvisor.Evaluate(f);
        Assert.Equal(100, r.Score);
        Assert.Equal("A", r.Grade);
    }
}
