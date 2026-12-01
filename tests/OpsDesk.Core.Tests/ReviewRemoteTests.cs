using System.Net;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Models;
using OpsDesk.Core.Proxmox;
using OpsDesk.Core.Security;
using OpsDesk.Core.Snippets;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewSecurityTests
{
    private const string Base = """
        root=1
        priv=1
        ufw_installed=1
        ufw_state=Status: inactive
        sshd_port=2222
        sshd_port=2200
        sshd_permitrootlogin=yes
        sshd_passwordauthentication=yes
        sshd_kbdinteractiveauthentication=yes
        listen=tcp [::]:443
        """;

    [Fact]
    public void Unprivileged_probe_does_not_report_missing_firewall()
    {
        var f = SecurityParser.Parse(Base.Replace("priv=1", "priv=0").Replace("root=1", "root=0"));
        var r = SecurityAdvisor.Evaluate(f);
        Assert.DoesNotContain(r.Findings, x => x.Id == "no-firewall");
    }

    [Fact]
    public void Multiple_ssh_ports_are_all_allowed_by_ufw_fix()
    {
        var f = SecurityParser.Parse(Base);
        Assert.Contains(2222, f.SshPorts);
        Assert.Contains(2200, f.SshPorts);
        var fix = SecurityAdvisor.Evaluate(f).Findings.Single(x => x.Id == "no-firewall").Fixes[0];
        int enable = fix.Script.IndexOf("ufw --force enable", StringComparison.Ordinal);
        Assert.InRange(fix.Script.IndexOf("allow 2222/tcp", StringComparison.Ordinal), 0, enable);
        Assert.InRange(fix.Script.IndexOf("allow 2200/tcp", StringComparison.Ordinal), 0, enable);
        Assert.Contains("SSH_CONNECTION", fix.Script);
    }

    [Fact]
    public void Ssh_hardening_fixes_verify_keys_and_are_risky()
    {
        var r = SecurityAdvisor.Evaluate(SecurityParser.Parse(Base));
        var root = r.Findings.Single(x => x.Id == "ssh-root").Fixes[0];
        var pw = r.Findings.Single(x => x.Id == "ssh-password").Fixes[0];
        var kbd = r.Findings.Single(x => x.Id == "ssh-kbdint").Fixes[0];
        Assert.True(root.Risky);
        Assert.Contains("authorized_keys", root.Script);
        Assert.Contains("authorized_keys", pw.Script);
        Assert.Contains("authorized_keys", kbd.Script);
    }

    [Fact]
    public void CrowdSec_install_is_pinned_and_risky_without_pipe_to_shell()
    {
        var fix = Fixes.InstallCrowdSec();
        Assert.True(fix.Risky);
        Assert.DoesNotContain("install.crowdsec.net", fix.Script);
        Assert.DoesNotContain("| sh", fix.Script);
        Assert.Contains("sha256sum", fix.Script);
    }
}

public class ReviewSnippetTests
{
    private static string Render(string template, string value) =>
        SnippetTemplate.Render(template, null, new Dictionary<string, string> { ["service"] = value });

    [Theory]
    [InlineData("$(reboot)")]
    [InlineData("`reboot`")]
    [InlineData("a'b")]
    [InlineData("a\"b")]
    [InlineData("a;rm -rf /")]
    public void Hostile_values_are_quoted_as_one_word(string value)
    {
        string s = Render("systemctl restart -- {{service}}", value);
        Assert.StartsWith("systemctl restart -- '", s);
        Assert.EndsWith("'", s);
    }

    [Theory]
    [InlineData("echo '{{service}}'")]
    [InlineData("echo \"{{service}}\"")]
    public void Placeholders_inside_quotes_are_rejected(string template) =>
        Assert.Throws<ArgumentException>(() => Render(template, "x"));

    [Fact]
    public void Nul_bytes_are_rejected() =>
        Assert.Throws<ArgumentException>(() => Render("journalctl -u {{service}}", "a\0b"));

    [Fact]
    public void Leading_dash_values_are_rejected_without_option_terminator() =>
        Assert.Throws<ArgumentException>(() => Render("journalctl -u {{service}}", "--vacuum-size=1"));

    [Fact]
    public void Leading_dash_values_are_allowed_after_option_terminator() =>
        Assert.Contains("'-x'", Render("systemctl status -- {{service}}", "-x"));
}

public class ReviewRemoteCommandTests
{
    [Fact]
    public void FileTailFollow_rejects_leading_dash_and_uses_terminator()
    {
        Assert.ThrowsAny<ArgumentException>(() => RemoteActionCommands.FileTailFollow("-f"));
        Assert.Contains(" -- ", RemoteActionCommands.FileTailFollow("/var/log/syslog"));
    }

    [Fact]
    public void CronJobRunNow_rejects_bad_user()
    {
        var job = new CronJobInfo("/etc/cron.d/x", "* * * * *", "-evil", "/bin/true");
        Assert.ThrowsAny<ArgumentException>(() => RemoteActionCommands.CronJobRunNow(job));
    }

    [Fact]
    public void CronJobRunNow_puts_option_terminator_before_user()
    {
        var job = new CronJobInfo("/etc/cron.d/x", "* * * * *", "www-data", "/bin/true");
        string s = RemoteActionCommands.CronJobRunNow(job);
        Assert.Contains("-- 'www-data'", s);
    }

    [Fact]
    public void VolumeInspect_rejects_leading_dash() =>
        Assert.ThrowsAny<ArgumentException>(() => DockerDepthCommands.VolumeInspect("--all"));

    [Fact]
    public void Audit_and_metrics_scripts_force_C_locale()
    {
        Assert.StartsWith("export LC_ALL=C", LinuxAuditParser.AuditCommand.TrimStart());
        Assert.StartsWith("export LC_ALL=C", LinuxMetricsParser.ProbeCommand.TrimStart());
    }
}

public class ReviewProxmoxTests
{
    private static PveTask Task(string upid, string node = "pve") =>
        new(upid, node, "qmstart", "100", "root@pam", DateTimeOffset.UnixEpoch, null, "");

    private static PveGuest Guest(int vmid, string node = "pve") =>
        new(vmid, "g", node, "qemu", "running", 0, 1, 0, 0, 0, 0, 0, false);

    [Theory]
    [InlineData("UPID:pve:1/../x")]
    [InlineData("nope")]
    public void TaskLog_rejects_bad_upid(string upid) =>
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.TaskLog(Task(upid)));

    [Theory]
    [InlineData("..")]
    [InlineData("-x")]
    public void Bad_node_names_are_rejected(string node) =>
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.Snapshots(Guest(100, node)));

    [Fact]
    public void Non_positive_vmid_is_rejected() =>
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.Power(Guest(0), "start"));
}

public class ReviewResticTests
{
    private static BackupPlan Good() => new()
    {
        Name = "nightly", Kind = ResticRepoKind.Local, Location = "/mnt/b", Paths = ["/srv"]
    };

    private static BackupPlan Bad() => new()
    {
        Name = "x;rm -rf /", Kind = ResticRepoKind.Local, Location = "/mnt/b", Paths = ["/srv"]
    };

    [Fact]
    public void Builders_reject_invalid_plans()
    {
        BackupPlan p = Bad();
        Assert.Throws<ArgumentException>(() => ResticBackupBuilder.BuildEnvFile(p));
        Assert.Throws<ArgumentException>(() => ResticBackupBuilder.BuildServiceUnit(p));
        Assert.Throws<ArgumentException>(() => ResticBackupBuilder.BuildTimerUnit(p));
        Assert.Throws<ArgumentException>(() => ResticBackupBuilder.BuildInstallScript(p));
    }

    [Fact]
    public void EnvFile_values_are_shell_quoted()
    {
        BackupPlan p = Good();
        p.Kind = ResticRepoKind.S3;
        p.Location = "s3.example.com/bucket";
        p.AccessKey = "AKEXAMPLE";
        p.SecretKey = "pa$(x) y";
        string env = ResticBackupBuilder.BuildEnvFile(p);
        Assert.Contains("AWS_SECRET_ACCESS_KEY='pa$(x) y'", env);
    }

    [Fact]
    public void Install_script_propagates_prune_failure()
    {
        string s = ResticBackupBuilder.BuildBackupScript(Good());
        Assert.Contains("prune FAILED", s);
        Assert.Contains("exit 1", s);
    }

    [Fact]
    public void ParseSnapshots_handles_null_and_null_elements()
    {
        Assert.Throws<FormatException>(() => BackupParser.ParseSnapshots(null));
        Assert.Empty(BackupParser.ParseSnapshots("[null]"));
        Assert.Throws<FormatException>(() => BackupParser.ParseSnapshots("{}"));
    }
}

public class ReviewDiscoveryTests
{
    [Fact]
    public void SshConfig_global_options_before_first_Host_apply()
    {
        var hosts = SshConfigImporter.ParseConfig("User deploy\nHost web\n  HostName 192.0.2.10\n");
        Assert.Single(hosts);
        Assert.Equal("deploy", hosts[0].Username);
    }

    [Fact]
    public void KnownHosts_accepts_tabs_and_rejects_bad_ports()
    {
        var hosts = SshConfigImporter.ParseKnownHosts("192.0.2.5\tssh-ed25519 AAAA\n[192.0.2.6]:99999 ssh-ed25519 AAAA\n");
        Assert.Contains(hosts, h => h.Hostname == "192.0.2.5");
        Assert.DoesNotContain(hosts, h => h.Hostname == "192.0.2.6");
    }

    [Fact]
    public void LanScanner_guards_and_privacy()
    {
        Assert.Empty(LanScanner.EnumerateSubnet(IPAddress.Parse("192.0.2.5"), IPAddress.Parse("255.255.255.0"), 0));
        Assert.True(LanScanner.IsPrivateIPv4(IPAddress.Parse("10.0.0.1")));
        Assert.False(LanScanner.IsPrivateIPv4(IPAddress.Parse("8.8.8.8")));
        Assert.False(LanScanner.IsPrivateIPv4(IPAddress.Parse("172.32.0.1")));
    }

    [Fact]
    public void Banner_control_and_ansi_sequences_are_stripped()
    {
        string clean = LanScanner.SanitizeBanner("SSH-2.0-Open\u001b[31mSSH\u0007_9\r");
        Assert.Equal("SSH-2.0-OpenSSH_9", clean);
    }

    [Fact]
    public void HostsTransfer_skips_invalid_and_tolerates_null_hosts()
    {
        Assert.Empty(HostsTransfer.Import("""{"format":"opsdesk-hosts","hosts":null}""", []).Merged);

        const string json = """
            {"format":"opsdesk-hosts","hosts":[
              {"name":"ok","hostname":"192.0.2.1","username":"root"},
              {"name":"bad","hostname":"-oProxyCommand=x","username":"root"},
              {"name":"bad2","hostname":"192.0.2.2","username":"a\nb"},
              {"name":"bad3","hostname":"192.0.2.3","authMethod":99}
            ]}
            """;
        ImportResult res = HostsTransfer.Import(json, []);
        Assert.Single(res.Merged);
        Assert.Equal(3, res.Skipped);
    }
}
