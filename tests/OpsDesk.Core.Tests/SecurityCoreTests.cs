using System.Text.Json;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>The rules are tested in Rust. These tests check that every result reaches C# complete.</summary>
public class SecurityCoreTests
{
    [Fact]
    public void Fixes_that_end_password_sign_in_are_recognised()
    {
        SecurityReport report = SecurityScan.Read("root=1\npriv=1\npkgmgr=apt\nsshd_permitrootlogin=yes\nsshd_passwordauthentication=yes\nsshd_maxauthtries=6\n##END", "", DateTimeOffset.UtcNow)!;
        Remediation Fix(string id) => report.Findings.Single(f => f.Id == id).Fixes[0];
        Assert.True(SecurityActions.TurnsOffPasswords(Fix("ssh-password").Script, "admin"));
        Assert.True(SecurityActions.TurnsOffPasswords(Fix("ssh-root").Script, "root"));
        Assert.False(SecurityActions.TurnsOffPasswords(Fix("ssh-root").Script, "admin"));
        Assert.False(SecurityActions.TurnsOffPasswords(Fix("ssh-tries").Script, "root"));
    }

    private const string Nonce = "0a1b2c3d";
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static SecurityReport Scan()
    {
        string[] lines = ["root=1", "priv=1", "pkgmgr=apt", "sshd_permitrootlogin=yes", "sshd_passwordauthentication=yes", "listen=tcp *:5432", "listen=tcp *:22", "##END"];
        return SecurityScan.Read("root=0\n" + string.Join('\n', lines.Select(line => $"{Nonce}:{line}")), Nonce, Now)!;
    }

    private static JsonElement Reading() => SecurityActions.Read("""
        @@NOW|1796126400
        @@ROOT|1
        @@CS|1
        @@CSSVC|active
        @@CSBSVC|inactive
        @@LOCAL_BEGIN
        [{"source":{"cn":"NL"},"events_count":12,"stop_at":"2026-12-01 11:05:00 +0000 UTC","decisions":[{"origin":"crowdsec","scenario":"a/ssh-bf","value":"198.51.100.7","duration":"1h"}]}]
        @@LOCAL_END
        @@CAPI_ENROLLED|1
        @@F2B|1|active
        @@AK|root|ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop
        @@SUDOGRP|sudo:alice;
        """, Now);

    private static SecurityHost Host(params string[] accepted) => new("web-01", "root", 22, Scan(), null, Reading(), accepted);

    [Fact]
    public void Report_HasFindingsWithFixesAndSurvivesASecondTrip()
    {
        SecurityReport report = Scan();
        Assert.Equal(Now, report.ScannedAt);
        SecurityFinding root = Assert.Single(report.Findings, f => f.Id == "ssh-root");
        Assert.Equal(FindingSeverity.Critical, root.Severity);
        Assert.True(Assert.Single(root.Fixes).Risky);
        Assert.Contains("PermitRootLogin", root.Fixes[0].Script);
        Assert.Null(SecurityScan.Read("root=1", Nonce, Now));
        Assert.Null(SecurityScan.Read(null, Nonce, Now));

        SecuritySummary summary = SecurityPostureStore.Summarize(Guid.NewGuid(), report);
        Assert.Equal(report.Score, summary.Score);
        Assert.Contains(summary.Findings!, f => f.Id == "ssh-root" && f.Severity == FindingSeverity.Critical);
    }

    [Fact]
    public void View_FillsEverySection()
    {
        SecurityView view = SecurityView.Create([Host()], "", Now);
        Assert.Equal([SecuritySection.Findings, SecuritySection.Hosts, SecuritySection.Ports, SecuritySection.Attacks], view.Tiles.Select(t => t.Id));
        Assert.Contains(view.Findings, f => f.Open && f.Finding >= 0 && f.Severity == FindingSeverity.Critical);
        Assert.True(view.Ports[0].Risky);
        SecurityProtection protection = Assert.Single(view.Protection);
        Assert.True(protection.Crowdsec!.CanResume);
        Assert.Equal("198.51.100.7", Assert.Single(protection.Crowdsec.Bans).Ip);
        Assert.Equal(24, protection.Crowdsec.Hours.Count);
        Assert.NotNull(protection.Fail2ban);
        Assert.Single(view.Warnings);
        Assert.True(Assert.Single(view.Keys).OwnAccount);
        Assert.Single(view.Ssh);
        Assert.Single(view.Sudo);
        Assert.Empty(SecurityView.Create([Host()], "somebody else", Now).Keys);
    }

    [Fact]
    public void View_ShowsAHostThatWasNeverReached()
    {
        SecurityHost host = new("web-01", "root", 22, null, null, null, [], "No route to host", "No route to host");
        SecurityView view = SecurityView.Create([host], "", Now);
        Assert.Contains("No route to host", view.Hosts[0].Status);
        Assert.Contains("No route to host", view.Protection[0].Note);
    }

    [Fact]
    public void Issues_RespectAcceptedRisks()
    {
        Assert.Contains(SecurityIssue.Find(Host(), Now), i => i.Tag == "sec:web-01:critical" && i.Severity == SecSeverity.Critical);
        Assert.DoesNotContain(SecurityIssue.Find(Host("ssh-root"), Now), i => i.Tag == "sec:web-01:critical");
    }

    [Fact]
    public void Commands_ApplyTheElevationAndRejectBadInput()
    {
        Assert.StartsWith("if [ \"$(id -u)\" -eq 0 ]", SecurityActions.Unban("192.0.2.1", PrivilegeEscalationMode.SudoNoPass));
        Assert.Contains("--range", SecurityActions.Unban("192.0.2.0/24", PrivilegeEscalationMode.None));
        Assert.Contains("--on-active=900s", SecurityActions.Pause(TimeSpan.FromMinutes(15), PrivilegeEscalationMode.None));
        Assert.Contains("doas", SecurityActions.Resume(PrivilegeEscalationMode.Doas));
        Assert.Contains("sharing: ", SecurityActions.SetSharing(false, PrivilegeEscalationMode.None));
        Assert.DoesNotContain('\r', SecurityActions.ReadCommand(PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => SecurityActions.Unban("192.0.2.1; id", PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => SecurityActions.SearchLogs("", PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => SecurityActions.RemoveKey("a;id", "SHA256:abcdefghijklmnopqrstuvwxyz", PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => SecurityScan.Command("not a nonce"));
    }

    [Fact]
    public void Lookup_AnswersInASentence()
    {
        Assert.Equal(new LookupResult(false, "192.0.2.1 is not blocked."), SecurityActions.ReadLookup("192.0.2.1", "[]", ok: true));
        Assert.Null(SecurityActions.ReadLookup("192.0.2.1", "CrowdSec is not installed.", ok: false).Blocked);
        Assert.Equal(3, SecurityActions.RotationSteps(["web-01"]).Split('\n').Length);
    }
}
