using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SecurityDeepTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private const string Sample = """
        @@CS|1
        @@CSVER|version: v1.6.4
        @@CSSVC|active
        @@CSBSVC|inactive
        @@LOCAL_BEGIN
        [{"id":1,"source":{"cn":"CN","as_name":"Example AS","value":"198.51.100.7"},"events_count":12,"start_at":"2026-12-01T10:00:00Z","stop_at":"2026-12-01T10:05:00Z",
          "decisions":[{"origin":"crowdsec","scenario":"crowdsecurity/ssh-bf","type":"ban","value":"198.51.100.7","duration":"3h59m30s"},
                       {"origin":"CAPI","scenario":"x/y","type":"ban","value":"203.0.113.9","duration":"1h"}]}]
        @@LOCAL_END
        @@COMM|15809
        @@COMMSC|9000|crowdsecurity/http-probing
        @@COMMSC|6809|crowdsecurity/ssh-bf
        @@BOUNCERS_BEGIN
        [{"name":"fw","last_pull":"2026-12-01T11:50:00Z","revoked":false}]
        @@BOUNCERS_END
        @@F2B|1|active
        @@F2BJ|sshd|2|40
        @@F2B24|7
        @@FW|ufw|Status: active
        @@FW|nft-tables|0
        @@FW|firewalld|inactive
        @@SSHD_BEGIN
        permitrootlogin no
        passwordauthentication yes
        @@SSHD_END
        @@AKFILE|root|1764500000
        @@AK|root|ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop
        @@SUDOGRP|sudo:alice,bob;
        @@NOPASSWD|alice ALL=(ALL) NOPASSWD: ALL
        """;

    [Fact]
    public void Local_decisions_exclude_community_origins()
    {
        HostSecurityDeep d = SecurityDeepParser.Parse(Sample, Now);
        LocalDecision l = Assert.Single(d.Cs.Local);
        Assert.Equal("198.51.100.7", l.Ip);
        Assert.Equal(12, l.Hits);
        Assert.Equal(Now + new TimeSpan(3, 59, 30), l.ExpiresAt);
    }

    [Fact]
    public void Community_is_an_aggregate_only()
    {
        CsDeep cs = SecurityDeepParser.Parse(Sample, Now).Cs;
        Assert.Equal(15809, cs.CommunityCount);
        Assert.Equal(2, cs.CommunityByScenario.Count);
        Assert.True(cs.EnforcementStopped);
    }

    [Fact]
    public void Parses_f2b_firewall_keys_and_sudo()
    {
        HostSecurityDeep d = SecurityDeepParser.Parse(Sample, Now);
        Assert.Equal(2, d.F2b.Banned);
        Assert.Equal(7, d.F2b.Bans24h);
        Assert.Equal("ufw", d.Firewall);
        Assert.Single(d.Keys);
        Assert.NotNull(d.Keys[0].Added);
        Assert.Single(d.NoPasswd);
        Assert.Contains("sudo:alice,bob", d.SudoGroups);
        Assert.NotNull(d.Sshd);
        Assert.Contains(d.Sshd!.Problems, p => p.Contains("Password", StringComparison.Ordinal));
    }

    [Fact]
    public void Missing_tools_give_empty_state()
    {
        HostSecurityDeep d = SecurityDeepParser.Parse("@@CS|0\n", Now);
        Assert.False(d.Cs.Installed);
        Assert.False(d.F2b.Installed);
        Assert.Null(d.Sshd);
    }

    [Theory]
    [InlineData("167h", 167 * 60)]
    [InlineData("3h59m12.5s", 239)]
    [InlineData("30m", 30)]
    public void Parses_go_durations(string s, int minutes) =>
        Assert.Equal(minutes, (int)SecurityDeepParser.Duration(s)!.Value.TotalMinutes);

    [Fact]
    public void Stale_bouncer_after_five_minutes()
    {
        var b = new CrowdSecBouncer("fw", "", "2026-12-01T11:50:00Z", true);
        Assert.True(SecurityDeepParser.IsBouncerStale(b, Now));
        Assert.False(SecurityDeepParser.IsBouncerStale(b, new DateTimeOffset(2026, 12, 1, 11, 52, 0, TimeSpan.Zero)));
    }

    [Fact]
    public void Pause_script_always_has_a_clamped_resume_timer()
    {
        string s = EnforcementPause.PauseScript(TimeSpan.FromDays(2), OpsDesk.Core.Models.PrivilegeEscalationMode.None);
        Assert.Contains("--on-active=14400s", s, StringComparison.Ordinal);
        Assert.Contains("systemd-run", s, StringComparison.Ordinal);
        Assert.Contains("--on-active=60s", EnforcementPause.PauseScript(TimeSpan.Zero, OpsDesk.Core.Models.PrivilegeEscalationMode.None), StringComparison.Ordinal);
        Assert.DoesNotContain("\r", s, StringComparison.Ordinal);
    }

    [Fact]
    public void Exposure_assessment()
    {
        Assert.Equal(ExposureLevel.Critical, ExposureAssessor.Assess(new ListeningPort("tcp", "0.0.0.0", 5432, true), [22]).Level);
        Assert.Equal(ExposureLevel.Ok, ExposureAssessor.Assess(new ListeningPort("tcp", "0.0.0.0", 443, true), [22]).Level);
        Assert.Equal(ExposureLevel.Ok, ExposureAssessor.Assess(new ListeningPort("tcp", "0.0.0.0", 2222, true), [2222]).Level);
        Assert.Equal(ExposureLevel.Warning, ExposureAssessor.Assess(new ListeningPort("tcp", "0.0.0.0", 9000, true), [22]).Level);
    }
}
