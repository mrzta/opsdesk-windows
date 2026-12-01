using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SecurityIntelTests
{
    private static string RsaLine(int bits, string comment)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(bits);
        System.Security.Cryptography.RSAParameters p = rsa.ExportParameters(false);
        static byte[] Str(byte[] b) => [.. new[] { (byte)(b.Length >> 24), (byte)(b.Length >> 16), (byte)(b.Length >> 8), (byte)b.Length }, .. b];
        static byte[] Mp(byte[] b) => Str(b.Length > 0 && (b[0] & 0x80) != 0 ? [0, .. b] : b);
        byte[] blob = [.. Str(System.Text.Encoding.ASCII.GetBytes("ssh-rsa")), .. Mp(p.Exponent!), .. Mp(p.Modulus!)];
        return $"ssh-rsa {Convert.ToBase64String(blob)} {comment}";
    }

    [Fact]
    public void Alerts_parse_and_top_scenarios()
    {
        string json = "[{\"scenario\":\"crowdsecurity/ssh-bf\",\"events_count\":6,\"start_at\":\"2026-01-01T10:00:00Z\",\"stop_at\":\"2026-01-01T10:01:00Z\",\"source\":{\"ip\":\"192.0.2.9\",\"cn\":\"NL\",\"as_name\":\"Example AS\"}},{\"scenario\":\"crowdsecurity/ssh-bf\",\"source\":{\"value\":\"192.0.2.10\"}}]";
        var a = SecurityIntel.ParseAlerts(json);
        Assert.Equal(2, a.Count);
        Assert.Equal("NL", a[0].Country);
        Assert.Equal("192.0.2.10", a[1].SourceIp);
        Assert.Equal(("crowdsecurity/ssh-bf", 2), SecurityIntel.TopScenarios(a)[0]);
        Assert.Empty(SecurityIntel.ParseAlerts("not json"));
        Assert.Empty(SecurityIntel.ParseAlerts(null));
    }

    [Fact]
    public void Spike_needs_3x_hourly_average()
    {
        var now = DateTimeOffset.UtcNow;
        var steady = Enumerable.Range(0, 168).Select(i => now.AddHours(-i - 1.5)).ToList();
        var burst = steady.Concat(Enumerable.Range(0, 8).Select(i => now.AddMinutes(-i))).ToList();
        Assert.False(SecurityIntel.IsAttackSpike(steady, now));
        Assert.True(SecurityIntel.IsAttackSpike(burst, now));
        Assert.False(SecurityIntel.IsAttackSpike(Enumerable.Range(0, 3).Select(i => now.AddMinutes(-i)).ToList(), now));
    }

    [Fact]
    public void Hub_outdated_across_formats()
    {
        Assert.Equal((1, 1), SecurityIntel.ParseHub("{\"collections\":[{\"status\":\"enabled,update-available\"},{\"status\":\"enabled,tainted\"},{\"status\":\"enabled\"}]}"));
        Assert.Equal((1, 0), SecurityIntel.ParseHub("[{\"status\":\"enabled,update-available\"}]"));
        Assert.Equal((0, 0), SecurityIntel.ParseHub(""));
    }

    [Fact]
    public void Sshd_posture_and_weak_algorithms()
    {
        string o = "port 22\npermitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication no\nmaxauthtries 6\nciphers aes256-gcm@openssh.com,3des-cbc\nmacs hmac-sha2-256,hmac-md5\n";
        SshdPosture p = SecurityIntel.ParseSshd(o);
        Assert.Equal("22", p.Values["port"]);
        Assert.Contains("3des-cbc", p.WeakAlgorithms);
        Assert.Contains("hmac-md5", p.WeakAlgorithms);
        Assert.Equal(4, p.Problems.Count);
        Assert.False(SecurityIntel.SshHardened(p));
        Assert.True(SecurityIntel.SshHardened(SecurityIntel.ParseSshd("permitrootlogin prohibit-password\npasswordauthentication no\nmaxauthtries 3\nciphers chacha20-poly1305@openssh.com\n")));
    }

    [Fact]
    public void Authorized_keys_parse_and_flags()
    {
        string weak = RsaLine(1024, "");
        string strong = RsaLine(2048, "me@laptop");
        string ed = "from=\"192.0.2.0/24\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin";
        var keys = SecurityIntel.ParseAuthorizedKeys("root", "# c\n" + weak + "\n" + strong + "\n" + ed + "\ngarbage line\n");
        Assert.Equal(3, keys.Count);
        Assert.Equal(1024, keys[0].Bits);
        Assert.Contains("RSA below 2048 bits", keys[0].Flags);
        Assert.Contains("No comment", keys[0].Flags);
        Assert.Contains("Root access", keys[0].Flags);
        Assert.Equal(2048, keys[1].Bits);
        Assert.DoesNotContain("RSA below 2048 bits", keys[1].Flags);
        Assert.Equal(("ssh-ed25519", 256, "admin"), (keys[2].Type, keys[2].Bits, keys[2].Comment));
        Assert.StartsWith("SHA256:", keys[2].Fingerprint);
        Assert.StartsWith("from=", keys[2].Options);
    }

    [Fact]
    public void Duplicate_and_where_is_key()
    {
        var k = SecurityIntel.ParseAuthorizedKeys("u", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a")[0];
        var by = new Dictionary<string, IReadOnlyList<AuthorizedKey>> { ["h1"] = [k], ["h2"] = [k], ["h3"] = [k], ["h4"] = [] };
        Assert.Single(SecurityIntel.DuplicateKeys(by));
        Assert.Equal(3, SecurityIntel.WhereIsKey(by, k.Fingerprint).Count);
        Assert.Equal(3, SecurityIntel.WhereIsKey(by, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x").Count);
        Assert.Empty(SecurityIntel.WhereIsKey(by, ""));
    }

    [Fact]
    public void Pause_state_machine_auto_resumes_and_caps()
    {
        var now = DateTimeOffset.UtcNow;
        PauseWindow p = PauseWindow.Running.Pause(now);
        Assert.Equal(PauseState.Paused, p.State);
        Assert.Equal(now + TimeSpan.FromMinutes(15), p.ResumeAt);
        Assert.Equal(PauseState.Paused, p.Tick(now.AddMinutes(14)).State);
        Assert.Equal(PauseState.Active, p.Tick(now.AddMinutes(15)).State);
        Assert.Equal(now + TimeSpan.FromHours(4), PauseWindow.Running.Pause(now, TimeSpan.FromDays(2)).ResumeAt);
        Assert.Equal(PauseState.Active, p.Resume().State);
    }

    [Fact]
    public void Rotation_plan_verifies_before_removing()
    {
        var plan = SecurityIntel.BuildRotationPlan(["a", "b", "a"], "SHA256:old", "SHA256:new");
        Assert.Equal(6, plan.Count);
        for (int i = 0; i < plan.Count; i += 3)
            Assert.Equal(["Deploy", "Verify", "Remove old"], plan.Skip(i).Take(3).Select(s => s.Action));
        Assert.True(plan[1].Verifies);
    }

    [Fact]
    public void Attention_mapping()
    {
        var now = DateTimeOffset.UtcNow;
        var h = new SecurityIntel.HostSecurityInput("us", true, now.AddDays(-9), 1, 2, true, [("fw", true), ("ok", false)], true, 3, true, [(5432, true), (8080, false)]);
        var issues = SecurityIntel.BuildIssues(h, now);
        Assert.Contains(issues, i => i.Tag.EndsWith(":stale", StringComparison.Ordinal) && i.Severity == SecSeverity.Warning);
        Assert.Contains(issues, i => i.Tag.EndsWith(":critical", StringComparison.Ordinal) && i.Severity == SecSeverity.Critical);
        Assert.Contains(issues, i => i.Tag.EndsWith(":high", StringComparison.Ordinal) && i.Severity == SecSeverity.Warning);
        Assert.Contains(issues, i => i.Tag.EndsWith(":paused", StringComparison.Ordinal) && i.Severity == SecSeverity.Critical);
        Assert.Contains(issues, i => i.Tag.EndsWith(":bouncer:fw", StringComparison.Ordinal));
        Assert.DoesNotContain(issues, i => i.Tag.EndsWith(":bouncer:ok", StringComparison.Ordinal));
        Assert.Contains(issues, i => i.Tag.EndsWith(":capi", StringComparison.Ordinal) && i.Severity == SecSeverity.Warning);
        Assert.Contains(issues, i => i.Tag.EndsWith(":hub", StringComparison.Ordinal) && i.Severity == SecSeverity.Info);
        Assert.Contains(issues, i => i.Tag.EndsWith(":port:5432", StringComparison.Ordinal) && i.Severity == SecSeverity.Critical);
        Assert.Contains(issues, i => i.Tag.EndsWith(":port:8080", StringComparison.Ordinal) && i.Severity == SecSeverity.Warning);
        Assert.Contains(SecurityIntel.BuildIssues(h with { Scanned = false }, now), i => i.Title == "Not scanned");
    }
}
