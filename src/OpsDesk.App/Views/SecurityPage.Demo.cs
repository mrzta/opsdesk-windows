using System.Text.Json;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage
{
    /// <summary>
    /// OPSDESK_DEBUG_SECURITY=normal|paused|off|spike|healthy shows made-up output of a scan for every host, read by the real core. It never reaches a host.
    /// </summary>
    private static void ApplyDemoFromEnvironment()
    {
        string state = Environment.GetEnvironmentVariable("OPSDESK_DEBUG_SECURITY")?.Trim().ToLowerInvariant() ?? "";
        if (state.Length == 0 || App.Security.IsDemo) return;
        const string nonce = "00000000";
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string[] weak =
        [
            "sshd_permitrootlogin=yes", "sshd_passwordauthentication=yes", "sshd_maxauthtries=6", "ufw_state=Status: inactive", "pending=14", "sec_updates=12", "reboot=1",
            "failed_logins=420", "listen=tcp 0.0.0.0:5432", "listen=tcp *:9000", "listen=tcp *:4711"
        ];
        string[] good = ["sshd_permitrootlogin=no", "sshd_passwordauthentication=no", "sshd_maxauthtries=3", "ufw_state=Status: active", "auto_updates=1"];
        string[] common = ["os=Debian GNU/Linux 13", "root=1", "priv=1", "pkgmgr=apt", "cs_installed=1", "cs_active=active", "cs_bouncers=1", "sshd_port=22", "listen=tcp *:22", "listen=tcp *:80", "listen=tcp *:443", "##END"];
        string scan = string.Join('\n', (state == "healthy" ? good : weak).Concat(common).Select(line => $"{nonce}:{line}"));

        string Stamp(double minutes) => now.AddMinutes(-minutes).ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + " +0000 UTC";
        string alerts = JsonSerializer.Serialize(Enumerable.Range(0, 60).Select(i => new
        {
            scenario = i % 3 == 0 ? "crowdsecurity/http-probing" : "crowdsecurity/ssh-bf",
            events_count = 3 + i * 7 % 11,
            stop_at = Stamp(state == "spike" && i < 20 ? i : i * i),
            source = new { ip = $"203.0.113.{i % 9 + 1}", cn = i % 2 == 0 ? "NL" : "US" }
        }));
        string bans = JsonSerializer.Serialize(Enumerable.Range(1, 3).Select(i => new
        {
            source = new { cn = "NL", as_name = "Example Network" },
            events_count = 6 * i,
            stop_at = Stamp(20 * i),
            decisions = new[] { new { origin = "crowdsec", scenario = "crowdsecurity/ssh-bf", value = $"203.0.113.{i}", duration = $"{4 - i}h{i}0m0s" } }
        }));
        string reading = $"""
            @@NOW|{now.ToUnixTimeSeconds()}
            @@ROOT|1
            @@CS|1
            @@CSVER|version: v1.6.8
            @@CSSVC|active
            @@CSBSVC|{(state is "off" or "paused" ? "inactive" : "active")}
            {(state == "paused" ? $"@@CSPAUSE|{now.AddMinutes(14).ToUnixTimeSeconds()}" : "")}
            @@LOCAL_BEGIN
            {bans}
            @@LOCAL_END
            @@COMM|15809
            @@COMMSC|9000|crowdsecurity/http-probing
            @@COMMSC|6809|crowdsecurity/ssh-bf
            @@ALERTS_BEGIN
            {alerts}
            @@ALERTS_END
            @@BOUNCERS_BEGIN
            [{JsonSerializer.Serialize(new { name = "cs-firewall-bouncer", last_pull = now.AddSeconds(-8) })}]
            @@BOUNCERS_END
            @@CAPI_ENROLLED|1
            @@F2B|1|active
            @@F2BJ|sshd|2|40
            @@F2B24|7
            @@SSHD_BEGIN
            port 22
            {(state == "healthy" ? "permitrootlogin no\npasswordauthentication no" : "permitrootlogin yes\npasswordauthentication yes")}
            maxauthtries {(state == "healthy" ? 3 : 6)}
            @@SSHD_END
            @@AKFILE|admin|{now.AddDays(-90).ToUnixTimeSeconds()}
            @@AK|admin|ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@example.com
            @@AK|root|ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD
            @@SUDOGRP|sudo:admin,deploy;
            {(state == "healthy" ? "" : "@@NOPASSWD|deploy ALL=(ALL) NOPASSWD: ALL")}
            """;
        foreach (HostCardViewModel host in App.ViewModel.AllHosts.Where(h => h.Config.Enabled))
            App.Security.SetDemo(host.Id, SecurityScan.Read(scan, nonce, now.AddHours(-3))!, SecurityActions.Read(reading, now));
    }
}
