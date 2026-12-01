#if DEBUG
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage
{
    /// <summary>OPSDESK_DEBUG_SECURITY=paused|bouncer|capi|hub|spike|weakkey|nopasswd|healthy fabricates the host's intrusion/access state. It never reaches a host.</summary>
    private void ApplyDemoFromEnvironment()
    {
        string? s = Environment.GetEnvironmentVariable("OPSDESK_DEBUG_SECURITY");
        if (string.IsNullOrWhiteSpace(s)) return;
        s = s.Trim().ToLowerInvariant();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (HostCardViewModel h in App.ViewModel.AllHosts.Where(h => h.Config.Enabled))
        {
            var local = new List<LocalDecision>
            {
                new("192.0.2.10", "crowdsecurity/ssh-bf", "ban", "crowdsec", "ZZ", "AS64500 Example", 12, now.AddHours(-3), now.AddMinutes(-20), now.AddHours(3)),
                new("198.51.100.7", "crowdsecurity/http-probing", "ban", "crowdsec", "ZZ", "AS64501 Example", 4, now.AddHours(-9), now.AddHours(-2), now.AddHours(1))
            };
            var alerts = new List<CrowdSecAlert>();
            int n = s == "spike" ? 80 : 6;
            for (int i = 0; i < n; i++)
                alerts.Add(new CrowdSecAlert(i % 2 == 0 ? "crowdsecurity/ssh-bf" : "crowdsecurity/http-probing", $"203.0.113.{i % 20 + 1}", "ZZ", "AS64500", 5, now.AddMinutes(-(s == "spike" ? i : i * 90)), now.AddMinutes(-(s == "spike" ? i : i * 90))));
            var bouncers = new List<CrowdSecBouncer> { new("firewall-bouncer", "0.0.0-demo", s == "bouncer" ? "2 h ago" : "just now", s != "bouncer") };
            var cs = new CsDeep(true, "v0.0.0-demo", "active", s == "paused" ? "inactive" : "active", local, 15809,
                [("crowdsecurity/ssh-bf", 9000), ("crowdsecurity/http-probing", 4800)], alerts, bouncers,
                new CrowdSecCapi(s != "capi", s != "capi", s != "capi", ""), s == "hub" ? 3 : 0, 0);
            var keys = new List<KeyEntry>
            {
                new(new AuthorizedKey("admin", "ssh-ed25519", 256, "SHA256:DEMOdemoDEMOdemoDEMOdemoDEMOdemoDEMO0000001", "admin@example.com", "", false), now.AddDays(-90), "2 d ago")
            };
            if (s == "weakkey") keys.Add(new(new AuthorizedKey("root", "ssh-rsa", 1024, "SHA256:DEMOdemoDEMOdemoDEMOdemoDEMOdemoDEMO0000002", "", "", true), now.AddDays(-900), null));
            var deep = new HostSecurityDeep(cs, new F2bDeep(true, "active", new List<F2bJail> { new("sshd", 2, 40) }, 3), null, keys, ["sudo"], s == "nopasswd" ? ["deploy ALL=(ALL) NOPASSWD: ALL"] : [], "ufw active");
            App.Security.SetDemo(h.Id, deep);
            if (s == "paused") App.Security.SetPause(h.Id, PauseWindow.Running.Pause(now, TimeSpan.FromMinutes(15)));
        }
    }
}
#endif
