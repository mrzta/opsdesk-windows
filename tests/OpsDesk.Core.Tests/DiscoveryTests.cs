using System.Net;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Models;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DiscoveryTests
{
    [Fact]
    public void SshConfig_parses_hosts_skips_wildcards_and_applies_defaults()
    {
        const string cfg = """
            # comment
            Host web db
              HostName 192.0.2.10
              User deploy
              Port 2222
              IdentityFile ~/.ssh/work

            Host jump-only
              HostName=198.51.100.7
              ProxyJump bastion

            Host *.internal !bad
              User nobody

            Host *
              User fallback
              Port 2200
            """;

        List<DiscoveredHost> hosts = SshConfigImporter.ParseConfig(cfg);

        Assert.Equal(["web", "db", "jump-only"], hosts.Select(h => h.Name));
        DiscoveredHost web = hosts[0];
        Assert.Equal(("192.0.2.10", 2222, "deploy", "~/.ssh/work"), (web.Hostname, web.Port, web.Username, web.KeyPath));
        DiscoveredHost jump = hosts[2];
        Assert.Equal(("fallback", 2200), (jump.Username, jump.Port));
        Assert.Contains("bastion", jump.Note);
    }

    [Fact]
    public void KnownHosts_skips_hashed_and_wildcard_and_reads_ports()
    {
        const string kh = """
            |1|abc=|def= ssh-ed25519 AAAA
            example.org,192.0.2.5 ssh-ed25519 AAAA
            [198.51.100.9]:2222 ssh-rsa AAAA
            *.wild ssh-rsa AAAA
            """;

        List<DiscoveredHost> hosts = SshConfigImporter.ParseKnownHosts(kh);

        Assert.Equal(["example.org", "192.0.2.5", "198.51.100.9"], hosts.Select(h => h.Hostname));
        Assert.Equal(2222, hosts[2].Port);
    }

    [Fact]
    public void Merge_dedupes_by_host_and_port()
    {
        var a = new DiscoveredHost("a", "h", 22, "u", null, DiscoverySource.SshConfig);
        var b = new DiscoveredHost("b", "H", 22, "u", null, DiscoverySource.KnownHosts);
        var c = new DiscoveredHost("c", "h", 2222, "u", null, DiscoverySource.KnownHosts);

        List<DiscoveredHost> merged = SshConfigImporter.Merge([a], [b, c]);

        Assert.Equal(["a", "c"], merged.Select(h => h.Name));
    }

    [Fact]
    public void Subnet_enumeration_excludes_network_broadcast_and_self()
    {
        var hosts = LanScanner.EnumerateSubnet(IPAddress.Parse("192.0.2.5"), IPAddress.Parse("255.255.255.0")).ToList();

        Assert.Equal(253, hosts.Count);
        Assert.DoesNotContain(hosts, h => h.ToString() is "192.0.2.0" or "192.0.2.255" or "192.0.2.5");
    }

    [Fact]
    public void Large_subnet_is_capped_around_own_address()
    {
        var hosts = LanScanner.EnumerateSubnet(IPAddress.Parse("10.1.2.3"), IPAddress.Parse("255.0.0.0"), 100).ToList();

        Assert.InRange(hosts.Count, 99, 100);
    }

    [Fact]
    public async Task Probe_finds_open_port_and_reads_ssh_banner()
    {
        var ct = TestContext.Current.CancellationToken;
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var c = await listener.AcceptTcpClientAsync(ct);
            await c.GetStream().WriteAsync("SSH-2.0-OpenSSH_9.9\r\n"u8.ToArray(), ct);
            await Task.Delay(300, ct);
        }, ct);

        DiscoveredHost? host = await LanScanner.ProbeAsync(IPAddress.Loopback, [port], 1000, ct);
        await server;

        Assert.NotNull(host);
        Assert.Equal(port, host!.Port);
        Assert.Contains("OpenSSH_9.9", host.Note);
    }

    [Fact]
    public async Task Probe_returns_null_when_nothing_listens()
    {
        var ct = TestContext.Current.CancellationToken;
        using var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int closed = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();

        Assert.Null(await LanScanner.ProbeAsync(IPAddress.Loopback, [closed], 500, ct));
    }

    [Fact]
    public void Lan_description_mentions_proxmox_and_banner()
    {
        Assert.Equal("Proxmox VE web UI · SSH OpenSSH_9.2", LanScanner.Describe("SSH-OpenSSH_9.2", [22, 8006]));
    }

    [Fact]
    public void Export_omits_secrets_and_import_dedupes()
    {
        var existing = new HostConfig { Name = "one", Hostname = "h1", Username = "u", ProtectedSecret = "SECRET", KeePassEntry = "Personal/entry" };
        string json = HostsTransfer.Export([existing]);

        Assert.DoesNotContain("SECRET", json);
        Assert.DoesNotContain("Personal", json);

        ImportResult again = HostsTransfer.Import(json, [existing]);
        Assert.Equal((0, 1), (again.Added, again.Skipped));

        ImportResult fresh = HostsTransfer.Import(json, []);
        Assert.Equal(1, fresh.Added);
        Assert.Null(fresh.Merged[0].ProtectedSecret);
    }

    [Fact]
    public void Import_rejects_foreign_json()
    {
        Assert.Throws<FormatException>(() => HostsTransfer.Import("""{"hello":"world"}""", []));
        Assert.Throws<FormatException>(() => HostsTransfer.Import("not json", []));
    }

    [Fact]
    public void ServiceDetector_maps_services_to_pages()
    {
        const string output = "@@OS|Debian GNU/Linux 13\n@@SVC|docker|Docker version 27\n@@SVC|restic|restic 0.17\n@@SVC|docker|dup\n@@SVC|weird|x\nnoise";

        ServiceDetection d = ServiceDetector.Parse(output);

        Assert.Equal("Debian GNU/Linux 13", d.Os);
        Assert.Equal(["docker", "restic", "weird"], d.Services.Select(s => s.Id));
        Assert.Equal("docker", d.Services[0].Page);
        Assert.Null(d.Services[2].Page);
        Assert.DoesNotContain('\r', ServiceDetector.Script);
    }

    [Fact]
    public void ServiceDetector_maps_dns_and_acme_services_to_certificates_page()
    {
        const string output = "@@OS|Debian\n@@SVC|unbound|running\n@@SVC|dnsmasq|running\n@@SVC|coredns|running\n@@SVC|adguardhome|running\n@@SVC|pihole|running\n@@SVC|technitium|running\n@@SVC|acme|3.0\n@@SVC|haproxy|2.8";
        ServiceDetection d = ServiceDetector.Parse(output);
        Assert.Equal(8, d.Services.Count);
        Assert.All(d.Services, s => Assert.Equal("certs", s.Page));
    }

    [Fact]
    public void ServiceDetector_maps_database_clients_to_databases_page()
    {
        const string output = "@@OS|Debian\n@@SVC|postgres|psql 16\n@@SVC|redis|redis-cli 7\n@@SVC|mongo|mongosh 2\n@@SVC|sqlite|3.45";
        ServiceDetection d = ServiceDetector.Parse(output);
        Assert.All(d.Services, s => Assert.Equal("databases", s.Page));
        Assert.Contains("postgres", ServiceDetector.Script);
        Assert.Contains("valkey-cli", ServiceDetector.Script);
    }
}

public class UpdateCheckerTests
{
    private const string Release = """
        {"tag_name":"v1.2.0","html_url":"https://example.com/r","body":"notes","draft":false,"prerelease":false,
         "assets":[{"name":"OpsDesk-v1.2.0-win-x64.exe","browser_download_url":"https://example.com/a.exe"},
                   {"name":"OpsDesk-v1.2.0-win-x64-setup.exe","browser_download_url":"https://example.com/s.exe"}]}
        """;

    [Fact]
    public void Parses_release_and_picks_assets()
    {
        ReleaseInfo? r = UpdateChecker.ParseLatest(Release);

        Assert.NotNull(r);
        Assert.Equal(new Version(1, 2, 0), r!.Version);
        Assert.Equal("https://example.com/s.exe", r.InstallerUrl);
        Assert.Equal("https://example.com/a.exe", r.ExeUrl);
    }

    [Fact]
    public void Ignores_prereleases_and_bad_tags()
    {
        Assert.Null(UpdateChecker.ParseLatest("""{"tag_name":"v2.0.0","prerelease":true}"""));
        Assert.Null(UpdateChecker.ParseLatest("""{"tag_name":"nightly"}"""));
    }

    [Theory]
    [InlineData("0.6.0.0", "0.7.0", true)]
    [InlineData("0.6.0.0", "0.6.0", false)]
    [InlineData("1.0.0", "0.9.9", false)]
    public void Compares_versions_ignoring_revision(string current, string candidate, bool newer) =>
        Assert.Equal(newer, UpdateChecker.IsNewer(Version.Parse(current), Version.Parse(candidate)));
}
