using System.Net;
using System.Net.Sockets;
using OpsDesk.Core.Tunnels;
using Xunit;

namespace OpsDesk.Core.Tests;

public class TunnelPolishTests
{
    private static TunnelConfig Make(TunnelDirection dir = TunnelDirection.Local, int localPort = 8080, int remotePort = 3000, string bind = "127.0.0.1") => new()
    {
        Name = "t",
        HostId = Guid.NewGuid(),
        Direction = dir,
        BindAddress = bind,
        LocalPort = localPort,
        RemoteHost = "127.0.0.1",
        RemotePort = remotePort
    };

    [Fact]
    public void Backoff_grows_and_is_capped()
    {
        Assert.Equal(TimeSpan.FromSeconds(2), TunnelRules.BackoffDelay(0));
        Assert.Equal(TimeSpan.FromSeconds(2), TunnelRules.BackoffDelay(1));
        Assert.Equal(TimeSpan.FromSeconds(4), TunnelRules.BackoffDelay(2));
        Assert.Equal(TimeSpan.FromSeconds(60), TunnelRules.BackoffDelay(500));
        Assert.False(TunnelRules.ShouldGiveUp(TunnelRules.MaxConsecutiveFailures - 1));
        Assert.True(TunnelRules.ShouldGiveUp(TunnelRules.MaxConsecutiveFailures));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(65535, true)]
    [InlineData(65536, false)]
    [InlineData(-1, false)]
    public void Port_range_is_enforced(int port, bool valid) => Assert.Equal(valid, TunnelRules.IsValidPort(port));

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("db.example.com", true)]
    [InlineData("bad host", false)]
    [InlineData("a;rm -rf", false)]
    [InlineData("$(x)", false)]
    [InlineData("", false)]
    public void Host_tokens_reject_metacharacters(string value, bool valid) =>
        Assert.Equal(valid, TunnelRules.IsValidHostToken(value));

    [Fact]
    public void Validate_rejects_bad_ports_and_hosts_and_accepts_dynamic_without_remote()
    {
        Assert.NotNull(TunnelRules.Validate(Make(remotePort: 0)));
        Assert.NotNull(TunnelRules.Validate(Make(localPort: 70000)));
        Assert.NotNull(TunnelRules.Validate(Make(bind: "1.2.3.4 ; x")));
        Assert.Null(TunnelRules.Validate(Make(TunnelDirection.Dynamic, localPort: 1080, remotePort: 0)));
        Assert.NotNull(TunnelRules.Validate(Make(TunnelDirection.Remote, localPort: 0)));
    }

    [Fact]
    public void Bind_safety_flags_non_loopback_and_requires_acknowledgement()
    {
        Assert.Null(TunnelRules.BindWarning(Make()));
        Assert.Null(TunnelRules.BindWarning(Make(bind: "localhost")));
        Assert.Null(TunnelRules.BindWarning(Make(bind: "::1")));

        TunnelConfig open = Make(bind: "0.0.0.0");
        Assert.NotNull(TunnelRules.BindWarning(open));
        Assert.NotNull(TunnelRules.CheckBindAcknowledged(open));
        open.NonLoopbackAcknowledged = true;
        Assert.Null(TunnelRules.CheckBindAcknowledged(open));
    }

    [Fact]
    public void Urls_map_wildcard_binds_to_loopback_and_only_for_supported_directions()
    {
        TunnelConfig web = Make(bind: "0.0.0.0");
        web.LaunchUrlScheme = "https";
        web.LaunchPath = "ui";
        Assert.Equal("https://127.0.0.1:9000/ui", TunnelRules.BuildBrowserUrl(web, 9000));

        TunnelConfig socks = Make(TunnelDirection.Dynamic, localPort: 1080);
        Assert.Null(TunnelRules.BuildBrowserUrl(socks, 1080));
        Assert.Equal("socks5://127.0.0.1:1080", TunnelRules.BuildSocksProxyUrl(socks, 1080));
        Assert.Null(TunnelRules.BuildSocksProxyUrl(web, 1080));
    }

    [Fact]
    public void Conflicts_detect_same_local_port_and_overlapping_binds()
    {
        TunnelConfig a = Make(localPort: 8080);
        TunnelConfig b = Make(TunnelDirection.Dynamic, localPort: 8080);
        Assert.Same(a, TunnelRules.FindConflict(b, [a]));
        Assert.Contains("8080", TunnelRules.ConflictMessage(b, a));

        TunnelConfig wildcard = Make(localPort: 8080, bind: "0.0.0.0");
        Assert.Same(a, TunnelRules.FindConflict(wildcard, [a]));

        Assert.Null(TunnelRules.FindConflict(Make(localPort: 8081), [a]));
        Assert.Null(TunnelRules.FindConflict(Make(localPort: 0), [Make(localPort: 0)]));
        Assert.Null(TunnelRules.FindConflict(a, [a]));
    }

    [Fact]
    public void Remote_listeners_only_conflict_on_the_same_host()
    {
        TunnelConfig r1 = Make(TunnelDirection.Remote, localPort: 80, remotePort: 9000);
        TunnelConfig r2 = Make(TunnelDirection.Remote, localPort: 81, remotePort: 9000);
        Assert.Null(TunnelRules.FindConflict(r2, [r1]));
        r2.HostId = r1.HostId;
        Assert.Same(r1, TunnelRules.FindConflict(r2, [r1]));
    }

    [Fact]
    public void Local_port_probe_reports_ports_in_use()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Assert.False(TunnelRules.IsLocalPortFree("127.0.0.1", port));
        }
        finally
        {
            listener.Stop();
        }
        Assert.True(TunnelRules.IsLocalPortFree("127.0.0.1", 0));
    }

    [Fact]
    public void Store_round_trips_dynamic_and_ack_flag_and_old_json_still_loads()
    {
        string dir = Path.Combine(Path.GetTempPath(), "OpsDeskTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "tunnels.json");
        try
        {
            File.WriteAllText(path, """[{"id":"11111111-1111-1111-1111-111111111111","name":"old","hostId":"22222222-2222-2222-2222-222222222222","direction":"Local","remotePort":80}]""");
            var store = new TunnelStore(path);
            List<TunnelConfig> old = store.Load();
            Assert.Single(old);
            Assert.False(old[0].NonLoopbackAcknowledged);

            TunnelConfig dyn = Make(TunnelDirection.Dynamic, localPort: 1080);
            dyn.NonLoopbackAcknowledged = true;
            store.Upsert(dyn);
            TunnelConfig loaded = store.Load().Single(t => t.Id == dyn.Id);
            Assert.Equal(TunnelDirection.Dynamic, loaded.Direction);
            Assert.True(loaded.NonLoopbackAcknowledged);
            Assert.Contains("-D", loaded.DisplaySpec());
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void ExposureWarningStaysAfterItIsAcknowledged_AndBlankBindMeansLoopback()
    {
        TunnelConfig tunnel = Make(TunnelDirection.Dynamic, localPort: 1080);
        tunnel.BindAddress = "0.0.0.0";
        tunnel.NonLoopbackAcknowledged = true;
        Assert.NotNull(TunnelRules.BindWarning(tunnel));
        Assert.Null(TunnelRules.CheckBindAcknowledged(tunnel));

        tunnel.BindAddress = " ";
        Assert.Null(TunnelRules.Validate(tunnel));
        Assert.Null(TunnelRules.BindWarning(tunnel));
    }

    [Fact]
    public void NativeTunnelRulesCoverBackoffAndSocksUrl()
    {
        Assert.Equal(TimeSpan.FromSeconds(8), TunnelRules.BackoffDelay(3));
        Assert.True(TunnelRules.ShouldGiveUp(20));

        TunnelConfig socks = Make(TunnelDirection.Dynamic, localPort: 1080);
        Assert.Equal("socks5://127.0.0.1:1080", TunnelRules.BuildSocksProxyUrl(socks, 1080));
    }
}
