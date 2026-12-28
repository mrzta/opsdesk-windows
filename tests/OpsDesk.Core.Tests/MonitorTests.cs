using System.Net;
using System.Net.Sockets;
using System.Text;
using OpsDesk.Core.Monitoring;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class MonitorTests
{
    private static CheckResult R(bool ok, DateTimeOffset? t = null, int ms = 10) => new(t ?? DateTimeOffset.UtcNow, ok, ms, ok ? "ok" : "bad");

    [Fact]
    public void Goes_down_only_after_retries_then_recovers()
    {
        MonitorRuntime rt = new();
        Assert.Equal(MonitorTransition.None, MonitorLogic.Apply(rt, R(true), 1));
        Assert.Equal(MonitorTransition.None, MonitorLogic.Apply(rt, R(false), 1));
        Assert.Equal(MonitorStatus.Up, rt.Status);
        Assert.Equal(MonitorTransition.WentDown, MonitorLogic.Apply(rt, R(false), 1));
        Assert.Equal(MonitorTransition.None, MonitorLogic.Apply(rt, R(false), 1));
        Assert.Equal(MonitorTransition.Recovered, MonitorLogic.Apply(rt, R(true), 1));
        Assert.Null(rt.DownSinceUtc);
    }

    [Fact]
    public void Uptime_and_latency_ignore_old_results()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        CheckResult[] results = [R(true, now.AddHours(-30)), R(true, now.AddMinutes(-5), 100), R(false, now.AddMinutes(-4)), R(true, now.AddMinutes(-3), 300)];
        Assert.Equal(200, MonitorLogic.AverageLatency(results, now.AddHours(-24)));
        Assert.Equal(66.67, MonitorLogic.UptimePercent(results, now.AddHours(-24))!.Value, 2);
        Assert.Null(MonitorLogic.UptimePercent([], now));
    }

    [Fact]
    public void Due_respects_interval_and_enabled()
    {
        MonitorDefinition def = new() { IntervalSeconds = 60 };
        MonitorRuntime rt = new();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Assert.True(MonitorLogic.IsDue(def, rt, now));
        rt.LastCheckUtc = now.AddSeconds(-30);
        Assert.False(MonitorLogic.IsDue(def, rt, now));
        rt.LastCheckUtc = now.AddSeconds(-61);
        Assert.True(MonitorLogic.IsDue(def, rt, now));
        def.Enabled = false;
        Assert.False(MonitorLogic.IsDue(def, rt, now));
    }

    [Fact]
    public void Native_monitor_logic_preserves_retries_retention_and_redaction()
    {
        MonitorRuntime rt = new();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Assert.Equal(MonitorTransition.None, MonitorLogic.Apply(rt, R(false, now), 1));
        Assert.Equal(MonitorStatus.Pending, rt.Status);
        Assert.Equal(MonitorTransition.WentDown, MonitorLogic.Apply(rt, R(false, now.AddSeconds(1)), 1));
        Assert.Equal(MonitorStatus.Down, rt.Status);
        Assert.Equal(30, OpsDesk.Core.Storage.RetentionSettings.DefaultDays);
        Assert.Equal("password=***", OpsDesk.Core.Logging.LogRedactor.Redact("password=hunter2"));
    }

    [Fact]
    public async Task Tcp_check_distinguishes_open_and_closed_ports()
    {
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var ct = TestContext.Current.CancellationToken;
        Assert.True((await MonitorChecker.RunAsync(new MonitorDefinition { Kind = MonitorKind.Tcp, Target = "127.0.0.1", Port = port }, ct)).Success);
        listener.Stop();
        Assert.False((await MonitorChecker.RunAsync(new MonitorDefinition { Kind = MonitorKind.Tcp, Target = "127.0.0.1", Port = port, TimeoutSeconds = 2 }, ct)).Success);
    }

    [Fact]
    public async Task Http_and_keyword_checks_evaluate_status_and_body()
    {
        int port = Random.Shared.Next(41000, 50000);
        using HttpListener listener = new();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = await listener.GetContextAsync(); }
                catch (Exception) { return; }
                bool broken = ctx.Request.Url!.AbsolutePath == "/broken";
                ctx.Response.StatusCode = broken ? 500 : 200;
                byte[] body = Encoding.UTF8.GetBytes("hello pangolin");
                await ctx.Response.OutputStream.WriteAsync(body, TestContext.Current.CancellationToken);
                ctx.Response.Close();
            }
        }, TestContext.Current.CancellationToken);

        string baseUrl = $"http://127.0.0.1:{port}";
        var ct = TestContext.Current.CancellationToken;
        Assert.True((await MonitorChecker.RunAsync(new MonitorDefinition { Target = baseUrl + "/" }, ct)).Success);
        Assert.False((await MonitorChecker.RunAsync(new MonitorDefinition { Target = baseUrl + "/broken" }, ct)).Success);
        Assert.True((await MonitorChecker.RunAsync(new MonitorDefinition { Kind = MonitorKind.Keyword, Target = baseUrl + "/", Keyword = "PANGOLIN" }, ct)).Success);
        Assert.False((await MonitorChecker.RunAsync(new MonitorDefinition { Kind = MonitorKind.Keyword, Target = baseUrl + "/", Keyword = "missing" }, ct)).Success);
    }

    [Fact]
    public void Store_round_trips_settings_and_compacts_history()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-mon-" + Guid.NewGuid());
        try
        {
            MonitorStore store = new(dir);
            MonitorDefinition def = new() { Name = "Site", Kind = MonitorKind.Keyword, Target = "https://x.test", Keyword = "ok" };
            store.Save(new MonitorSettings { Monitors = [def] });
            MonitorDefinition loaded = Assert.Single(store.Load().Monitors);
            Assert.Equal(MonitorKind.Keyword, loaded.Kind);

            for (int i = 0; i < 25; i++) store.Append(def.Id, R(true, ms: i));
            store.Append(def.Id, new CheckResult(DateTimeOffset.UtcNow.AddDays(-40), true, 99, "old"));
            List<CheckResult> kept = store.LoadRetained(def.Id, TimeSpan.FromDays(30));
            Assert.Equal(25, kept.Count);
            Assert.Equal(24, kept[^1].LatencyMs);
            // The old entry was dropped from disk, not just filtered out.
            Assert.Equal(25, store.LoadRetained(def.Id, TimeSpan.FromDays(365)).Count);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}
