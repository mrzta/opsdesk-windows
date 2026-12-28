using OpsDesk.Core.History;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SqliteMetricStoreTests
{
    private static string TempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static HostMetrics Sample(Guid host, DateTimeOffset t, double cpu) => new()
    {
        HostId = host,
        TimestampUtc = t,
        IsOnline = true,
        CpuUsagePercent = cpu,
        MemoryTotalBytes = 100,
        MemoryUsedBytes = 10,
        LoadAverage1 = 1.5,
        NetworkRxBytesPerSec = 100,
        NetworkTxBytesPerSec = 200,
        Disks = [new DiskMetric { MountPoint = "/", TotalBytes = 100, UsedBytes = 50 }]
    };

    [Fact]
    public void Record_query_prune_round_trip()
    {
        string dir = TempDir();
        try
        {
            var store = new SqliteMetricStore(dir, TimeSpan.Zero);
            Guid host = Guid.NewGuid();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            store.Record(Sample(host, now.AddMinutes(-10), 12));
            store.Record(Sample(host, now.AddMinutes(-5), 34));
            store.Record(Sample(host, now, 56));
            var all = store.Query(host, TimeSpan.FromHours(1));
            Assert.Equal(3, all.Count);
            Assert.Equal(12, all[0].Cpu, 0);
            Assert.Equal(56, all[2].Cpu, 0);
            Assert.True(store.DiskBytes() > 0);
            Assert.Equal(0, store.Prune()); // nothing older than default 30d retention
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Prune_drops_expired_samples()
    {
        string dir = TempDir();
        try
        {
            var store = new SqliteMetricStore(dir, TimeSpan.Zero, () => TimeSpan.FromHours(1));
            Guid host = Guid.NewGuid();
            store.Record(Sample(host, DateTimeOffset.UtcNow.AddHours(-2), 10));
            store.Record(Sample(host, DateTimeOffset.UtcNow, 90));
            Assert.Equal(1, store.Prune());
            var all = store.Query(host, TimeSpan.FromDays(1));
            Assert.Single(all);
            Assert.Equal(90, all[0].Cpu, 0);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Legacy_jsonl_migrates_once()
    {
        string dir = TempDir();
        try
        {
            string legacy = Path.Combine(dir, "history");
            Directory.CreateDirectory(legacy);
            Guid host = Guid.NewGuid();
            File.WriteAllText(Path.Combine(legacy, host.ToString("N") + ".jsonl"),
                """{"t":"2026-11-28T10:00:00+00:00","cpu":11,"mem":22,"disk":33,"rx":1,"tx":2,"load1":0.5,"online":true}""" + "\n");
            var store = new SqliteMetricStore(dir, TimeSpan.Zero);
            store.Record(Sample(host, DateTimeOffset.UtcNow, 77));
            var all = store.Query(host, TimeSpan.FromDays(365));
            Assert.Equal(2, all.Count);
            Assert.False(Directory.Exists(legacy));
            Assert.True(Directory.GetDirectories(dir, "history-migrated-*").Length == 1);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Ninety_day_window_stays_fast()
    {
        string dir = TempDir();
        try
        {
            var store = new SqliteMetricStore(dir, TimeSpan.Zero);
            Guid host = Guid.NewGuid();
            DateTimeOffset start = DateTimeOffset.UtcNow.AddDays(-89);
            for (int i = 0; i < 2000; i++)
                store.Record(Sample(host, start.AddHours(i), i % 100));
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var all = store.Query(host, TimeSpan.FromDays(90));
            sw.Stop();
            Assert.Equal(2000, all.Count);
            Assert.True(sw.ElapsedMilliseconds < 2000, $"90d query took {sw.ElapsedMilliseconds}ms");
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
