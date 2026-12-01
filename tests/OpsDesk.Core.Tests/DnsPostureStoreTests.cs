using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DnsPostureStoreTests
{
    private static DnsDomainAudit Audit(string domain, int score, DateTimeOffset at) =>
        new(domain, at, [new DnsCheckResult(DnsCheckNames.Caa, DnsCheckStatus.Pass, DnsCheckSeverity.Medium, "present", "present")], score)
        {
            EmailPosture = new DnsEmailPosture(true, 2, "-all", true, "reject", true, ["default"], true, true, "summary")
        };

    [Fact]
    public void Record_keeps_latest_and_bounded_history_without_evidence()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-posture-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new DnsPostureStore(path);
            DateTimeOffset now = new(2026, 1, 31, 0, 0, 0, TimeSpan.Zero);
            store.Record(DnsPostureSummaryBuilder.FromAudit(Audit("Example.COM.", 80, now.AddDays(-40))), now, historyDays: 30);
            store.Record(DnsPostureSummaryBuilder.FromAudit(Audit("example.com", 60, now.AddDays(-1))), now, historyDays: 30);

            DnsPostureSettings loaded = store.Load();
            DnsPostureSummary latest = Assert.Single(loaded.Latest);
            Assert.Equal("example.com", latest.Domain);
            Assert.Equal(60, latest.Score);
            Assert.True(latest.CaaPresent);
            Assert.Equal("reject", latest.DmarcPolicy);
            Assert.Single(loaded.History);
            Assert.Equal(60, loaded.History[0].Score);
            string json = File.ReadAllText(path);
            Assert.DoesNotContain("Evidence", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Answer", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void Record_caps_history_and_HistoryFor_uses_requested_window()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-posture-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new DnsPostureStore(path);
            DateTimeOffset now = new(2026, 1, 31, 0, 0, 0, TimeSpan.Zero);
            for (int i = 0; i < DnsPostureStore.MaxHistoryPointsPerDomain + 5; i++)
                store.Record(DnsPostureSummaryBuilder.FromAudit(Audit("example.com", 50 + i % 40, now.AddMinutes(-i))), now, historyDays: 365);
            DnsPostureSettings loaded = store.Load();
            Assert.Equal(DnsPostureStore.MaxHistoryPointsPerDomain, loaded.History.Count);
            Assert.Equal(now, loaded.History.Max(h => h.CheckedAt));
            Assert.Equal(61, store.HistoryFor("example.com", now, days: 1).Count(h => h.CheckedAt >= now.AddHours(-1)));
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void Corrupt_store_is_quarantined_and_returns_empty()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-posture-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{broken");
            DnsPostureSettings loaded = new DnsPostureStore(path).Load();
            Assert.Empty(loaded.Latest);
            Assert.Empty(loaded.History);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            foreach (string quarantined in Directory.GetFiles(Path.GetTempPath(), Path.GetFileNameWithoutExtension(path) + "*"))
                File.Delete(quarantined);
        }
    }
}
