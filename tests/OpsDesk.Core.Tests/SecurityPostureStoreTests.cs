using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SecurityPostureStoreTests
{
    private static SecurityReport Report(int score, params (FindingSeverity Sev, string Title, int Penalty)[] findings) =>
        new(System.Text.Json.JsonDocument.Parse("{}").RootElement,
            findings.Select(f => new SecurityFinding(f.Title, f.Sev, f.Title, "d", f.Penalty, [])).ToList(),
            score, score >= 80 ? "A" : "C", DateTimeOffset.UtcNow);

    [Fact]
    public void Summary_CountsOnlyActionableAndHigh()
    {
        Guid id = Guid.NewGuid();
        SecuritySummary s = SecurityPostureStore.Summarize(id, Report(60,
            (FindingSeverity.High, "Root login", 20), (FindingSeverity.Low, "Banner", 5), (FindingSeverity.Info, "ufw ok", 0)));
        Assert.Equal(2, s.Issues);
        Assert.Equal(1, s.HighIssues);
        Assert.Equal(["Root login", "Banner"], s.TopFindings);
    }

    [Fact]
    public void Update_PersistsSummaryAcrossInstancesAndRaisesChanged()
    {
        string path = Path.Combine(Path.GetTempPath(), $"opsdesk-sec-{Guid.NewGuid():N}.json");
        try
        {
            Guid a = Guid.NewGuid(), b = Guid.NewGuid();
            SecurityPostureStore store = new(path);
            int changes = 0;
            store.Changed += () => changes++;
            store.Update(a, Report(90));
            store.Update(b, Report(40, (FindingSeverity.Critical, "Open DB", 40)));
            Assert.Equal(2, changes);

            SecurityPostureStore reloaded = new(path);
            Assert.Equal(b, reloaded.All()[0].HostId);
            Assert.Equal(90, reloaded.GetSummary(a)!.Score);
            Assert.Null(reloaded.GetReport(a));

            store.Remove(a);
            Assert.Null(new SecurityPostureStore(path).GetSummary(a));
        }
        finally { File.Delete(path); }
    }
}
