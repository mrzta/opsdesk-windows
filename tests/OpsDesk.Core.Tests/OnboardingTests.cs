using OpsDesk.Core.Onboarding;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class OnboardingTests
{
    private static readonly OnboardingFacts Empty = new(0, false, 0, false, 0, false);

    [Fact]
    public void Catalog_HasUniqueTopicsWithSteps_AndCheckScriptsStayLf()
    {
        Assert.Equal(OnboardingCatalog.All.Count, OnboardingCatalog.All.Select(t => t.Id).Distinct().Count());
        Assert.All(OnboardingCatalog.All, t => Assert.NotEmpty(t.Steps));
        foreach (OnboardingTopic t in OnboardingCatalog.All)
            if (OnboardingChecks.Command(t.Id) is { } cmd) Assert.DoesNotContain('\r', cmd);
        Assert.All(OnboardingCatalog.All.SelectMany(t => t.Steps).Where(s => s.Form?.StartsWith("check:") == true),
            s => Assert.NotNull(OnboardingChecks.Command(s.Form![6..])));
    }

    [Fact]
    public void Evaluate_AutoCompletesFromFacts_ButExplicitChoiceWins()
    {
        OnboardingTopic hosts = OnboardingCatalog.Find("hosts")!;
        OnboardingProgress p = new();
        Assert.Equal(OnboardingStatus.NotStarted, OnboardingEvaluator.Evaluate(hosts, p, Empty));
        Assert.Equal(OnboardingStatus.Done, OnboardingEvaluator.Evaluate(hosts, p, Empty with { HostCount = 2 }));

        p.Status["hosts"] = nameof(OnboardingStatus.Skipped);
        Assert.Equal(OnboardingStatus.Skipped, OnboardingEvaluator.Evaluate(hosts, p, Empty with { HostCount = 2 }));
    }

    [Fact]
    public void Recommended_OnlyWhenDetectedAndNotFinished()
    {
        OnboardingTopic docker = OnboardingCatalog.Find("docker")!;
        Assert.True(OnboardingEvaluator.IsRecommended(docker, OnboardingStatus.NotStarted, ["docker", "ufw"]));
        Assert.False(OnboardingEvaluator.IsRecommended(docker, OnboardingStatus.Done, ["docker"]));
        Assert.False(OnboardingEvaluator.IsRecommended(docker, OnboardingStatus.NotStarted, ["proxmox"]));
    }

    [Fact]
    public void Store_PersistsProgressAndResets()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-onb-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            OnboardingStore store = new(path);
            store.Set("docker", OnboardingStatus.Done);
            store.Set("proxmox", OnboardingStatus.Skipped);
            OnboardingStore reloaded = new(path);
            Assert.Equal("Done", reloaded.Progress.Status["docker"]);
            Assert.Equal("Skipped", reloaded.Progress.Status["proxmox"]);

            reloaded.Set("docker", OnboardingStatus.NotStarted);
            Assert.False(new OnboardingStore(path).Progress.Status.ContainsKey("docker"));
            reloaded.ResetAll();
            Assert.Empty(new OnboardingStore(path).Progress.Status);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
