using OpsDesk.Core.Onboarding;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ServiceDependencyTests
{
    private static readonly HashSet<string> ValidPageTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "dashboard", "ai", "files", "terminal", "tunnels", "s3", "monitors", "fleet",
        "security", "proxmox", "backups", "databases", "docker", "k8s", "mail", "certs", "alerts", "activity",
        "setup", "discover", "keepass", "settings"
    };

    [Fact]
    public void OnboardingCatalog_prerequisites_and_page_tags_are_valid_and_acyclic()
    {
        Assert.NotNull(OnboardingCatalog.Find("terminal"));
        Assert.NotNull(OnboardingCatalog.Find("tunnels"));
        Assert.NotNull(OnboardingCatalog.Find("ai"));

        foreach (OnboardingTopic topic in OnboardingCatalog.All)
        {
            if (topic.PrimaryPageTag is not null)
                Assert.Contains(topic.PrimaryPageTag, ValidPageTags);

            foreach (string reqId in topic.Prerequisites)
            {
                Assert.NotEqual(topic.Id, reqId);
                OnboardingTopic? req = OnboardingCatalog.Find(reqId);
                Assert.NotNull(req);
                Assert.DoesNotContain(topic.Id, req!.Prerequisites);
            }

            foreach (OnboardingStep step in topic.Steps)
            {
                if (step.PageTag is not null)
                    Assert.Contains(step.PageTag, ValidPageTags);
            }
        }
    }

    [Fact]
    public void ServiceDependencyGraph_all_profiles_reference_valid_pages_and_topics()
    {
        Assert.True(ServiceDependencyGraph.AllProfiles.Count >= 12);

        foreach (ServiceReferenceProfile profile in ServiceDependencyGraph.AllProfiles.Values)
        {
            Assert.Contains(profile.PageTag, ValidPageTags);

            foreach (ServicePrerequisite prereq in profile.Prerequisites)
            {
                Assert.Contains(prereq.TargetPageTag, ValidPageTags);
                if (prereq.TargetTopicId is not null)
                    Assert.NotNull(OnboardingCatalog.Find(prereq.TargetTopicId));
            }

            foreach (NavReference link in profile.Related)
            {
                Assert.Contains(link.PageTag, ValidPageTags);
                if (link.TopicId is not null)
                    Assert.NotNull(OnboardingCatalog.Find(link.TopicId));
            }
        }
    }

    [Fact]
    public void ServiceDependencyGraph_evaluates_missing_hosts_and_keepass_states()
    {
        var emptyFacts = new OnboardingFacts(
            HostCount: 0,
            KeePassConfigured: false,
            MonitorCount: 0,
            AlertWebhookSet: false,
            CertTargets: 0,
            CloudflareTokenSet: false,
            KeePassUnlocked: false);

        IReadOnlyList<PrerequisiteEvaluation> missingDocker = ServiceDependencyGraph.MissingRequired("docker", emptyFacts);
        Assert.Single(missingDocker);
        Assert.Equal("hosts-required", missingDocker[0].Prerequisite.Id);
        Assert.Equal("discover", missingDocker[0].Prerequisite.TargetPageTag);

        IReadOnlyList<PrerequisiteEvaluation> missingTunnels = ServiceDependencyGraph.MissingRequired("tunnels", emptyFacts);
        Assert.Single(missingTunnels);

        IReadOnlyList<PrerequisiteEvaluation> hostEval = ServiceDependencyGraph.Evaluate("dashboard", emptyFacts);
        PrerequisiteEvaluation? kpNotSet = hostEval.FirstOrDefault(e => e.Prerequisite.Id == "keepass-configured");
        Assert.NotNull(kpNotSet);
        Assert.False(kpNotSet!.IsSatisfied);
        Assert.Equal("Not configured", kpNotSet.StatusText);

        var lockedKeePassFacts = emptyFacts with { HostCount = 2, KeePassConfigured = true, KeePassUnlocked = false };
        Assert.Empty(ServiceDependencyGraph.MissingRequired("docker", lockedKeePassFacts));
        Assert.Equal("Configured (locked)", ServiceDependencyGraph.Evaluate("dashboard", lockedKeePassFacts)
            .First(e => e.Prerequisite.Id == "keepass-configured").StatusText);

        var unlockedFacts = lockedKeePassFacts with { KeePassUnlocked = true, AiConfigured = true };
        Assert.Equal("Configured & unlocked", ServiceDependencyGraph.Evaluate("dashboard", unlockedFacts)
            .First(e => e.Prerequisite.Id == "keepass-configured").StatusText);
        Assert.Equal("AI backend ready", ServiceDependencyGraph.Evaluate("ai", unlockedFacts)
            .First(e => e.Prerequisite.Id == "ai-configured").StatusText);
    }
}
