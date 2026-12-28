using OpsDesk.Core.Navigation;
using Xunit;

namespace OpsDesk.Core.Tests;

public class NavVisibilityTests
{
    private static NavVisibility Eval(SidebarSettings? s = null, params HostFacts[] hosts) =>
        NavVisibilityEvaluator.Evaluate(NavModuleCatalog.All, hosts, s ?? new SidebarSettings());

    private static HostFacts Host(params string[] services) => new(Guid.NewGuid(), services);

    private static bool Shows(NavVisibility v, string id) => v.Visible.Any(m => m.Id == id);

    [Fact]
    public void FreshInstall_ShowsCoreAndEverydayModules()
    {
        NavVisibility v = Eval();
        Assert.All(v.Visible, m => Assert.True(m.IsCore || m.IsEveryday));
        Assert.All(new[] { "docker", "backups", "security", "terminal", "files" }, id => Assert.True(Shows(v, id)));
        Assert.False(Shows(Eval(new SidebarSettings { HiddenIds = ["backups"] }), "backups"));
        Assert.Contains(v.Visible, m => m.Id == "fleet" && m.Tag == "dashboard");
        Assert.Contains(v.Visible, m => m.Id == "setup");
        Assert.Contains(v.Visible, m => m.Id == "settings");
    }

    [Fact]
    public void Core_StaysVisibleEvenIfListedAsHidden()
    {
        var s = new SidebarSettings { HiddenIds = ["alerts"] };
        Assert.True(Shows(Eval(s), "alerts"));
    }

    [Fact]
    public void Detected_IsShownWithReason()
    {
        NavVisibility v = Eval(null, Host("docker"), Host("docker"), Host("docker"), Host("nginx"));
        Assert.True(Shows(v, "docker"));
        Assert.True(Shows(v, "certs"));
        Assert.False(Shows(v, "k8s"));
        Assert.Contains(v.Addable, a => a.Module.Id == "k8s" && a.Reason == "Not detected on any host");
    }

    [Fact]
    public void Reason_CountsHostsMatching()
    {
        var hosts = new[] { Host("docker"), Host("podman"), Host() };
        NavVisibility v = Eval(new SidebarSettings { HiddenIds = ["docker"] }, hosts);
        Assert.Equal("Docker / Podman found on 2 hosts", v.Addable.Single(a => a.Module.Id == "docker").Reason);
    }

    [Fact]
    public void SshModules_AppearOnceAnyHostExists()
    {
        Assert.False(Shows(Eval(), "tunnels"));
        NavVisibility v = Eval(null, Host());
        Assert.True(Shows(v, "tunnels"));
        Assert.False(Shows(v, "ai"));
    }

    [Fact]
    public void Hidden_BeatsDetectedAndPinned()
    {
        var s = new SidebarSettings { HiddenIds = ["docker"], PinnedIds = ["docker"] };
        NavVisibility v = Eval(s, Host("docker"));
        Assert.False(Shows(v, "docker"));
        Assert.Contains(v.Addable, a => a.Module.Id == "docker");
    }

    [Fact]
    public void Pinned_ShowsWithoutDetection()
    {
        var s = new SidebarSettings { PinnedIds = ["ai", "s3"] };
        NavVisibility v = Eval(s);
        Assert.True(Shows(v, "ai"));
        Assert.True(Shows(v, "s3"));
        Assert.DoesNotContain(v.Addable, a => a.Module.Id == "ai");
    }

    [Fact]
    public void Group_IsVisibleWhenAnyMemberIs()
    {
        Assert.False(Eval().IsGroupVisible(NavModuleCatalog.NetworkGroup));
        Assert.True(Eval(null, Host("nginx")).IsGroupVisible(NavModuleCatalog.NetworkGroup));
        var s = new SidebarSettings { PinnedIds = ["certs"] };
        Assert.True(Eval(s).IsGroupVisible(NavModuleCatalog.NetworkGroup));
        var hidden = new SidebarSettings { HiddenIds = ["docker", "k8s"] };
        Assert.False(Eval(hidden, Host("docker", "k3s")).IsGroupVisible(NavModuleCatalog.ContainersGroup));
    }

    [Fact]
    public void Hubs_ResolveFromHubOrMemberTags()
    {
        Assert.Equal(NavModuleCatalog.DataGroup, NavModuleCatalog.GroupFor("data"));
        Assert.Equal(NavModuleCatalog.DataGroup, NavModuleCatalog.GroupFor("backups"));
        Assert.Equal(NavModuleCatalog.NetworkGroup, NavModuleCatalog.GroupFor("certs"));
        Assert.Equal(NavModuleCatalog.SecurityGroup, NavModuleCatalog.GroupFor("keepass"));
        Assert.Equal(NavModuleCatalog.ContainersGroup, NavModuleCatalog.GroupFor("docker"));
        Assert.Null(NavModuleCatalog.GroupFor("terminal"));
        Assert.Null(NavModuleCatalog.GroupFor("fleet"));
        Assert.Null(NavModuleCatalog.TabFor("data"));
        Assert.Equal("s3", NavModuleCatalog.TabFor("s3"));
        Assert.Equal("protect", NavModuleCatalog.GroupTag(NavModuleCatalog.SecurityGroup));
    }

    [Fact]
    public void EveryGroupedModule_HasAHubTag_AndTabsStayInOneSection()
    {
        foreach (var g in NavModuleCatalog.All.Where(m => m.Group is not null).GroupBy(m => m.Group!))
        {
            Assert.NotNull(NavModuleCatalog.GroupTag(g.Key));
            Assert.Single(g.Select(m => m.Section).Distinct());
        }
    }

    [Fact]
    public void RemovingThenReAdding_RoundTrips()
    {
        var s = new SidebarSettings();
        HostFacts host = Host("proxmox");
        Assert.True(Shows(Eval(s, host), "proxmox"));

        s.Hide("proxmox");
        Assert.False(Shows(Eval(s, host), "proxmox"));

        s.Pin("proxmox");
        Assert.True(Shows(Eval(s, host), "proxmox"));
        Assert.False(s.IsHidden("proxmox"));
        Assert.Single(s.PinnedIds);
    }

    [Fact]
    public void UnknownIdsInSettings_AreIgnored()
    {
        var s = new SidebarSettings { HiddenIds = ["gone-module"], PinnedIds = ["old-page"] };
        NavVisibility v = Eval(s);
        Assert.Equal(Eval().Visible.Select(m => m.Id), v.Visible.Select(m => m.Id));
    }

    [Fact]
    public void TagLookup_MapsReachableOnlyPagesToSidebarEntries()
    {
        Assert.Equal("fleet", NavModuleCatalog.ForTag("fleet")?.Id);
        Assert.Equal("fleet", NavModuleCatalog.ForTag("hostdetail")?.Id);
        Assert.Equal("setup", NavModuleCatalog.ForTag("discover")?.Id);
        Assert.Equal("k8s", NavModuleCatalog.ForTag("k8s")?.Id);
        Assert.Null(NavModuleCatalog.ForTag("nope"));
    }

    [Fact]
    public void Store_PersistsChoices()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-sidebar-" + Guid.NewGuid() + ".json");
        try
        {
            var store = new SidebarStore(path);
            store.Pin("ai");
            store.Hide("docker");
            var reloaded = new SidebarStore(path);
            Assert.True(reloaded.Settings.IsPinned("ai"));
            Assert.True(reloaded.Settings.IsHidden("docker"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Store_ToleratesNullLists()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-sidebar-" + Guid.NewGuid() + ".json");
        try
        {
            File.WriteAllText(path, """{"hiddenIds":null,"pinnedIds":null}""");
            var store = new SidebarStore(path);
            Assert.False(store.Settings.IsHidden("docker"));
            store.Pin("ai");
            Assert.True(store.Settings.IsPinned("ai"));
            Assert.True(new SidebarStore(path).Settings.IsPinned("ai"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void DetectionStore_ToleratesNullHostsAndKeepsEmptyResults()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-detection-" + Guid.NewGuid() + ".json");
        try
        {
            File.WriteAllText(path, """{"hosts":null}""");
            var store = new DetectionStore(path);
            Guid host = Guid.NewGuid();
            Assert.False(store.HasAny);
            Assert.Empty(Assert.Single(store.FactsFor(new[] { host })).ServiceIds);

            store.Set(host, []);
            Assert.True(store.HasAny);
            Assert.Empty(Assert.Single(new DetectionStore(path).FactsFor(new[] { host })).ServiceIds);
        }
        finally { File.Delete(path); }
    }
}
