using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.Core.Navigation;

namespace OpsDesk.App.Views;

/// <summary>Navigation parameter for <see cref="GroupPage"/>: the group, which tab to open, and what to forward to the hosted page (e.g. a host id).</summary>
public sealed record GroupArgs(string Group, string? Tab, object? Inner = null);

/// <summary>Hosts related pages (Containers, Data, Network &amp; Certs, Security) as tabs; the hosted pages keep their own logic.</summary>
public sealed partial class GroupPage : Page
{
    private static readonly Dictionary<string, string> LastTab = new(StringComparer.OrdinalIgnoreCase);

    private string _group = NavModuleCatalog.ContainersGroup;
    private bool _suppress;

    public GroupPage() => InitializeComponent();

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        var args = e.Parameter as GroupArgs ?? new GroupArgs(NavModuleCatalog.ContainersGroup, null, e.Parameter);
        _group = args.Group;

        NavVisibility nav = App.EvaluateNav();
        string? explicitTab = args.Tab;
        string? requested = explicitTab ?? LastTab.GetValueOrDefault(_group);
        var tabs = new List<(string Id, string Title)>();
        foreach (NavModule m in NavModuleCatalog.All.Where(m => m.Group == _group))
        {
            bool visible = nav.Visible.Any(v => v.Id == m.Id);
            bool requestedByUser = explicitTab is not null && string.Equals(m.Id, explicitTab, StringComparison.OrdinalIgnoreCase);
            if (visible || requestedByUser)
                tabs.Add((m.Id, TabTitle(m)));
        }
        if (tabs.Count == 0)
        {
            NavModule first = NavModuleCatalog.All.First(m => m.Group == _group);
            tabs.Add((first.Id, first.Title));
        }
        if (requested is null || tabs.All(t => t.Id != requested)) requested = tabs[0].Id;

        _suppress = true;
        Tabs.Items.Clear();
        foreach ((string id, string title) in tabs)
            Tabs.Items.Add(new SelectorBarItem { Text = title, Tag = id, IsSelected = id == requested });
        _suppress = false;

        // A lone tab needs no switcher; the sidebar entry already names the page.
        Tabs.Visibility = tabs.Count > 1 ? Visibility.Visible : Visibility.Collapsed;

        ShowTab(requested, args.Inner);
    }

    private void OnTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (_suppress || sender.SelectedItem?.Tag is not string id) return;
        ShowTab(id, null);
    }

    private void ShowTab(string id, object? inner)
    {
        LastTab[_group] = id;
        TabFrame.Navigate(PageFor(id), inner);
        TabFrame.BackStack.Clear();
    }

    private static Type PageFor(string moduleId) => moduleId switch
    {
        "k8s" => typeof(KubernetesPage),
        "databases" => typeof(DatabasesPage),
        "backups" => typeof(BackupsPage),
        "s3" => typeof(S3BrowserPage),
        "certs" => typeof(CertificatesPage),
        "mail" => typeof(MailPage),
        "security" => typeof(SecurityPage),
        "keepass" => typeof(KeePassPage),
        _ => typeof(ContainersPage)
    };

    private static string TabTitle(NavModule module)
    {
        if (module.Id != "docker") return module.Title;

        List<HostFacts> facts = App.Detection.FactsFor(App.ViewModel.AllHosts.Select(h => h.Id).ToList()).ToList();
        bool docker = facts.Any(f => f.ServiceIds.Contains("docker", StringComparer.OrdinalIgnoreCase));
        bool podman = facts.Any(f => f.ServiceIds.Contains("podman", StringComparer.OrdinalIgnoreCase));
        if (docker && podman) return "Docker / Podman";
        if (podman) return "Podman";
        if (docker) return "Docker";
        return module.Title;
    }
}
