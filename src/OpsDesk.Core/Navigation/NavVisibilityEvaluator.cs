namespace OpsDesk.Core.Navigation;

public sealed record HostFacts(Guid HostId, IReadOnlyCollection<string> ServiceIds);

public sealed record NavAddable(NavModule Module, string Reason);

public sealed class NavVisibility
{
    public NavVisibility(IReadOnlyList<NavModule> visible, IReadOnlyList<NavAddable> addable)
    {
        Visible = visible;
        Addable = addable;
    }

    public IReadOnlyList<NavModule> Visible { get; }
    public IReadOnlyList<NavAddable> Addable { get; }

    public bool IsGroupVisible(string group) =>
        Visible.Any(m => string.Equals(m.Group, group, StringComparison.OrdinalIgnoreCase));
}

public static class NavVisibilityEvaluator
{
    public static NavVisibility Evaluate(IEnumerable<NavModule> catalog, IReadOnlyCollection<HostFacts> hosts, SidebarSettings settings)
    {
        var visible = new List<NavModule>();
        var addable = new List<NavAddable>();

        foreach (NavModule module in catalog)
        {
            if (module.IsCore)
            {
                visible.Add(module);
                continue;
            }

            string? detectedReason = DetectedReason(module, hosts);
            bool hidden = settings.IsHidden(module.Id);

            if (!hidden && (detectedReason is not null || module.IsEveryday || settings.IsPinned(module.Id)))
                visible.Add(module);
            else
                addable.Add(new NavAddable(module, detectedReason ?? (hidden ? "Removed from the sidebar" : "Not detected on any host")));
        }

        return new NavVisibility(visible, addable);
    }

    private static string? DetectedReason(NavModule module, IReadOnlyCollection<HostFacts> hosts)
    {
        if (module.DetectionKeys.Count == 0) return null;

        bool ssh = module.DetectionKeys.Contains(NavModuleCatalog.SshKey);
        int count = hosts.Count(h => ssh || h.ServiceIds.Any(id => module.DetectionKeys.Contains(id, StringComparer.OrdinalIgnoreCase)));
        if (count == 0) return null;

        string noun = count == 1 ? "host" : "hosts";
        return ssh ? $"Available on {count} {noun}" : $"{module.Title} found on {count} {noun}";
    }
}
