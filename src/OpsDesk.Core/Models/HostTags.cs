namespace OpsDesk.Core.Models;

/// <summary>Tag helpers: normalization, matching and grouping for host tags.</summary>
public static class HostTagging
{
    /// <summary>Trims, lower-cases and de-duplicates tags; blanks dropped.</summary>
    public static List<string> Normalize(IEnumerable<string>? tags)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        if (tags is null) return result;
        foreach (string t in tags)
        {
            string n = t.Trim().ToLowerInvariant();
            if (n.Length == 0 || !seen.Add(n)) continue;
            result.Add(n);
        }
        return result;
    }

    public static bool HasTag(HostConfig host, string tag) =>
        host.Tags.Any(t => string.Equals(t.Trim(), tag.Trim(), StringComparison.OrdinalIgnoreCase));

    public static bool MatchesAny(HostConfig host, IEnumerable<string> tags)
    {
        var wanted = new HashSet<string>(tags.Select(t => t.Trim().ToLowerInvariant()));
        return host.Tags.Any(t => wanted.Contains(t.Trim().ToLowerInvariant()));
    }

    /// <summary>Groups hosts by Group name (falls back to "Default"), each group sorted by name.</summary>
    public static IReadOnlyDictionary<string, List<HostConfig>> GroupByGroup(IEnumerable<HostConfig> hosts)
    {
        var map = new SortedDictionary<string, List<HostConfig>>(StringComparer.OrdinalIgnoreCase);
        foreach (HostConfig h in hosts)
        {
            string g = string.IsNullOrWhiteSpace(h.Group) ? "Default" : h.Group.Trim();
            if (!map.TryGetValue(g, out var list)) map[g] = list = [];
            list.Add(h);
        }
        foreach (var list in map.Values)
            list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return map;
    }
}
