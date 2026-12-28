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
}
