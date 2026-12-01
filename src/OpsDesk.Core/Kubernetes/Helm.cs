using System.Globalization;
using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>One entry from <c>helm history -o json</c>.</summary>
public sealed record HelmRevision(
    int Revision,
    string Updated,
    string Status,
    string Chart,
    string Description,
    string AppVersion);

public static partial class Kubectl
{
    /// <summary>Builds a JSON history command for one release in one namespace.</summary>
    public static string HelmHistory(string ns, string release, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string name = ValidateResourceName(release, "Release name");
        return HelmCommand($"H history {RemoteActionCommands.ShellQuote(name)} -n {RemoteActionCommands.ShellQuote(n)} -o json", elevation);
    }

    /// <summary>
    /// Builds a values command only. Values can contain secrets: callers must keep the output out of activity and application logs.
    /// </summary>
    public static string HelmValues(string ns, string release, int? revision = null, bool all = false,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string name = ValidateResourceName(release, "Release name");
        if (revision is < 1 or > 10000)
            throw new ArgumentOutOfRangeException(nameof(revision), "Revision must be 1-10000.");
        string rev = revision.HasValue ? $" --revision {revision.Value.ToString(CultureInfo.InvariantCulture)}" : "";
        string computed = all ? " --all" : "";
        return HelmCommand($"H get values {RemoteActionCommands.ShellQuote(name)} -n {RemoteActionCommands.ShellQuote(n)}{computed}{rev} -o yaml", elevation);
    }

    /// <summary>Builds a guarded rollback command; the caller must confirm before executing it.</summary>
    public static string HelmRollback(string ns, string release, int revision,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string name = ValidateResourceName(release, "Release name");
        if (revision is < 1 or > 10000)
            throw new ArgumentOutOfRangeException(nameof(revision), "Revision must be 1-10000.");
        string rev = revision.ToString(CultureInfo.InvariantCulture);
        return HelmCommand($"H rollback {RemoteActionCommands.ShellQuote(name)} {rev} -n {RemoteActionCommands.ShellQuote(n)} --wait --timeout 10m", elevation);
    }

    private static string HelmCommand(string command, PrivilegeEscalationMode elevation)
    {
        string stdin = elevation == PrivilegeEscalationMode.SudoPrompt ? " </dev/null" : "";
        // Match Releases: plain helm must not consume a sudo password, while k3s may elevate to read its kubeconfig.
        string resolver = "H(){ if ! command -v kubectl >/dev/null 2>&1 && [ -e /etc/rancher/k3s/k3s.yaml ]; then $SUDO env KUBECONFIG=/etc/rancher/k3s/k3s.yaml helm \"$@\"; else helm \"$@\"" + stdin + "; fi; }\n";
        return Ktl(elevation) + resolver + command + " 2>&1";
    }
}

public static partial class K8sParser
{
    /// <summary>Parses <c>helm list -o json</c>, accepting numeric or string revisions from Helm v3/v4.</summary>
    public static IReadOnlyList<HelmRelease> ParseHelmList(string? json)
    {
        var releases = new List<HelmRelease>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return releases;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                string name = K8sJson.Str(e, "name");
                if (name.Length == 0
                    || !int.TryParse(K8sJson.Str(e, "revision"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int revision)
                    || revision <= 0)
                    continue;
                releases.Add(new HelmRelease(name, K8sJson.Str(e, "namespace"), revision,
                    K8sJson.Str(e, "status"), K8sJson.Str(e, "chart"), K8sJson.Str(e, "updated")));
            }
        }
        catch (JsonException)
        {
            // Truncated or error output yields the entries that were safely parsed.
        }

        return releases.OrderBy(r => r.Namespace, StringComparer.Ordinal).ThenBy(r => r.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Parses warning-prefixed <c>helm history -o json</c> output, newest revision first.</summary>
    public static IReadOnlyList<HelmRevision> ParseHelmHistory(string? json)
    {
        var revisions = new List<HelmRevision>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return revisions;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                int revision = K8sJson.Int(e, "revision");
                if (revision <= 0) continue;
                revisions.Add(new HelmRevision(revision, K8sJson.Str(e, "updated"), K8sJson.Str(e, "status"),
                    K8sJson.Str(e, "chart"), K8sJson.Str(e, "description"), K8sJson.Str(e, "app_version")));
            }
        }
        catch (JsonException)
        {
            // Truncated or error output yields the entries that were safely parsed.
        }

        return revisions.OrderByDescending(r => r.Revision).ToList();
    }
}
