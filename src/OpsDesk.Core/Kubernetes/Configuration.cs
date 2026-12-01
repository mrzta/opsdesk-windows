using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>ConfigMap metadata only; data values are deliberately not modeled.</summary>
public sealed record K8sConfigMap(string Namespace, string Name, DateTimeOffset? CreationTime)
{
    /// <summary>Data and binaryData key names, never their values.</summary>
    public IReadOnlyList<string> Keys { get; init; } = [];
}

/// <summary>Secret metadata only; data and stringData values are deliberately not modeled.</summary>
public sealed record K8sSecretMetadata(string Namespace, string Name, string Type, DateTimeOffset? CreationTime)
{
    /// <summary>Key names from data and stringData, never their values.</summary>
    public IReadOnlyList<string> Keys { get; init; } = [];
}

public static partial class Kubectl
{
    private const string ConfigMapMetadataTemplate =
        "{{\"NAMESPACE\\tNAME\\tKEYS\\tCREATIONTIMESTAMP\\n\"}}" +
        "{{range .items}}" +
        "{{.metadata.namespace}}{{\"\\t\"}}{{.metadata.name}}{{\"\\t\"}}" +
        "{{range $k, $_ := .data}}{{$k}} {{end}}" +
        "{{range $k, $_ := .binaryData}}{{$k}} {{end}}" +
        "{{\"\\t\"}}{{.metadata.creationTimestamp}}{{\"\\n\"}}{{end}}";

    private const string SecretMetadataTemplate =
        "{{\"NAMESPACE\\tNAME\\tTYPE\\tKEYS\\tCREATIONTIMESTAMP\\n\"}}" +
        "{{range .items}}" +
        "{{.metadata.namespace}}{{\"\\t\"}}{{.metadata.name}}{{\"\\t\"}}{{.type}}{{\"\\t\"}}" +
        "{{range $k, $_ := .data}}{{$k}} {{end}}" +
        "{{range $k, $_ := .stringData}}{{$k}} {{end}}" +
        "{{\"\\t\"}}{{.metadata.creationTimestamp}}{{\"\\n\"}}{{end}}";

    private static string InventoryNamespaceScope(string value)
    {
        string ns = ValidateNamespace(value);
        return ns == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(ns);
    }

    private static string SingleResourceNamespace(string value)
    {
        string ns = ValidateNamespace(value);
        if (ns == "all")
            throw new ArgumentException("This action needs a single namespace, not 'all'.", nameof(value));
        return ns;
    }

    /// <summary>ConfigMap metadata inventory. Values are neither emitted nor modeled.</summary>
    public static string ConfigMaps(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K get configmaps {InventoryNamespaceScope(ns)} --request-timeout=15s -o go-template={RemoteActionCommands.ShellQuote(ConfigMapMetadataTemplate)} 2>&1";

    /// <summary>Alias making the metadata-only Secret inventory contract explicit.</summary>
    public static string SecretsMetadata(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K get secrets {InventoryNamespaceScope(ns)} --request-timeout=15s -o go-template={RemoteActionCommands.ShellQuote(SecretMetadataTemplate)} 2>&1";

    /// <summary>Secret metadata inventory; this command never emits payload values.</summary>
    public static string Secrets(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        SecretsMetadata(ns, elevation);

    /// <summary>
    /// Read-only data viewer for one ConfigMap. Quiet-only: the payload can contain sensitive
    /// values and must bypass ActivityLog and AppLog execution paths. Not used by inventory views.
    /// </summary>
    public static string ConfigMapDataQuiet(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleResourceNamespace(ns);
        string nm = ValidateResourceName(name, "ConfigMap name");
        return Ktl(elevation) + $"K get configmap -n {RemoteActionCommands.ShellQuote(n)} {RemoteActionCommands.ShellQuote(nm)} --request-timeout=15s -o json 2>&1";
    }

    /// <summary>
    /// Optional payload inspection for one Secret. Quiet-only: this emits sensitive data and
    /// stringData values, so it must bypass ActivityLog and AppLog. Inventory never calls it.
    /// </summary>
    public static string SecretPayloadInspectQuiet(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleResourceNamespace(ns);
        string nm = ValidateResourceName(name, "Secret name");
        return Ktl(elevation) + $"K get secret -n {RemoteActionCommands.ShellQuote(n)} {RemoteActionCommands.ShellQuote(nm)} --request-timeout=15s -o json 2>&1";
    }
}

public static partial class K8sParser
{
    /// <summary>Parses ConfigMap metadata output, tolerating warnings and malformed rows.</summary>
    public static IReadOnlyList<K8sConfigMap> ParseConfigMaps(string? output)
    {
        var maps = new List<K8sConfigMap>();
        string? json = K8sJson.TrimJson(output);
        if (json is not null)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                foreach (JsonElement item in K8sJson.Items(doc.RootElement))
                {
                    JsonElement meta = K8sJson.Obj(item, "metadata");
                    string name = K8sJson.Str(meta, "name");
                    string ns = K8sJson.Str(meta, "namespace");
                    if (!TryMetadataIdentity(ns, name)) continue;
                    maps.Add(new K8sConfigMap(ns, name, K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
                    {
                        Keys = JsonKeyNames(item)
                    });
                }
            }
            catch (JsonException)
            {
                // Fall through to the tab-separated inventory format.
            }
        }

        if (maps.Count == 0)
        {
            foreach (string line in OutputLines(output))
            {
                string[] fields = line.Split('\t');
                if (fields.Length != 4 || IsMetadataHeader(fields, "KEYS", "CREATIONTIMESTAMP")) continue;
                string ns = fields[0].Trim();
                string name = fields[1].Trim();
                if (!TryMetadataIdentity(ns, name)) continue;
                maps.Add(new K8sConfigMap(ns, name, K8sJson.TryTime(fields[3].Trim()))
                {
                    Keys = ParseKeyNames(fields[2])
                });
            }
        }

        return maps.OrderBy(m => m.Namespace, StringComparer.Ordinal)
            .ThenBy(m => m.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// Parses only the projected tab-separated Secret metadata format. Full Secret JSON is
    /// rejected so payload values can never be ingested into the model.
    /// </summary>
    public static IReadOnlyList<K8sSecretMetadata> ParseSecrets(string? output)
    {
        var secrets = new List<K8sSecretMetadata>();
        foreach (string line in OutputLines(output))
        {
            string[] fields = line.Split('\t');
            if (fields.Length != 5 || IsMetadataHeader(fields, "TYPE", "KEYS", "CREATIONTIMESTAMP")) continue;
            string ns = fields[0].Trim();
            string name = fields[1].Trim();
            if (!TryMetadataIdentity(ns, name)) continue;
            secrets.Add(new K8sSecretMetadata(ns, name, fields[2].Trim(), K8sJson.TryTime(fields[4].Trim()))
            {
                Keys = ParseKeyNames(fields[3])
            });
        }

        return secrets.OrderBy(s => s.Namespace, StringComparer.Ordinal)
            .ThenBy(s => s.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Alias making the metadata-only Secret parser contract explicit.</summary>
    public static IReadOnlyList<K8sSecretMetadata> ParseSecretMetadata(string? output) => ParseSecrets(output);

    private static IEnumerable<string> OutputLines(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        return output.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n');
    }

    private static bool TryMetadataIdentity(string ns, string name)
    {
        if (ns.Length == 0 || name.Length == 0 || ns == "all") return false;
        try
        {
            Kubectl.ValidateNamespace(ns);
            Kubectl.ValidateResourceName(name);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsMetadataHeader(string[] fields, params string[] tail)
    {
        if (!fields[0].Trim().Equals("NAMESPACE", StringComparison.OrdinalIgnoreCase)
            || !fields[1].Trim().Equals("NAME", StringComparison.OrdinalIgnoreCase)
            || fields.Length != tail.Length + 2) return false;
        for (int i = 0; i < tail.Length; i++)
        {
            if (!fields[i + 2].Trim().Equals(tail[i], StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    private static IReadOnlyList<string> ParseKeyNames(string value) =>
        value.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();

    private static IReadOnlyList<string> JsonKeyNames(JsonElement item)
    {
        var keys = new List<string>();
        AddJsonKeyNames(keys, K8sJson.Obj(item, "data"));
        AddJsonKeyNames(keys, K8sJson.Obj(item, "binaryData"));
        return keys.Distinct(StringComparer.Ordinal).OrderBy(k => k, StringComparer.Ordinal).ToList();
    }

    private static void AddJsonKeyNames(List<string> keys, JsonElement map)
    {
        if (map.ValueKind != JsonValueKind.Object) return;
        foreach (JsonProperty property in map.EnumerateObject())
            keys.Add(property.Name);
    }
}
