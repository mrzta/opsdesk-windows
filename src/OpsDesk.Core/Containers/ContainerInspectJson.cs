using System.Globalization;
using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Containers;

/// <summary>
/// Parses raw <c>docker inspect</c> / <c>podman inspect</c> JSON. Go templates are not used for containers because Docker 29
/// runs them in strict mode: one missing field (no healthcheck, a bind mount without a name) fails the whole container,
/// and missing labels print "&lt;no value&gt;". JSON has neither problem: a missing value is simply absent.
/// Environment variables and command lines are never read, so secrets in them are not kept.
/// </summary>
public static class ContainerInspectJson
{
    /// <summary>Containers from one or more concatenated JSON arrays (xargs may split a long id list across several inspect calls).</summary>
    public static List<ContainerInfo> Parse(string json, IReadOnlyDictionary<string, string>? podNames = null)
    {
        var list = new List<ContainerInfo>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { AllowMultipleValues = true, CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.StartArray && reader.TokenType != JsonTokenType.StartObject) continue;
                using JsonDocument doc = JsonDocument.ParseValue(ref reader);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement e in doc.RootElement.EnumerateArray())
                        if (FromElement(e, podNames) is { } c) list.Add(c);
                }
                else if (FromElement(doc.RootElement, podNames) is { } c) list.Add(c);
            }
        }
        catch (JsonException)
        {
            // Truncated output: keep what parsed.
        }

        return list;
    }

    public static ContainerInfo? FromElement(JsonElement e, IReadOnlyDictionary<string, string>? podNames = null)
    {
        if (e.ValueKind != JsonValueKind.Object) return null;
        string id = Str(e, "Id");
        string name = Str(e, "Name").TrimStart('/');
        if (id.Length == 0 || name.Length == 0) return null;

        JsonElement config = Obj(e, "Config");
        JsonElement state = Obj(e, "State");
        JsonElement hostConfig = Obj(e, "HostConfig");
        JsonElement net = Obj(e, "NetworkSettings");

        string Label(params string[] keys)
        {
            JsonElement labels = Obj(config, "Labels");
            if (labels.ValueKind != JsonValueKind.Object) return "";
            foreach (string k in keys)
                if (labels.TryGetProperty(k, out JsonElement v) && v.ValueKind == JsonValueKind.String && ContainerFormat.Clean(v.GetString()) is { Length: > 0 } s)
                    return s;
            return "";
        }

        string project = Label("com.docker.compose.project", "io.podman.compose.project");
        if (project.Length == 0)
        {
            // Podman pods group like stacks when there is no compose project.
            string pod = Str(e, "Pod");
            if (pod.Length > 0 && podNames is not null && podNames.TryGetValue(pod, out string? podName) && ContainerFormat.Clean(podName) is { Length: > 0 } pn)
                project = pn;
            else if (Str(e, "PodName") is { Length: > 0 } podName2)
                project = podName2;
        }

        string service = Label("com.docker.compose.service", "io.podman.compose.service");

        JsonElement health = Obj(state, "Health");
        if (health.ValueKind != JsonValueKind.Object) health = Obj(state, "Healthcheck");

        return new ContainerInfo(
            id,
            name,
            Str(config, "Image") is { Length: > 0 } img ? img : Str(e, "ImageName"),
            ContainerFormat.StripSha(Str(e, "Image")),
            ContainerProbe.State(Str(state, "Status")),
            HealthOf(Str(health, "Status")),
            Int(state, "ExitCode"),
            Bool(state, "OOMKilled"),
            Int(e, "RestartCount"),
            ContainerProbe.Time(Str(state, "StartedAt")),
            ContainerProbe.Time(Str(state, "FinishedAt")),
            Str(Obj(hostConfig, "RestartPolicy"), "Name"),
            project,
            service,
            Label("com.docker.compose.project.working_dir"),
            Label("com.docker.compose.project.config_files"),
            Ports(Obj(net, "Ports"), Obj(hostConfig, "PortBindings")),
            Networks(Obj(net, "Networks")),
            Mounts(e),
            Math.Max(0, Long(hostConfig, "Memory")));
    }

    private static ContainerHealth HealthOf(string s) => s.Trim().ToLowerInvariant() switch
    {
        "healthy" => ContainerHealth.Healthy,
        "unhealthy" => ContainerHealth.Unhealthy,
        "starting" => ContainerHealth.Starting,
        _ => ContainerHealth.None
    };

    /// <summary>Published ports from NetworkSettings.Ports (live), falling back to HostConfig.PortBindings (stopped containers).</summary>
    private static List<PortMapping> Ports(JsonElement live, JsonElement configured)
    {
        List<PortMapping> list = ReadBindings(live);
        if (list.Count == 0) list = ReadBindings(configured);
        return list.OrderBy(p => p.HostPort).ThenBy(p => p.Proto, StringComparer.Ordinal).ToList();
    }

    private static List<PortMapping> ReadBindings(JsonElement map)
    {
        var list = new List<PortMapping>();
        if (map.ValueKind != JsonValueKind.Object) return list;
        foreach (JsonProperty p in map.EnumerateObject())
        {
            string[] cp = p.Name.Split('/');
            if (!int.TryParse(cp[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int containerPort)) continue;
            string proto = cp.Length > 1 && cp[1].Length > 0 ? cp[1] : "tcp";
            if (p.Value.ValueKind != JsonValueKind.Array) continue;
            foreach (JsonElement b in p.Value.EnumerateArray())
            {
                if (!int.TryParse(Str(b, "HostPort"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int hostPort) || hostPort <= 0) continue;
                string ip = Str(b, "HostIp");
                var m = new PortMapping(ip.Length == 0 ? "0.0.0.0" : ip, hostPort, containerPort, proto);
                // 0.0.0.0 and :: publish the same port twice; show one.
                if (!list.Any(x => x.HostPort == m.HostPort && x.ContainerPort == m.ContainerPort && x.Proto == m.Proto)) list.Add(m);
            }
        }

        return list;
    }

    private static List<string> Networks(JsonElement map) =>
        map.ValueKind == JsonValueKind.Object ? map.EnumerateObject().Select(p => p.Name).ToList() : [];

    private static List<MountInfo> Mounts(JsonElement e)
    {
        var list = new List<MountInfo>();
        if (!e.TryGetProperty("Mounts", out JsonElement mounts) || mounts.ValueKind != JsonValueKind.Array) return list;
        foreach (JsonElement m in mounts.EnumerateArray())
        {
            string type = Str(m, "Type");
            string source = Str(m, "Name") is { Length: > 0 } n ? n : Str(m, "Source");
            list.Add(new MountInfo(type.Length == 0 ? "bind" : type, source, Str(m, "Destination")));
        }

        return list;
    }

    private static JsonElement Obj(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) ? v : default;

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v)
            ? v.ValueKind switch
            {
                JsonValueKind.String => ContainerFormat.Clean(v.GetString()),
                JsonValueKind.Number => v.GetRawText(),
                _ => ""
            }
            : "";

    private static int Int(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int i) ? i : 0;

    private static long Long(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long l) ? l : 0;

    private static bool Bool(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.True;

    /// <summary>Health status and error text from a <c>{{json .State}}</c> blob (works on Docker 29's strict templates and older engines).</summary>
    public static (string Health, string Error) StateSummary(string stateJson)
    {
        try
        {
            using JsonDocument d = JsonDocument.Parse(stateJson);
            JsonElement s = d.RootElement;
            JsonElement h = Obj(s, "Health");
            if (h.ValueKind != JsonValueKind.Object) h = Obj(s, "Healthcheck");
            return (Str(h, "Status"), Str(s, "Error"));
        }
        catch (JsonException)
        {
            return ("", "");
        }
    }
}
