using System.Globalization;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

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
        string? podJson = podNames is null ? null : JsonSerializer.Serialize(podNames);
        string native = RustCore.ContainerParseInspect(json, podJson);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(native);
            foreach (JsonElement e in doc.RootElement.EnumerateArray())
            {
                if (FromNative(e) is { } c) list.Add(c);
            }
        }
        catch (JsonException) { }

        return list;
    }

    public static ContainerInfo? FromElement(JsonElement e, IReadOnlyDictionary<string, string>? podNames = null)
    {
        if (e.ValueKind != JsonValueKind.Object) return null;
        string podJson = podNames is null ? "null" : JsonSerializer.Serialize(podNames);
        string native = RustCore.ContainerParseInspect(JsonSerializer.Serialize(e), podJson);
        using JsonDocument doc = JsonDocument.Parse(native);
        return doc.RootElement.ValueKind == JsonValueKind.Array && doc.RootElement.GetArrayLength() > 0
            ? FromNative(doc.RootElement[0])
            : null;
    }

    private static ContainerInfo? FromNative(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.Object) return null;
        var ports = new List<PortMapping>();
        foreach (JsonElement p in e.GetProperty("ports").EnumerateArray())
            ports.Add(new PortMapping(
                p.GetProperty("host_ip").GetString() ?? "0.0.0.0",
                p.GetProperty("host_port").GetInt32(),
                p.GetProperty("container_port").GetInt32(),
                p.GetProperty("proto").GetString() ?? "tcp"));
        var networks = e.GetProperty("networks").EnumerateArray().Select(n => n.GetString() ?? "").ToList();
        var mounts = e.GetProperty("mounts").EnumerateArray().Select(m => new MountInfo(
            m.GetProperty("type").GetString() ?? "bind",
            m.GetProperty("source").GetString() ?? "",
            m.GetProperty("destination").GetString() ?? "")).ToList();
        string state = e.GetProperty("state").GetString() ?? "";
        string health = e.GetProperty("health").GetString() ?? "";
        return new ContainerInfo(
            e.GetProperty("id").GetString() ?? "",
            e.GetProperty("name").GetString() ?? "",
            e.GetProperty("image").GetString() ?? "",
            e.GetProperty("image_id").GetString() ?? "",
            ContainerProbe.State(state),
            health switch
            {
                "healthy" => ContainerHealth.Healthy,
                "unhealthy" => ContainerHealth.Unhealthy,
                "starting" => ContainerHealth.Starting,
                _ => ContainerHealth.None
            },
            e.GetProperty("exit_code").GetInt32(),
            e.GetProperty("oom_killed").GetBoolean(),
            e.GetProperty("restart_count").GetInt32(),
            ContainerProbe.Time(e.GetProperty("started_at").GetString() ?? ""),
            ContainerProbe.Time(e.GetProperty("finished_at").GetString() ?? ""),
            e.GetProperty("restart_policy").GetString() ?? "",
            e.GetProperty("project").GetString() ?? "",
            e.GetProperty("service").GetString() ?? "",
            e.GetProperty("working_dir").GetString() ?? "",
            e.GetProperty("config_files").GetString() ?? "",
            ports, networks, mounts,
            e.GetProperty("mem_limit_bytes").GetInt64());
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
