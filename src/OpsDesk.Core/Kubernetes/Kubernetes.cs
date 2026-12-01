using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>One pod with its rolled-up container state.</summary>
public sealed record K8sPod(string Ns, string Name, string Phase, bool Ready, int Restarts, string Reason)
{
    internal static readonly HashSet<string> BadReasons = new(StringComparer.Ordinal)
    {
        "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "Pending",
        "CreateContainerConfigError", "OOMKilled", "Error"
    };

    /// <summary>True when the phase is not Running/Succeeded or a container waits (or died) badly.</summary>
    public bool Unhealthy => Phase is not ("Running" or "Succeeded") || BadReasons.Contains(Reason);

    /// <summary>Container names (regular + init), for log/exec targeting. May be empty on old output.</summary>
    public IReadOnlyList<string> Containers { get; init; } = [];
}

/// <summary>One node's readiness, roles, kubelet version and pressure signals.</summary>
public sealed record K8sNode(string Name, bool Ready, string Roles, string KubeletVersion, bool CpuPressure, bool MemoryPressure);

/// <summary>One cluster event (Warning filter is used for the describe view).</summary>
public sealed record K8sEvent(string Namespace, string Kind, string Name, string Reason, string Message, string Type, int Count, DateTimeOffset? LastSeen);

/// <summary>One Helm release from <c>helm list -A -o json</c>.</summary>
public sealed record HelmRelease(string Name, string Namespace, int Revision, string Status, string Chart, string Updated);

/// <summary>
/// kubectl over SSH with zero setup: resolves <c>kubectl</c>, <c>k3s kubectl</c> or
/// <c>microk8s kubectl</c> on the host. <c>$SUDO</c> is used only for the k3s/microk8s
/// path (so <c>/etc/rancher/k3s/k3s.yaml</c> stays readable); plain kubectl runs as-is.
/// </summary>
public static partial class Kubectl
{
    /// <summary>Auto <c>$SUDO</c> definition: empty for root, <c>sudo -n</c> otherwise.</summary>
    public const string Header = "SUDO=\"\"; [ \"$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"\n";

    /// <summary>Shell function picking the first available kubectl flavour.</summary>
    public const string Resolver = "K(){ if command -v kubectl >/dev/null 2>&1 && { [ -n \"$KUBECONFIG\" ] || [ -r \"$HOME/.kube/config\" ] || ! command -v k3s >/dev/null 2>&1; }; then kubectl \"$@\"; elif command -v k3s >/dev/null 2>&1; then $SUDO k3s kubectl \"$@\"; elif command -v microk8s >/dev/null 2>&1; then $SUDO microk8s kubectl \"$@\"; elif command -v kubectl >/dev/null 2>&1; then kubectl \"$@\"; else echo \"no kubectl found (looked for kubectl, k3s, microk8s)\" >&2; return 127; fi; }\n";

    /// <summary>First line of <see cref="Ktl"/> under SudoPrompt; <c>PrivilegeElevation.NeedsSudoStdin</c> matches on it.</summary>
    public const string SudoPromptPreamble = "SUDO=\"sudo -S -p ''\"\n";

    // Plain kubectl must not consume the sudo password, but the sudo-elevated branches need stdin for `sudo -S`.
    private const string SudoPromptResolver = "K(){ if command -v kubectl >/dev/null 2>&1 && { [ -n \"$KUBECONFIG\" ] || [ -r \"$HOME/.kube/config\" ] || ! command -v k3s >/dev/null 2>&1; }; then kubectl \"$@\" </dev/null; elif command -v k3s >/dev/null 2>&1; then $SUDO k3s kubectl \"$@\"; elif command -v microk8s >/dev/null 2>&1; then $SUDO microk8s kubectl \"$@\"; elif command -v kubectl >/dev/null 2>&1; then kubectl \"$@\" </dev/null; else echo \"no kubectl found (looked for kubectl, k3s, microk8s)\" >&2; return 127; fi; }\n";

    private static readonly Regex NsRx = new("^[A-Za-z0-9-]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex NameRx = new("^[A-Za-z0-9_.-]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex NodeRx = new("^[A-Za-z0-9.-]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex KindRx = new("^[A-Za-z0-9.-]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    /// <summary>Script preamble: <c>$SUDO</c> definition plus the <c>K()</c> resolver for the given elevation mode.</summary>
    public static string Ktl(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => elevation switch
    {
        PrivilegeEscalationMode.SudoNoPass => "SUDO=\"sudo -n\"\n" + Resolver,
        PrivilegeEscalationMode.SudoPrompt => SudoPromptPreamble + SudoPromptResolver,
        PrivilegeEscalationMode.Doas => "SUDO=\"doas -n\"\n" + Resolver,
        _ => Header + Resolver,
    };

    /// <summary>Validates a namespace ('all' selects every namespace).</summary>
    public static string ValidateNamespace(string value)
    {
        string ns = (value ?? "").Trim();
        if (ns == "all") return ns;
        if (ns.Length == 0 || ns.Length > 63 || !NsRx.IsMatch(ns) || ns.StartsWith('-'))
            throw new ArgumentException("Namespace must be 'all' or match ^[A-Za-z0-9-]+$ (and not start with '-').", nameof(value));
        return ns;
    }

    private static string SingleNamespace(string value)
    {
        string ns = ValidateNamespace(value);
        if (ns == "all")
            throw new ArgumentException("This action needs a single namespace, not 'all'.", nameof(value));
        return ns;
    }

    /// <summary>Validates a resource name (pod, container, deployment, ...).</summary>
    public static string ValidateResourceName(string value, string label = "Name")
    {
        string name = (value ?? "").Trim();
        if (name.Length == 0 || name.Length > 253 || !NameRx.IsMatch(name) || name.StartsWith('-'))
            throw new ArgumentException($"{label} must match ^[A-Za-z0-9_.-]+$ and not start with '-'.", nameof(value));
        return name;
    }

    /// <summary>Validates a node name (DNS hostname).</summary>
    public static string ValidateNodeName(string value)
    {
        string node = (value ?? "").Trim();
        if (node.Length == 0 || node.Length > 253 || !NodeRx.IsMatch(node) || node.StartsWith('-') || node.Contains("..", StringComparison.Ordinal))
            throw new ArgumentException("Invalid node name.", nameof(value));
        return node;
    }

    /// <summary>Validates a resource kind (deployment, pod, svc, ...).</summary>
    public static string ValidateKind(string value, string label = "Kind")
    {
        string kind = (value ?? "").Trim().ToLowerInvariant();
        if (kind.Length == 0 || kind.Length > 63 || !KindRx.IsMatch(kind) || kind.StartsWith('-'))
            throw new ArgumentException($"{label} must match ^[A-Za-z0-9.-]+$ and not start with '-'.", nameof(value));
        return kind;
    }

    private static string WorkloadKind(string kind, string[] allowed)
    {
        string k = (kind ?? "").Trim().ToLowerInvariant() switch
        {
            "deploy" or "deployments" => "deployment",
            "sts" or "statefulsets" => "statefulset",
            "ds" or "daemonsets" => "daemonset",
            "rs" or "replicasets" => "replicaset",
            var x => x
        };
        if (!KindRx.IsMatch(k) || k.StartsWith('-') || !allowed.Contains(k))
            throw new ArgumentException($"Kind must be one of: {string.Join(", ", allowed)}.", nameof(kind));
        return k;
    }

    /// <summary>Connectivity check through the resolver.</summary>
    public static string Version(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K version --client 2>&1 || K version 2>&1";

    public static string Nodes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get nodes -o json 2>&1";

    public static string Pods(string ns = "all", bool wide = false, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = ValidateNamespace(ns);
        string scope = n == "all" ? "-A" : "-n " + Q(n);
        string format = wide ? "-o wide" : "-o json";
        return Ktl(elevation) + $"K get pods {scope} {format} 2>&1";
    }

    public static string PodLogs(string ns, string pod, string? container = null, bool previous = false, int tail = 200, bool follow = false, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string p = ValidateResourceName(pod, "Pod name");
        string ctr = string.IsNullOrWhiteSpace(container) ? "" : " -c " + Q(ValidateResourceName(container, "Container name"));
        string prev = previous ? " --previous" : "";
        int t = Math.Clamp(tail, 10, 2000);
        string cmd = $"K logs -n {Q(n)} {Q(p)}{ctr}{prev} --tail={t}" + (follow ? " --follow" : "");
        return follow ? Ktl(elevation) + "exec 2>&1; " + cmd : Ktl(elevation) + cmd + " 2>&1";
    }

    /// <summary>
    /// Interactive pod shell for the embedded PTY (no 2&gt;&amp;1 so the terminal sees raw output).
    /// Prefers bash, falls back to sh. SudoPrompt elevation cannot share stdin with the PTY: use None/SudoNoPass.
    /// </summary>
    public static string ExecPod(string ns, string pod, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string p = ValidateResourceName(pod, "Pod name");
        if (elevation == PrivilegeEscalationMode.SudoPrompt)
            throw new NotSupportedException("Pod shells cannot use sudo password prompts (stdin belongs to the terminal). Use passwordless sudo or run as root.");
        return Ktl(elevation) + $"K exec -it -n {Q(n)} {Q(p)} -- sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'";
    }

    public static string Describe(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string k = ValidateKind(kind);
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name);
        return Ktl(elevation) + $"K describe {k} -n {Q(n)} {Q(nm)} 2>&1";
    }

    public static string RolloutRestart(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string k = WorkloadKind(kind, ["deployment", "statefulset", "daemonset"]);
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name);
        return Ktl(elevation) + $"K rollout restart {k} -n {Q(n)} {Q(nm)} 2>&1";
    }

    public static string Scale(string kind, string ns, string name, int replicas, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (replicas < 0 || replicas > 100)
            throw new ArgumentOutOfRangeException(nameof(replicas), "Replicas must be 0-100.");
        string k = WorkloadKind(kind, ["deployment", "statefulset", "replicaset"]);
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name);
        return Ktl(elevation) + $"K scale {k} -n {Q(n)} {Q(nm)} --replicas={replicas} 2>&1";
    }

    public static string RolloutUndo(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string k = WorkloadKind(kind, ["deployment", "statefulset", "daemonset"]);
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name);
        return Ktl(elevation) + $"K rollout undo {k} -n {Q(n)} {Q(nm)} 2>&1";
    }

    /// <summary>Starts a one-off job from a CronJob definition.</summary>
    public static string TriggerJob(string cronName, string ns, string jobName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string cron = ValidateResourceName(cronName, "CronJob name");
        string n = SingleNamespace(ns);
        string job = ValidateResourceName(jobName, "Job name");
        return Ktl(elevation) + $"K create job {Q(job)} --from=cronjob/{Q(cron)} -n {Q(n)} 2>&1";
    }

    /// <summary>Cluster events as JSON (parsed with <see cref="K8sParser.ParseEvents"/>).</summary>
    public static string Events(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = ValidateNamespace(ns);
        string scope = n == "all" ? "-A" : "-n " + Q(n);
        return Ktl(elevation) + $"K get events {scope} -o json 2>&1";
    }

    /// <summary>Port-forward a pod or service to the server's loopback (bridge with SSH -L for local access).</summary>
    public static string PortForward(string kind, string ns, string name, int localPort, int remotePort, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string k = kind.Trim().ToLowerInvariant() switch { "pod" => "pod", "service" or "svc" => "service", _ => throw new ArgumentException("Kind must be 'pod' or 'service'.", nameof(kind)) };
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name);
        if (localPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(localPort), "Local port must be 1-65535.");
        if (remotePort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(remotePort), "Remote port must be 1-65535.");
        return Ktl(elevation) + $"K port-forward {k}/{Q(nm)} -n {Q(n)} --address 127.0.0.1 {localPort}:{remotePort} 2>&1";
    }

    public static string DeletePod(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = SingleNamespace(ns);
        string nm = ValidateResourceName(name, "Pod name");
        return Ktl(elevation) + $"K delete pod -n {Q(n)} {Q(nm)} 2>&1";
    }

    public static string Drain(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K drain {Q(ValidateNodeName(node))} --ignore-daemonsets --delete-emptydir-data 2>&1";

    public static string Uncordon(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K uncordon {Q(ValidateNodeName(node))} 2>&1";

    public static string Cordon(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K cordon {Q(ValidateNodeName(node))} 2>&1";

    public static string TopNodes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K top nodes 2>&1";

    /// <summary>Helm releases; prints a note when helm is absent instead of failing.</summary>
    public static string Releases(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string stdin = elevation == PrivilegeEscalationMode.SudoPrompt ? " </dev/null" : "";
        // Without kubectl, k3s hosts keep the kubeconfig root-only: read it through $SUDO, like the kubectl resolver does.
        string helm = "H(){ if ! command -v kubectl >/dev/null 2>&1 && [ -e /etc/rancher/k3s/k3s.yaml ]; then $SUDO env KUBECONFIG=/etc/rancher/k3s/k3s.yaml helm \"$@\"; else helm \"$@\"" + stdin + "; fi; }\n";
        return Ktl(elevation) + helm + "if command -v helm >/dev/null 2>&1; then H list -A -o json --max 1000 2>&1; else echo \"helm is not installed on this host\"; fi";
    }
}

/// <summary>Tolerant parser for <c>kubectl -o json</c> output. Never throws on cluster output.</summary>
public static partial class K8sParser
{
    /// <summary>Parses <c>get pods -o json</c>; unhealthy pods sort first, then namespace/name.</summary>
    public static IReadOnlyList<K8sPod> ParsePods(string? json)
    {
        var pods = new List<K8sPod>();
        string? trimmed = TrimJson(json);
        if (trimmed is null) return pods;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in RootItems(doc))
            {
                JsonElement meta = Obj(e, "metadata");
                JsonElement status = Obj(e, "status");
                string name = Str(meta, "name");
                if (name.Length == 0) continue;
                string ns = Str(meta, "namespace");
                string phase = Str(status, "phase");
                if (phase.Length == 0) phase = "Unknown";

                int restarts = 0;
                bool any = false;
                bool allReady = true;
                string reason = "";
                var containers = new List<string>();
                if (status.ValueKind == JsonValueKind.Object)
                {
                    foreach (string arrayProp in new[] { "containerStatuses", "initContainerStatuses" })
                    {
                        if (!status.TryGetProperty(arrayProp, out JsonElement statuses) || statuses.ValueKind != JsonValueKind.Array)
                            continue;
                        foreach (JsonElement cs in statuses.EnumerateArray())
                        {
                            string cname = Str(cs, "name");
                            if (cname.Length > 0 && !containers.Contains(cname))
                                containers.Add(cname);
                        }
                    }
                }
                if (status.ValueKind == JsonValueKind.Object && status.TryGetProperty("containerStatuses", out JsonElement css) && css.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement cs in css.EnumerateArray())
                    {
                        any = true;
                        restarts += Int(cs, "restartCount");
                        if (cs.TryGetProperty("ready", out JsonElement r) && r.ValueKind == JsonValueKind.False)
                            allReady = false;
                        if (cs.TryGetProperty("state", out JsonElement st) && st.ValueKind == JsonValueKind.Object)
                        {
                            if (st.TryGetProperty("waiting", out JsonElement w) && w.ValueKind == JsonValueKind.Object)
                            {
                                string wr = Str(w, "reason");
                                if (wr.Length > 0 && reason.Length == 0) reason = wr;
                            }

                            if (st.TryGetProperty("terminated", out JsonElement t) && t.ValueKind == JsonValueKind.Object)
                            {
                                int exit = Int(t, "exitCode");
                                if (exit != 0 && reason.Length == 0)
                                {
                                    string tr = Str(t, "reason");
                                    reason = tr.Length > 0 ? tr : "Error";
                                }
                            }
                        }
                    }
                }

                bool ready = any ? allReady : phase is "Running" or "Succeeded";
                pods.Add(new K8sPod(ns, name, phase, ready, restarts, reason) { Containers = containers });
            }
        }
        catch (JsonException)
        {
            // Tolerate truncated/error output: return what parsed (usually nothing).
        }

        return pods.OrderByDescending(p => p.Unhealthy)
            .ThenBy(p => p.Ns, StringComparer.Ordinal)
            .ThenBy(p => p.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Parses <c>get nodes -o json</c> (Ready condition, roles, kubelet version, pressures).</summary>
    /// <remarks>Kubernetes exposes no CPU-pressure condition; PIDPressure (scheduling pressure) is surfaced as <c>CpuPressure</c>.</remarks>
    public static IReadOnlyList<K8sNode> ParseNodes(string? json)
    {
        var nodes = new List<K8sNode>();
        string? trimmed = TrimJson(json);
        if (trimmed is null) return nodes;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in RootItems(doc))
            {
                JsonElement meta = Obj(e, "metadata");
                string name = Str(meta, "name");
                if (name.Length == 0) continue;

                var roles = new List<string>();
                JsonElement labels = Obj(meta, "labels");
                if (labels.ValueKind == JsonValueKind.Object)
                {
                    foreach (JsonProperty prop in labels.EnumerateObject())
                    {
                        if (prop.NameEquals("kubernetes.io/role") && prop.Value.ValueKind == JsonValueKind.String)
                            roles.Add(prop.Value.GetString() ?? "");
                        else if (prop.Name.StartsWith("node-role.kubernetes.io/", StringComparison.Ordinal))
                            roles.Add(prop.Name["node-role.kubernetes.io/".Length..]);
                    }
                }

                bool ready = false, cpu = false, mem = false;
                JsonElement status = Obj(e, "status");
                if (status.ValueKind == JsonValueKind.Object && status.TryGetProperty("conditions", out JsonElement conds) && conds.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement c in conds.EnumerateArray())
                    {
                        string type = Str(c, "type");
                        bool isTrue = Str(c, "status").Equals("True", StringComparison.OrdinalIgnoreCase);
                        if (type == "Ready") ready = isTrue;
                        else if (type == "PIDPressure") cpu = isTrue;
                        else if (type == "MemoryPressure") mem = isTrue;
                    }
                }

                nodes.Add(new K8sNode(name, ready,
                    string.Join(",", roles.Where(r => r.Length > 0).Distinct(StringComparer.Ordinal).OrderBy(r => r, StringComparer.Ordinal)),
                    Str(Obj(status, "nodeInfo"), "kubeletVersion"), cpu, mem));
            }
        }
        catch (JsonException)
        {
        }

        return nodes.OrderBy(n => n.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Parses <c>get events -o json</c>; warnings-only by default, newest first.</summary>
    public static IReadOnlyList<K8sEvent> ParseEvents(string? json, bool warningsOnly = true)
    {
        var events = new List<K8sEvent>();
        string? trimmed = TrimJson(json);
        if (trimmed is null) return events;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in RootItems(doc))
            {
                string type = Str(e, "type");
                if (warningsOnly && !type.Equals("Warning", StringComparison.OrdinalIgnoreCase)) continue;
                JsonElement inv = Obj(e, "involvedObject");
                string? stamp = FirstNonEmpty(Str(e, "lastTimestamp"), Str(e, "lastObservedTime"), Str(e, "eventTime"), Str(e, "firstTimestamp"));
                events.Add(new K8sEvent(Str(inv, "namespace"), Str(inv, "kind"), Str(inv, "name"),
                    Str(e, "reason"), Str(e, "message"), type, Int(e, "count"), TryTime(stamp)));
            }
        }
        catch (JsonException)
        {
        }

        return events.OrderByDescending(e => e.LastSeen.HasValue)
            .ThenByDescending(e => e.LastSeen)
            .ThenBy(e => e.Namespace, StringComparer.Ordinal)
            .ThenBy(e => e.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Parses <c>helm list -A -o json</c> (bare array).</summary>
    public static IReadOnlyList<HelmRelease> ParseReleases(string? json)
    {
        var releases = new List<HelmRelease>();
        string? trimmed = TrimJson(json);
        if (trimmed is null) return releases;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in RootItems(doc))
            {
                string name = Str(e, "name");
                if (name.Length == 0) continue;
                releases.Add(new HelmRelease(name, Str(e, "namespace"), Int(e, "revision"),
                    Str(e, "status"), Str(e, "chart"), Str(e, "updated")));
            }
        }
        catch (JsonException)
        {
        }

        return releases.OrderBy(r => r.Namespace, StringComparer.Ordinal)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
    }

    // kubectl can print warnings before the JSON payload.
    private static string? TrimJson(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string t = text.Trim();
        int brace = t.IndexOf('{');
        int bracket = t.IndexOf('[');
        int i = brace < 0 ? bracket : bracket < 0 ? brace : Math.Min(brace, bracket);
        return i < 0 ? null : t[i..];
    }

    private static IEnumerable<JsonElement> RootItems(JsonDocument doc)
    {
        JsonElement root = doc.RootElement;
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray().ToList();
        if (root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("items", out JsonElement items)
            && items.ValueKind == JsonValueKind.Array)
            return items.EnumerateArray().ToList();
        return [];
    }

    private static JsonElement Obj(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Object ? v : default;

    private static string Str(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out JsonElement v)) return "";
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString() ?? "",
            JsonValueKind.Number => v.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => ""
        };
    }

    private static int Int(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v)
            && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) ? n : 0;

    private static string? FirstNonEmpty(params string[] values)
    {
        foreach (string v in values)
            if (v.Length > 0) return v;
        return null;
    }

    private static DateTimeOffset? TryTime(string? value) =>
        value is not null && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset dt) ? dt : null;
}
