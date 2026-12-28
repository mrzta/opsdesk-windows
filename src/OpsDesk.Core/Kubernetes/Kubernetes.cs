using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sPod(string Ns, string Name, string Phase, bool Ready, int Restarts, string Reason)
{
    internal static readonly HashSet<string> BadReasons = new(StringComparer.Ordinal)
    {
        "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "Pending",
        "CreateContainerConfigError", "OOMKilled", "Error"
    };
    public bool Unhealthy => Phase is not ("Running" or "Succeeded") || BadReasons.Contains(Reason);
    public IReadOnlyList<string> Containers { get; init; } = [];
}

public sealed record K8sNode(string Name, bool Ready, string Roles, string KubeletVersion, bool CpuPressure, bool MemoryPressure);
public sealed record K8sEvent(string Namespace, string Kind, string Name, string Reason, string Message, string Type, int Count, DateTimeOffset? LastSeen);
public sealed record HelmRelease(string Name, string Namespace, int Revision, string Status, string Chart, string Updated);

public static partial class Kubectl
{
    public const string Header = "SUDO=\"\"; [ \"$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"\n";
    public const string Resolver = "K(){ if command -v kubectl >/dev/null 2>&1 && { [ -n \"$KUBECONFIG\" ] || [ -r \"$HOME/.kube/config\" ] || ! command -v k3s >/dev/null 2>&1; }; then kubectl \"$@\"; elif command -v k3s >/dev/null 2>&1; then $SUDO k3s kubectl \"$@\"; elif command -v microk8s >/dev/null 2>&1; then $SUDO microk8s kubectl \"$@\"; elif command -v kubectl >/dev/null 2>&1; then kubectl \"$@\"; else echo \"no kubectl found (looked for kubectl, k3s, microk8s)\" >&2; return 127; fi; }\n";
    public const string SudoPromptPreamble = "SUDO=\"sudo -S -p ''\"\n";

    public static string Ktl(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("ktl", new { elevation = (int)elevation });

    public static string ValidateNamespace(string value) =>
        RustCore.K8sCommand("validate_namespace", new { value });

    public static string ValidateResourceName(string value, string label = "Name") =>
        RustCore.K8sCommand("validate_resource_name", new { value, label });

    public static string ValidateNodeName(string value) =>
        RustCore.K8sCommand("validate_node_name", new { value });

    public static string ValidateKind(string value, string label = "Kind") =>
        RustCore.K8sCommand("validate_kind", new { value, label });

    private static string SingleNamespace(string value)
    {
        string ns = ValidateNamespace(value);
        if (ns == "all")
            throw new ArgumentException("This action needs a single namespace, not 'all'.", nameof(value));
        return ns;
    }

    public static string Version(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("version", new { elevation = (int)elevation });
    public static string Nodes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("nodes", new { elevation = (int)elevation });
    public static string Pods(string ns = "all", bool wide = false, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("pods", new { ns, wide, elevation = (int)elevation });
    public static string PodLogs(string ns, string pod, string? container = null, bool previous = false, int tail = 200, bool follow = false, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("pod_logs", new { ns, pod, container = container ?? "", previous, tail, follow, elevation = (int)elevation });
    public static string ExecPod(string ns, string pod, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("exec_pod", new { ns, pod, elevation = (int)elevation });
    public static string Describe(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("describe", new { kind, ns, name, elevation = (int)elevation });
    public static string RolloutRestart(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("rollout_restart", new { kind, ns, name, elevation = (int)elevation });
    public static string Scale(string kind, string ns, string name, int replicas, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("scale", new { kind, ns, name, replicas, elevation = (int)elevation });
    public static string RolloutUndo(string kind, string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("rollout_undo", new { kind, ns, name, elevation = (int)elevation });
    public static string TriggerJob(string cronName, string ns, string jobName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("trigger_job", new { cron = cronName, ns, job = jobName, elevation = (int)elevation });
    public static string Events(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("events", new { ns, elevation = (int)elevation });
    public static string PortForward(string kind, string ns, string name, int localPort, int remotePort, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("port_forward", new { kind, ns, name, local_port = localPort, remote_port = remotePort, elevation = (int)elevation });
    public static string DeletePod(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("delete_pod", new { ns, name, elevation = (int)elevation });
    public static string Drain(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("drain", new { node, elevation = (int)elevation });
    public static string Uncordon(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("uncordon", new { node, elevation = (int)elevation });
    public static string Cordon(string node, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("cordon", new { node, elevation = (int)elevation });
    public static string TopNodes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("top_nodes", new { elevation = (int)elevation });
    public static string Releases(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("releases", new { elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sPod> ParsePods(string? json) =>
        RustCore.K8sParseList<K8sPod>("pods", json);
    public static IReadOnlyList<K8sNode> ParseNodes(string? json) =>
        RustCore.K8sParseList<K8sNode>("nodes", json);
    public static IReadOnlyList<K8sEvent> ParseEvents(string? json, bool warningsOnly = true) =>
        RustCore.K8sParseList<K8sEvent>("events", json, new { warningsOnly });
    public static IReadOnlyList<HelmRelease> ParseReleases(string? json) =>
        RustCore.K8sParseList<HelmRelease>("releases", json);
}
