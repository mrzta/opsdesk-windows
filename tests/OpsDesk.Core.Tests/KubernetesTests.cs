using OpsDesk.Core.Kubernetes;
using Xunit;

namespace OpsDesk.Core.Tests;

public class KubernetesTests
{
    private const string PodsFixture = """
        warning: something before the json
        {"items": [
          {"metadata": {"name": "web-0", "namespace": "prod"}, "status": {"phase": "Running", "containerStatuses": [{"name": "web", "ready": true, "restartCount": 1, "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}}}]}},
          {"metadata": {"name": "api-7", "namespace": "prod"}, "status": {"phase": "Running", "containerStatuses": [{"name": "api", "ready": false, "restartCount": 12, "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 5s"}}}]}},
          {"metadata": {"name": "job-x", "namespace": "batch"}, "status": {"phase": "Pending", "containerStatuses": [{"name": "w", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}},
          {"metadata": {"name": "done-1", "namespace": "batch"}, "status": {"phase": "Succeeded", "containerStatuses": [{"name": "w", "ready": false, "restartCount": 0, "state": {"terminated": {"reason": "Completed", "exitCode": 0}}}]}}
        ]}
        """;

    private const string NodesFixture = """
        {"items": [{"metadata": {"name": "node1", "labels": {"node-role.kubernetes.io/control-plane": "", "beta.kubernetes.io/os": "linux"}},
          "status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "MemoryPressure", "status": "False"}, {"type": "PIDPressure", "status": "True"}],
          "nodeInfo": {"kubeletVersion": "v1.29.1+k3s1"}}}]}
        """;

    private const string EventsFixture = """
        {"items": [
          {"type": "Warning", "reason": "Failed", "message": "Failed to pull image", "count": 5,
           "involvedObject": {"kind": "Pod", "namespace": "prod", "name": "api-7"},
           "lastTimestamp": "2026-05-01T10:00:00Z"},
          {"type": "Normal", "reason": "Scheduled", "message": "Successfully assigned", "count": 1,
           "involvedObject": {"kind": "Pod", "namespace": "prod", "name": "web-0"},
           "lastTimestamp": "2026-05-01T11:00:00Z"}
        ]}
        """;

    [Theory]
    [InlineData("a/b")]
    [InlineData("a b")]
    [InlineData("-ns")]
    [InlineData("")]
    public void InvalidNamespaces_Rejected(string ns)
    {
        Assert.Throws<ArgumentException>(() => Kubectl.ValidateNamespace(ns));
        Assert.Throws<ArgumentException>(() => Kubectl.Pods(ns));
        Assert.Throws<ArgumentException>(() => Kubectl.PodLogs(ns, "pod-0"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("-pod")]
    [InlineData("a/b")]
    [InlineData("a pod")]
    [InlineData("it's")]
    public void InvalidResourceNames_Rejected(string name)
    {
        Assert.Throws<ArgumentException>(() => Kubectl.ValidateResourceName(name));
        Assert.Throws<ArgumentException>(() => Kubectl.DeletePod("prod", name));
        Assert.Throws<ArgumentException>(() => Kubectl.Describe("pod", "prod", name));
        Assert.Throws<ArgumentException>(() => Kubectl.ExecPod("prod", name));
    }

    [Theory]
    [InlineData("")]
    [InlineData("-node")]
    [InlineData("a..b")]
    [InlineData("a/b")]
    public void InvalidNodeNames_Rejected(string node)
    {
        Assert.Throws<ArgumentException>(() => Kubectl.ValidateNodeName(node));
        Assert.Throws<ArgumentException>(() => Kubectl.Drain(node));
        Assert.Throws<ArgumentException>(() => Kubectl.Uncordon(node));
    }

    [Fact]
    public void AllNamespace_NeedsSingle_ForPodActions()
    {
        Assert.Throws<ArgumentException>(() => Kubectl.PodLogs("all", "pod-0"));
        Assert.Throws<ArgumentException>(() => Kubectl.ExecPod("all", "pod-0"));
        Assert.Throws<ArgumentException>(() => Kubectl.DeletePod("all", "pod-0"));
        Assert.Contains("-A", Kubectl.Pods("all"));
        Assert.DoesNotContain("-n", Kubectl.Pods("all").Split("K get pods")[1].Split("-o")[0]);
    }

    [Fact]
    public void Scale_ValidatesKindAndReplicas()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.Scale("deployment", "prod", "web", -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.Scale("deployment", "prod", "web", 101));
        Assert.Throws<ArgumentException>(() => Kubectl.Scale("job", "prod", "web", 3));
        Assert.Throws<ArgumentException>(() => Kubectl.Scale("pods", "prod", "web", 3));
        Assert.Contains("--replicas=3", Kubectl.Scale("deploy", "prod", "web", 3));
        Assert.Contains("deployment", Kubectl.Scale("deploy", "prod", "web", 3));
        Assert.Throws<ArgumentException>(() => Kubectl.RolloutRestart("job", "prod", "web"));
        Assert.Contains("statefulset", Kubectl.RolloutRestart("sts", "prod", "db"));
    }

    [Fact]
    public void UnhealthyPods_SortFirst_WithReasons()
    {
        var pods = K8sParser.ParsePods(PodsFixture);
        Assert.Equal(4, pods.Count);
        Assert.Equal(["job-x", "api-7", "done-1", "web-0"], pods.Select(p => p.Name).ToArray());

        K8sPod crash = pods.Single(p => p.Name == "api-7");
        Assert.True(crash.Unhealthy);
        Assert.Equal("CrashLoopBackOff", crash.Reason);
        Assert.Equal(12, crash.Restarts);
        Assert.False(crash.Ready);

        K8sPod pending = pods.Single(p => p.Name == "job-x");
        Assert.True(pending.Unhealthy);
        Assert.Equal("ImagePullBackOff", pending.Reason);

        K8sPod web = pods.Single(p => p.Name == "web-0");
        Assert.False(web.Unhealthy);
        Assert.True(web.Ready);
        Assert.Equal("", web.Reason);

        K8sPod done = pods.Single(p => p.Name == "done-1");
        Assert.False(done.Unhealthy);
    }

    [Fact]
    public void OomKilled_IsUnhealthy()
    {
        const string oom = """{"items": [{"metadata": {"name": "mem", "namespace": "prod"}, "status": {"phase": "Failed", "containerStatuses": [{"name": "w", "ready": false, "restartCount": 3, "state": {"terminated": {"reason": "OOMKilled", "exitCode": 137}}}]}}]}""";
        K8sPod pod = Assert.Single(K8sParser.ParsePods(oom));
        Assert.True(pod.Unhealthy);
        Assert.Equal("OOMKilled", pod.Reason);
    }

    [Fact]
    public void Nodes_ParseReadinessRolesAndPressures()
    {
        K8sNode node = Assert.Single(K8sParser.ParseNodes(NodesFixture));
        Assert.Equal("node1", node.Name);
        Assert.True(node.Ready);
        Assert.Equal("control-plane", node.Roles);
        Assert.Equal("v1.29.1+k3s1", node.KubeletVersion);
        Assert.True(node.CpuPressure);
        Assert.False(node.MemoryPressure);
    }

    [Fact]
    public void Events_WarningFilter_ForDescribeView()
    {
        var warnings = K8sParser.ParseEvents(EventsFixture);
        K8sEvent w = Assert.Single(warnings);
        Assert.Equal("Failed", w.Reason);
        Assert.Equal("api-7", w.Name);
        Assert.Equal("prod", w.Namespace);
        Assert.Equal(5, w.Count);
        Assert.NotNull(w.LastSeen);

        Assert.Equal(2, K8sParser.ParseEvents(EventsFixture, warningsOnly: false).Count);
        Assert.Empty(K8sParser.ParseEvents("not json at all {{{"));
        Assert.Empty(K8sParser.ParsePods(null));
        Assert.Empty(K8sParser.ParseNodes(""));
    }

    [Fact]
    public void Releases_ParseHelmList()
    {
        const string helm = """[{"name": "web", "namespace": "prod", "revision": 4, "status": "deployed", "chart": "web-1.2.3", "updated": "2026-05-01 10:00:00"}]""";
        HelmRelease r = Assert.Single(K8sParser.ParseReleases(helm));
        Assert.Equal(4, r.Revision);
        Assert.Equal("deployed", r.Status);
        Assert.Equal("web-1.2.3", r.Chart);
    }

    [Fact]
    public void Preamble_ResolvesFlavours_WithSudo()
    {
        Assert.DoesNotContain("\r", Kubectl.Header);
        Assert.DoesNotContain("\r", Kubectl.Resolver);
        string ktl = Kubectl.Ktl();
        Assert.Contains("command -v kubectl", ktl);
        Assert.Contains("k3s kubectl", ktl);
        Assert.Contains("microk8s kubectl", ktl);
        Assert.Contains("SUDO", ktl);
        Assert.Contains("sudo -S -p ''", Kubectl.Ktl(OpsDesk.Core.Models.PrivilegeEscalationMode.SudoPrompt));
        Assert.Contains("doas -n", Kubectl.Ktl(OpsDesk.Core.Models.PrivilegeEscalationMode.Doas));
    }

    [Fact]
    public void CommandStrings_QuoteAndScope()
    {
        Assert.Contains("-n 'team-a'", Kubectl.Pods("team-a"));
        Assert.Contains("-o wide", Kubectl.Pods("all", wide: true));
        Assert.DoesNotContain("-o json", Kubectl.Pods("all", wide: true));

        string logs = Kubectl.PodLogs("prod", "api-7", container: "api", previous: true, tail: 50, follow: true);
        Assert.Contains("-c 'api'", logs);
        Assert.Contains("--previous", logs);
        Assert.Contains("--tail=50", logs);
        Assert.Contains("--follow", logs);

        string exec = Kubectl.ExecPod("prod", "api-7");
        Assert.Contains("exec -it", exec);
        Assert.False(exec.TrimEnd().EndsWith("2>&1"));

        string describe = Kubectl.Describe("deployment", "prod", "web");
        Assert.Contains("describe deployment", describe);

        string drain = Kubectl.Drain("node1");
        Assert.Contains("--ignore-daemonsets --delete-emptydir-data", drain);
        Assert.Contains("'node1'", drain);

        string releases = Kubectl.Releases();
        Assert.Contains("list -A -o json", releases);
        Assert.Contains("command -v helm", releases);

        Assert.Contains("top nodes", Kubectl.TopNodes());
    }

    [Fact]
    public void RolloutUndo_ValidatesKind()
    {
        Assert.Throws<ArgumentException>(() => Kubectl.RolloutUndo("job", "prod", "web"));
        Assert.Throws<ArgumentException>(() => Kubectl.RolloutUndo("deployment", "all", "web"));
        Assert.Contains("rollout undo deployment", Kubectl.RolloutUndo("deploy", "prod", "web"));
        Assert.Contains("-n 'prod'", Kubectl.RolloutUndo("deploy", "prod", "web"));
    }

    [Fact]
    public void TriggerJob_ValidatesNames()
    {
        Assert.Throws<ArgumentException>(() => Kubectl.TriggerJob("-cron", "prod", "job-1"));
        Assert.Throws<ArgumentException>(() => Kubectl.TriggerJob("nightly", "all", "job-1"));
        Assert.Throws<ArgumentException>(() => Kubectl.TriggerJob("nightly", "prod", "bad name"));
        string cmd = Kubectl.TriggerJob("nightly", "prod", "job-1");
        Assert.Contains("create job", cmd);
        Assert.Contains("--from=cronjob/", cmd);
        Assert.Contains("'job-1'", cmd);
    }

    [Fact]
    public void Events_SupportsAllNamespaces()
    {
        Assert.Contains("-A", Kubectl.Events("all"));
        Assert.Contains("-n 'prod'", Kubectl.Events("prod"));
        Assert.Throws<ArgumentException>(() => Kubectl.Events("-x"));
    }

    [Fact]
    public void PortForward_ValidatesKindAndPorts()
    {
        Assert.Throws<ArgumentException>(() => Kubectl.PortForward("deploy", "prod", "web", 8080, 80));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.PortForward("pod", "prod", "web-0", 0, 80));
        Assert.Throws<ArgumentOutOfRangeException>(() => Kubectl.PortForward("svc", "prod", "web", 8080, 99999));
        string cmd = Kubectl.PortForward("svc", "prod", "web", 8080, 80);
        Assert.Contains("port-forward service/", cmd);
        Assert.Contains("8080:80", cmd);
        Assert.Contains("--address 127.0.0.1", cmd);
    }

    [Fact]
    public void Cordon_Uncordon_ValidateNodeNames()
    {
        Assert.Throws<ArgumentException>(() => Kubectl.Cordon("-node"));
        Assert.Contains("cordon", Kubectl.Cordon("node1"));
        Assert.Contains("'node1'", Kubectl.Cordon("node1"));
        Assert.Contains("uncordon", Kubectl.Uncordon("node1"));
    }

    [Fact]
    public void Pods_ExposeContainerNames()
    {
        const string fixture = """{"items": [{"metadata": {"name": "web-0", "namespace": "prod"}, "status": {"phase": "Running", "containerStatuses": [{"name": "web", "ready": true, "restartCount": 0}], "initContainerStatuses": [{"name": "init-db", "ready": true, "restartCount": 0}]}}]}""";
        K8sPod pod = Assert.Single(K8sParser.ParsePods(fixture));
        Assert.Equal(["web", "init-db"], pod.Containers);
    }

    [Fact]
    public void NativeQuantityAndTrimJsonUseRust()
    {
        Assert.True(K8sQuantity.TryParse("1Gi", out double bytes));
        Assert.Equal(1024d * 1024 * 1024, bytes);
        Assert.Equal("1 GiB", K8sQuantity.FormatBytes(bytes));
        Assert.Equal("250m", K8sQuantity.FormatCpu(0.25));
        Assert.Equal("{\"items\":[{\"metadata\":{\"name\":\"web\"}}]}",
            K8sJson.TrimJson("warning\n{\"items\":[{\"metadata\":{\"name\":\"web\"}}]}\ntrailing"));
    }

    [Fact]
    public void SecretMetadataParserRejectsFullSecretPayloadJson()
    {
        const string payload = """{"kind":"Secret","metadata":{"namespace":"prod","name":"db"},"type":"Opaque","data":{"password":"c3VwZXItc2VjcmV0"}}""";
        Assert.Empty(K8sParser.ParseSecrets(payload));
        Assert.Empty(K8sParser.ParseSecretMetadata(payload));
    }
}
