using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class KubernetesWeek7GitOpsTests
{
    private const string TopFixture = """
        Warning: metrics API is slow
        NAMESPACE   NAME         CPU(cores)   MEMORY(bytes)
        team-a      api-0        250m        128Mi
        team-a      worker-0     <unknown>   <unknown>
        team-a      partial-0    bad         64Mi
        metrics server unavailable
        Error: trailing diagnostic
        """;

    private const string PodsFixture = """
        warning: {"source":"pod-inventory"} before the real payload
        {"items": [
          {"metadata": {"name": "web-0", "namespace": "team-a"}, "spec": {"containers": [
            {"name": "app", "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}}},
            {"name": "sidecar", "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"cpu": "100m", "memory": "128Mi"}}}
          ]}},
          {"metadata": {"name": "idle-0", "namespace": "team-a"}, "spec": {"containers": [
            {"name": "app", "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "32Mi"}}}
          ]}},
          {"metadata": {"name": "hot-0", "namespace": "team-a"}, "spec": {"containers": [
            {"name": "app", "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}}}
          ]}},
          {"metadata": {"name": "zero-0", "namespace": "team-a"}, "spec": {"containers": [
            {"name": "app", "resources": {"requests": {"cpu": "0", "memory": "0"}, "limits": {"cpu": "0", "memory": "0"}}}
          ]}},
          {"metadata": {"name": "partial-0", "namespace": "team-a"}, "spec": {"containers": [
            {"name": "app", "resources": {"requests": {"cpu": "100m", "memory": "32Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}}},
            {"name": "sidecar"}
          ]}}
        ]}
        trailing diagnostic after the json
        """;

    private const string KustomizationsFixture = """
        Warning: [] and {"source":"flux-inventory"} before the real projection
        @@OPSDESK_KUSTOMIZATION	team-a	apps	True	5	main@sha1:abc123
        @@OPSDESK_CONDITION	team-a	apps	Ready	True	5	applied revision
        @@OPSDESK_KUSTOMIZATION	flux-system	infra	False	4
        @@OPSDESK_CONDITION	flux-system	infra	Ready	False	4	failed to reconcile
        @@OPSDESK_KUSTOMIZATION	team-a	pending	False	unknown
        @@OPSDESK_CONDITION	team-a	pending	Ready	Unknown		reconciliation pending
        diagnostic after projection
        """;

    private const string HelmReleasesFixture = """
        @@OPSDESK_HELMRELEASE	team-a	web	False	8	5.1.2	5.1.3
        @@OPSDESK_CONDITION	team-a	web	Ready	True	8	release reconciled
        @@OPSDESK_HELMRELEASE	team-a	database	True	11	2.0.1	2.0.1
        @@OPSDESK_CONDITION	team-a	database	Ready	False	11	upgrade failed
        """;

    private const string ApplicationsFixture = """
        warning: ArgoCD projection follows
        @@OPSDESK_ARGO_APPLICATION	argocd	healthy	False	False	9	Synced	Healthy	sha1				Succeeded
        @@OPSDESK_ARGO_MESSAGE	argocd	healthy	operation	sync succeeded
        @@OPSDESK_CONDITION	argocd	healthy	ComparisonError	False	9
        @@OPSDESK_ARGO_APPLICATION	team-a	drifted	False	False	4	OutOfSync	Degraded	sha2	sha1			Failed
        @@OPSDESK_ARGO_MESSAGE	team-a	drifted	operation	sync failed
        @@OPSDESK_ARGO_MESSAGE	team-a	drifted	health	workload unavailable
        @@OPSDESK_ARGO_APPLICATION	argocd	pending	False	True		Unknown	Progressing			sha3		Running
        @@OPSDESK_ARGO_MESSAGE	argocd	pending	operation	syncing
        @@OPSDESK_CONDITION	argocd	pending	DriftDetected	True		drift detected
        trailing diagnostic
        """;

    [Fact]
    public void KubernetesQuantities_ParseCoresBytesExponentsAndZero()
    {
        Assert.True(K8sQuantity.TryParse("100m", out double millicores));
        Assert.Equal(0.1, millicores);
        Assert.True(K8sQuantity.TryParse("1.5Gi", out double gibibytes));
        Assert.Equal(1.5 * 1024 * 1024 * 1024, gibibytes);
        Assert.True(K8sQuantity.TryParse("1e3", out double exponent));
        Assert.Equal(1000, exponent);
        Assert.True(K8sQuantity.TryParse("0", out double zero));
        Assert.Equal(0, zero);
        Assert.False(K8sQuantity.TryParse("12XB", out _));
        Assert.False(K8sQuantity.TryParse("", out _));
    }

    [Fact]
    public void TopPods_BuilderIsReadOnlyQuotedAndNamespaceAware()
    {
        string all = Kubectl.TopPods();
        Assert.Contains("K top pods -A --request-timeout=15s 2>&1", all);
        Assert.DoesNotContain("\r", all);
        Assert.Contains("-n 'team-a'", Kubectl.TopPods("team-a"));
        Assert.Contains("sudo -S -p ''", Kubectl.TopPods("team-a", PrivilegeEscalationMode.SudoPrompt));
        Assert.Throws<ArgumentException>(() => Kubectl.TopPods("-bad"));
        Assert.DoesNotContain("delete", all.ToLowerInvariant());
    }

    [Fact]
    public void TopPods_ParserKeepsMissingAndMalformedMetricsNull()
    {
        IReadOnlyList<K8sPodUsage> rows = K8sParser.ParseTopPods(TopFixture);
        Assert.Equal(3, rows.Count);
        K8sPodUsage api = rows.Single(r => r.Name == "api-0");
        Assert.Equal("team-a", api.Namespace);
        Assert.Equal(0.25, api.CpuCores);
        Assert.Equal(128d * 1024 * 1024, api.MemoryBytes);
        Assert.False(api.Unknown);

        K8sPodUsage unknown = rows.Single(r => r.Name == "worker-0");
        Assert.Null(unknown.CpuCores);
        Assert.Null(unknown.MemoryBytes);
        Assert.True(unknown.Unknown);

        K8sPodUsage partial = rows.Single(r => r.Name == "partial-0");
        Assert.Null(partial.CpuCores);
        Assert.Equal(64d * 1024 * 1024, partial.MemoryBytes);
        Assert.Empty(K8sParser.ParseTopPods("not a metrics table\nmetrics server unavailable"));
        Assert.Empty(K8sParser.ParseTopPods(null));
    }

    [Fact]
    public void TopPods_SingleNamespaceHeaderUsesDefaultNamespace()
    {
        const string output = """
            NAME       CPU(cores)   MEMORY(bytes)
            web-0      1           2Mi
            """;
        K8sPodUsage row = Assert.Single(K8sParser.ParseTopPods(output, "team-a"));
        Assert.Equal("team-a", row.Namespace);
        Assert.Equal(1, row.CpuCores);
        Assert.Equal(2d * 1024 * 1024, row.MemoryBytes);
    }

    [Fact]
    public void ResourceUsage_JoinSumsSpecsAndComputesOverLimitAndUnknown()
    {
        IReadOnlyList<K8sPodResourceUsage> rows = ResourceUsageParser.Join(PodsFixture, K8sParser.ParseTopPods("""
            NAMESPACE   NAME       CPU(cores)   MEMORY(bytes)
            team-a      web-0      300m         200Mi
            team-a      hot-0      2            1Gi
            team-a      zero-0     0            0
            """));
        Assert.Equal(5, rows.Count);

        K8sPodResourceUsage web = rows.Single(r => r.Name == "web-0");
        Assert.Equal(2, web.Containers.Count);
        Assert.Equal(0.15, web.CpuRequest.GetValueOrDefault(), 10);
        Assert.Equal(0.6, web.CpuLimit.GetValueOrDefault(), 10);
        Assert.Equal(0.3, web.CpuUsage.GetValueOrDefault(), 10);
        Assert.Equal(192d * 1024 * 1024, web.MemoryRequest);
        Assert.Equal(384d * 1024 * 1024, web.MemoryLimit);
        Assert.Equal(200d * 1024 * 1024, web.MemoryUsage);
        Assert.False(web.CpuOverLimit);
        Assert.False(web.MemoryOverLimit);
        Assert.False(web.Unknown);

        K8sPodResourceUsage hot = rows.Single(r => r.Name == "hot-0");
        Assert.True(hot.CpuOverLimit);
        Assert.True(hot.MemoryOverLimit);

        K8sPodResourceUsage idle = rows.Single(r => r.Name == "idle-0");
        Assert.Null(idle.CpuUsage);
        Assert.Null(idle.MemoryUsage);
        Assert.True(idle.Unknown);
        Assert.False(idle.CpuOverLimit);
        Assert.False(idle.MemoryOverLimit);

        K8sPodResourceUsage zero = rows.Single(r => r.Name == "zero-0");
        Assert.Equal(0, zero.CpuRequest);
        Assert.Equal(0, zero.CpuUsage);
        Assert.Equal(0, zero.MemoryUsage);
        Assert.False(zero.Unknown);

        K8sPodResourceUsage partial = rows.Single(r => r.Name == "partial-0");
        Assert.Null(partial.CpuRequest);
        Assert.Null(partial.CpuLimit);
        Assert.Null(partial.MemoryRequest);
        Assert.Null(partial.MemoryLimit);
    }

    [Fact]
    public void ResourceUsage_BlankMetricNamespaceOnlyJoinsAnUnambiguousName()
    {
        const string pods = """
            {"items": [
              {"metadata": {"name": "web-0", "namespace": "team-a"}},
              {"metadata": {"name": "web-0", "namespace": "team-b"}}
            ]}
            """;
        var metric = new K8sPodUsage("", "web-0", 0.2, 1024);
        IReadOnlyList<K8sPodResourceUsage> rows = ResourceUsageParser.Join(pods, [metric]);
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row => Assert.True(row.Unknown));
        Assert.Empty(ResourceUsageParser.Join("malformed { json", [metric]));
    }

    [Fact]
    public void ResourceUsage_ProjectedSpecCommandAndJoinAvoidFullPodJson()
    {
        const string projected = """
            Warning: {"source":"resource-projection"}
            {"namespace":"team-a","pod":"web-0"}
            {"container":"app","cpuRequest":"100m","cpuLimit":"500m","memoryRequest":"128Mi","memoryLimit":"256Mi"}
            {"container":"sidecar","cpuRequest":"50m","cpuLimit":"100m","memoryRequest":"64Mi","memoryLimit":"128Mi"}
            trailing diagnostic
            """;
        string command = Kubectl.PodResourceSpecs("team-a");
        Assert.Contains("K get pods -n 'team-a' -o jsonpath=", command);
        Assert.Contains("--request-timeout=15s", command);
        Assert.DoesNotContain("-o json ", command);
        Assert.DoesNotContain(".spec.initContainers", command);
        Assert.DoesNotContain(".spec.volumes", command);
        Assert.DoesNotContain(".status", command);
        Assert.DoesNotContain(".env", command);
        Assert.DoesNotContain("image", command);

        IReadOnlyList<K8sPodContainerSpec> specs = K8sParser.ParsePodResourceSpecs(projected);
        Assert.Equal(2, specs.Count);
        K8sPodResourceUsage row = Assert.Single(ResourceUsageParser.Join(projected, [new K8sPodUsage("team-a", "web-0", 0.3, 200d * 1024 * 1024)]));
        Assert.Equal(0.15, row.CpuRequest.GetValueOrDefault(), 10);
        Assert.Equal(0.6, row.CpuLimit.GetValueOrDefault(), 10);
        Assert.Equal(192d * 1024 * 1024, row.MemoryRequest);
        Assert.False(row.Unknown);
    }

    [Fact]
    public void CertificateBuilders_AreReadOnlyAndRepresentMissingTools()
    {
        string kubeadm = Kubectl.KubeadmCertificateExpirations();
        Assert.Contains("kubeadm certs check-expiration -o json 2>&1", kubeadm);
        Assert.Contains("kubeadm certs check-expiration 2>&1", kubeadm);
        Assert.Contains("kubeadm is not installed", kubeadm);
        Assert.DoesNotContain("\r", kubeadm);
        Assert.Contains("sudo -n", Kubectl.ControlPlaneCertificates(PrivilegeEscalationMode.SudoNoPass));

        string k3s = Kubectl.K3sCertificateExpirations();
        Assert.Contains("openssl x509", k3s);
        Assert.Contains("-noout -enddate", k3s);
        Assert.Contains("'/var/lib/rancher/k3s/server/tls/'", k3s);
        Assert.Contains("openssl is not installed", k3s);
        Assert.DoesNotContain("\r", k3s);
        Assert.DoesNotContain("renew", k3s.ToLowerInvariant());
    }

    [Fact]
    public void KubeadmCertificates_ParseExpiryResidualAndUrgencyThresholds()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        const string output = """
            Warning: certificate check follows
            CERTIFICATE                     EXPIRES                  RESIDUAL TIME   CERTIFICATE AUTHORITY   EXTERNALLY MANAGED
            admin.conf                      Dec 31, 2025 23:59 UTC   expired         ca                      no
            apiserver                       Jan 31, 2026 00:00 UTC   30d            ca                      no
            controller-manager.conf         Apr 01, 2026 00:00 UTC   90d            ca                      no
            front-proxy-client              Apr 02, 2026 00:00 UTC   91d            ca                      no
            scheduler.conf                  Jan 32, 2026 00:00 UTC   unknown        ca                      no
            Error: trailing diagnostic
            """;
        IReadOnlyList<K8sCertificateExpiration> rows = CertificateExpirationParser.ParseProbe(output, "kubeadm", now).Certificates;
        Assert.Equal(5, rows.Count);
        Assert.Equal(CertificateUrgency.Expired, rows.Single(r => r.Name == "admin.conf").Urgency);
        Assert.Equal(TimeSpan.FromMinutes(-1), rows.Single(r => r.Name == "admin.conf").Remaining);
        Assert.Equal("expired", rows.Single(r => r.Name == "admin.conf").ResidualText);
        Assert.Equal(CertificateUrgency.Critical, rows.Single(r => r.Name == "apiserver").Urgency);
        Assert.Equal(TimeSpan.FromDays(30), rows.Single(r => r.Name == "apiserver").Remaining);
        Assert.Equal(CertificateUrgency.Warning, rows.Single(r => r.Name == "controller-manager.conf").Urgency);
        Assert.Equal(TimeSpan.FromDays(90), rows.Single(r => r.Name == "controller-manager.conf").Remaining);
        Assert.Equal(CertificateUrgency.Healthy, rows.Single(r => r.Name == "front-proxy-client").Urgency);
        Assert.Equal(CertificateUrgency.Unknown, rows.Single(r => r.Name == "scheduler.conf").Urgency);
        Assert.Null(rows.Single(r => r.Name == "scheduler.conf").Expires);
    }

    [Fact]
    public void KubeadmCertificates_JsonParsesResidualExternalMissingAndAuthorities()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        const string output = """
            Warning: {} before the kubeadm JSON
            {"certificates": [
              {"name":"admin.conf","expirationDate":"2025-12-31T23:59:00Z","residualTime":-60,"externallyManaged":false,"caName":"ca","missing":false},
              {"name":"external","expirationDate":"2026-04-02T00:00:00Z","residualTime":7862400,"externallyManaged":true,"caName":"external-ca","missing":false},
              {"name":"missing","expirationDate":"0001-01-01T00:00:00Z","residualTime":0,"externallyManaged":false,"missing":true}
            ], "certificateAuthorities": [
              {"name":"ca","expirationDate":"2026-05-01T00:00:00Z","residualTime":10368000,"externallyManaged":false,"missing":false}
            ]}
            trailing diagnostic
            """;
        K8sCertificateProbe probe = CertificateExpirationParser.ParseProbe(output, "kubeadm", now);
        Assert.True(probe.Available);
        Assert.Equal(4, probe.Certificates.Count);
        K8sCertificateExpiration admin = probe.Certificates.Single(c => c.Name == "admin.conf");
        Assert.Equal(TimeSpan.FromMinutes(-1), admin.Remaining);
        Assert.Equal(-60, admin.ResidualTimeSeconds);
        Assert.Equal(CertificateUrgency.Expired, admin.Urgency);
        Assert.Equal("ca", admin.CaName);
        K8sCertificateExpiration external = probe.Certificates.Single(c => c.Name == "external");
        Assert.True(external.ExternallyManaged);
        Assert.Equal(TimeSpan.FromDays(91), external.Remaining);
        Assert.Equal(CertificateUrgency.Healthy, external.Urgency);
        K8sCertificateExpiration missing = probe.Certificates.Single(c => c.Name == "missing");
        Assert.True(missing.Missing);
        Assert.Null(missing.Expires);
        Assert.Null(missing.Remaining);
        Assert.Equal(CertificateUrgency.Unknown, missing.Urgency);
        Assert.Equal(CertificateUrgency.Healthy, probe.Certificates.Single(c => c.Name == "ca").Urgency);
    }

    [Fact]
    public void CertificateProbe_ParsesOpenSslAndMissingExecutables()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        const string output = """
            Warning: OpenSSL probe follows
            server-crt	notAfter=Apr 02 00:00:00 2026 GMT
            etcd/server-ca.crt	notAfter=Dec 31 23:59:59 2025 GMT
            trailing diagnostic
            """;
        K8sCertificateProbe probe = CertificateExpirationParser.ParseProbe(output, "openssl", now);
        Assert.True(probe.Available);
        Assert.Equal(2, probe.Certificates.Count);
        Assert.Equal(CertificateUrgency.Healthy, probe.Certificates.Single(c => c.Name == "server-crt").Urgency);
        Assert.Equal(CertificateUrgency.Expired, probe.Certificates.Single(c => c.Name == "etcd/server-ca.crt").Urgency);

        K8sCertificateProbe missingKubeadm = CertificateExpirationParser.ParseProbe("kubeadm is not installed on this host", "kubeadm", now);
        Assert.False(missingKubeadm.Available);
        Assert.Empty(missingKubeadm.Certificates);
        K8sCertificateProbe missingOpenSsl = CertificateExpirationParser.ParseProbe("bash: openssl: command not found", "openssl", now);
        Assert.False(missingOpenSsl.Available);
        Assert.Empty(missingOpenSsl.Certificates);
        Assert.Empty(CertificateExpirationParser.ParseProbe("not a certificate table").Certificates);
        Assert.Null(CertificateExpirationParser.ParseProbe("", "kubeadm", now).Available);
    }

    [Fact]
    public void GitOpsBuilders_ProjectOnlySafeStatusFields()
    {
        string kustomizations = Kubectl.Kustomizations();
        string helmReleases = Kubectl.FluxHelmReleases("team-a");
        string applications = Kubectl.ArgoCDApplications();
        Assert.Contains("K get kustomizations.kustomize.toolkit.fluxcd.io -A -o jsonpath=", kustomizations);
        Assert.Contains("helmreleases.helm.toolkit.fluxcd.io -n 'team-a'", helmReleases);
        Assert.Contains("applications.argoproj.io -A -o jsonpath=", applications);
        Assert.Contains("applications.argoproj.io -n 'team-a'", Kubectl.Applications("team-a"));
        Assert.Contains("--request-timeout=15s", kustomizations);
        Assert.Contains("--request-timeout=15s", helmReleases);
        Assert.Contains("--request-timeout=15s", applications);
        Assert.DoesNotContain("-o json ", kustomizations + helmReleases + applications);
        Assert.DoesNotContain(".spec.values", kustomizations + helmReleases);
        Assert.DoesNotContain(".spec.postBuild", kustomizations);
        Assert.DoesNotContain(".spec.patches", kustomizations);
        Assert.DoesNotContain(".spec.source", applications);
        Assert.DoesNotContain(".spec.parameters", applications);
        Assert.DoesNotContain(".spec.helm", applications);
        Assert.Throws<ArgumentException>(() => Kubectl.Kustomizations("bad namespace"));
        Assert.DoesNotContain("delete", applications.ToLowerInvariant());
        Assert.DoesNotContain("\r", kustomizations);
    }

    [Fact]
    public void FluxKustomizations_ParseReadySuspensionGenerationRevisionAndMessage()
    {
        IReadOnlyList<FluxKustomization> rows = K8sParser.ParseKustomizations(KustomizationsFixture);
        Assert.Equal(3, rows.Count);
        FluxKustomization apps = rows.Single(r => r.Name == "apps");
        Assert.Equal("team-a", apps.Namespace);
        Assert.True(apps.Ready);
        Assert.True(apps.Suspended);
        Assert.Equal(5, apps.ObservedGeneration);
        Assert.Equal("main@sha1:abc123", apps.Revision);
        Assert.Equal("applied revision", apps.Message);

        FluxKustomization infra = rows.Single(r => r.Name == "infra");
        Assert.Equal("flux-system", infra.Namespace);
        Assert.False(infra.Ready);
        Assert.Equal(4, infra.ObservedGeneration);
        Assert.Equal("failed to reconcile", infra.Message);

        FluxKustomization pending = rows.Single(r => r.Name == "pending");
        Assert.Null(pending.Ready);
        Assert.Null(pending.ObservedGeneration);
        Assert.False(pending.Suspended);
    }

    [Fact]
    public void FluxHelmReleases_ParseConditionsAndAppliedRevision()
    {
        IReadOnlyList<FluxHelmRelease> rows = K8sParser.ParseHelmReleases(HelmReleasesFixture);
        Assert.Equal(2, rows.Count);
        FluxHelmRelease web = rows.Single(r => r.Name == "web");
        Assert.True(web.Ready);
        Assert.False(web.Suspended);
        Assert.Equal(8, web.ObservedGeneration);
        Assert.Equal("5.1.2", web.Revision);
        Assert.Equal("release reconciled", web.Message);

        FluxHelmRelease database = rows.Single(r => r.Name == "database");
        Assert.False(database.Ready);
        Assert.True(database.Suspended);
        Assert.Equal("upgrade failed", database.Message);
    }

    [Fact]
    public void ArgoApplications_ParseSyncHealthDriftGenerationRevisionAndMessage()
    {
        IReadOnlyList<ArgoApplication> rows = K8sParser.ParseApplications(ApplicationsFixture);
        Assert.Equal(3, rows.Count);
        ArgoApplication healthy = rows.Single(r => r.Name == "healthy");
        Assert.Equal("argocd", healthy.Namespace);
        Assert.True(healthy.Ready);
        Assert.Equal("Synced", healthy.Sync);
        Assert.Equal("Healthy", healthy.Health);
        Assert.False(healthy.Drifted);
        Assert.Equal(9, healthy.ObservedGeneration);
        Assert.Equal("sha1", healthy.Revision);
        Assert.Equal("sync succeeded", healthy.Message);

        ArgoApplication drifted = rows.Single(r => r.Name == "drifted");
        Assert.Equal("team-a", drifted.Namespace);
        Assert.False(drifted.Ready);
        Assert.Equal("OutOfSync", drifted.Sync);
        Assert.Equal("Degraded", drifted.Health);
        Assert.True(drifted.Drifted);
        Assert.Equal(4, drifted.ObservedGeneration);
        Assert.Equal("sha2", drifted.Revision);
        Assert.Equal("sync failed", drifted.Message);

        ArgoApplication pending = rows.Single(r => r.Name == "pending");
        Assert.Null(pending.Ready);
        Assert.True(pending.Suspended);
        Assert.True(pending.Drifted);
        Assert.Null(pending.ObservedGeneration);
        Assert.Equal("sha3", pending.Revision);
        Assert.Equal("syncing", pending.Message);
    }

    [Fact]
    public void GitOpsParsers_TolerateMissingCrdsAndMalformedOutput()
    {
        const string missing = "Error from server (NotFound): the server could not find the requested resource";
        Assert.Empty(K8sParser.ParseKustomizations(missing));
        Assert.Empty(K8sParser.ParseHelmReleases(missing));
        Assert.Empty(K8sParser.ParseApplications(missing));
        Assert.Empty(K8sParser.ParseKustomizations(null));
        Assert.Empty(K8sParser.ParseHelmReleases("warning {broken json"));
        Assert.Empty(K8sParser.ParseApplications("[] trailing diagnostic"));
        Assert.Empty(K8sParser.ParseApplications("{\"items\": ["));
        const string fullCr = """{"items":[{"metadata":{"name":"web","namespace":"team-a"},"spec":{"values":{"password":"not-projected"}},"status":{"conditions":[]}}]}""";
        Assert.Empty(K8sParser.ParseKustomizations(fullCr));
        Assert.Empty(K8sParser.ParseHelmReleases(fullCr));
        Assert.Empty(K8sParser.ParseApplications(fullCr));
    }
}
