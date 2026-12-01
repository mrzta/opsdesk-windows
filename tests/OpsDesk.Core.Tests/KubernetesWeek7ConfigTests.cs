using System.Text.Json;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class KubernetesWeek7ConfigTests
{
    private const string FakeConfigMapValue = "fake-configmap-value-week7";
    private const string FakeSecretPassword = "fake-secret-password-week7";
    private const string FakeSecretToken = "fake-secret-token-week7";
    private const string FakeSecretPasswordBase64 = "ZmFrZS1zZWNyZXQtcGFzc3dvcmQtd2Vlazc=";

    private const string ConfigMapTableFixture = """
        warning: metadata only
        NAMESPACE	NAME	KEYS	CREATIONTIMESTAMP
        team-b	settings	endpoint feature	2026-05-02T11:00:00Z
        team-a	app-config	binary.settings endpoint endpoint	2026-05-01T10:00:00Z
        team-a	missing-columns	endpoint
        bad/name	ignored	endpoint	2026-05-01T10:00:00Z
        team-a	too-many	endpoint	2026-05-01T10:00:00Z	extra
        """;

    private const string ConfigMapJsonFixture = """
        warning: json metadata fallback
        {"items": [{"metadata": {"name": "app-config", "namespace": "team-a", "creationTimestamp": "2026-05-01T10:00:00Z"},
          "data": {"endpoint": "https://api.example.com", "feature": "fake-configmap-value-week7"},
          "binaryData": {"client.p12": "ZmFrZS1iaW5hcnktY29uZmlnLXdlZWs3"}}]}
        diagnostic after json
        """;

    private const string SecretTableFixture = """
        warning: secret metadata only
        NAMESPACE	NAME	TYPE	KEYS	CREATIONTIMESTAMP
        team-b	registry	dockerconfigjson	.dockerconfigjson	2026-05-02T11:00:00Z
        team-a	api-tls	kubernetes.io/tls	tls.crt tls.key	2026-05-01T10:00:00Z
        team-a	empty	Opaque		2026-05-01T10:00:00Z
        team-a	malformed	Opaque	tls.key
        """;

    private const string SecretJsonFixture = """
        warning: fixture includes fake payloads that must never be modeled
        {"items": [{"metadata": {"name": "api-tls", "namespace": "team-a", "creationTimestamp": "2026-05-01T10:00:00Z"},
          "type": "kubernetes.io/tls",
          "data": {"tls.crt": "ZmFrZS1jZXJ0aWZpY2F0ZS13ZWVrNw==", "tls.key": "ZmFrZS1rZXktd2Vlazc="},
          "stringData": {"password": "fake-secret-password-week7", "api-token": "fake-secret-token-week7", "endpoint": "https://api.example.com"}}]}
        diagnostic after json
        """;

    private const string RolesFixture = """
        warning: rbac json follows
        {"items": [
          {"metadata": {"name": "writer", "namespace": "team-a", "creationTimestamp": "2026-05-02T11:00:00Z"},
           "rules": [{"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["create", "update"]}]},
          {"metadata": {"name": "reader", "namespace": "team-a", "creationTimestamp": "2026-05-01T10:00:00Z"},
           "rules": [
             {"apiGroups": [""], "resources": ["pods", "configmaps"], "resourceNames": ["web-0"], "verbs": ["get", "list"]},
             "malformed-rule"
           ]},
          {"metadata": {"name": "missing-namespace"}, "rules": []}
        ]}
        trailing diagnostic
        """;

    private const string ClusterRolesFixture = """
        {"items": [{"metadata": {"name": "cluster-reader", "namespace": "ignored", "creationTimestamp": "2026-05-01T10:00:00Z"},
          "rules": [
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": [], "resourceNames": [], "verbs": ["get"], "nonResourceURLs": ["/healthz", "/livez"]}
          ]}]}
        """;

    private const string RoleBindingsFixture = """
        {"items": [{"metadata": {"name": "readers", "namespace": "team-a", "creationTimestamp": "2026-05-01T10:00:00Z"},
          "subjects": [
            {"kind": "ServiceAccount", "name": "reader", "namespace": "team-a", "apiGroup": ""},
            {"kind": "User", "name": "alice@example.com", "apiGroup": "rbac.authorization.k8s.io"},
            {"kind": "Group", "name": "system:authenticated", "apiGroup": "rbac.authorization.k8s.io"},
            {"kind": "User", "apiGroup": "rbac.authorization.k8s.io"}
          ],
          "roleRef": {"kind": "Role", "name": "reader", "apiGroup": ""}},
          {"metadata": {"name": "broken", "namespace": "team-a"}, "subjects": "not-an-array"}
        ]}
        """;

    private const string ClusterRoleBindingsFixture = """
        warning: cluster binding
        {"items": [{"metadata": {"name": "cluster-admins", "creationTimestamp": "2026-05-01T10:00:00Z"},
          "subjects": [{"kind": "Group", "name": "system:masters", "apiGroup": "rbac.authorization.k8s.io"}],
          "roleRef": {"kind": "ClusterRole", "name": "cluster-admin", "apiGroup": "rbac.authorization.k8s.io"}}]}
        """;

    [Fact]
    public void ConfigMapInventory_IsSeparateFromQuietPayloadViewer()
    {
        string inventory = Kubectl.ConfigMaps("team-a");
        string viewer = Kubectl.ConfigMapDataQuiet("team-a", "app-config");

        Assert.Contains("K get configmaps -n 'team-a' --request-timeout=15s -o go-template=", inventory);
        Assert.DoesNotContain("-o json", inventory);
        Assert.Contains(".metadata.namespace", inventory);
        Assert.Contains(".metadata.name", inventory);
        Assert.Contains(".data", inventory);
        Assert.Contains(".binaryData", inventory);
        Assert.Contains("K get configmap -n 'team-a' 'app-config' --request-timeout=15s -o json", viewer);
        Assert.DoesNotContain(FakeConfigMapValue, inventory + viewer);
        Assert.DoesNotContain("\r", inventory);
        Assert.DoesNotContain("\r", viewer);
    }

    [Fact]
    public void ConfigMapParser_ReadsNoisyMetadataAndNeverModelsValues()
    {
        IReadOnlyList<K8sConfigMap> maps = K8sParser.ParseConfigMaps(ConfigMapTableFixture);
        Assert.Equal(2, maps.Count);
        Assert.Equal("team-a", maps[0].Namespace);
        Assert.Equal("app-config", maps[0].Name);
        Assert.Equal(["binary.settings", "endpoint"], maps[0].Keys);
        Assert.Equal(Time(2026, 5, 1, 10), maps[0].CreationTime);
        Assert.Equal("team-b", maps[1].Namespace);

        K8sConfigMap fromJson = Assert.Single(K8sParser.ParseConfigMaps(ConfigMapJsonFixture));
        Assert.Equal(["client.p12", "endpoint", "feature"], fromJson.Keys);
        string modelJson = JsonSerializer.Serialize(fromJson);
        Assert.DoesNotContain(FakeConfigMapValue, modelJson);
        Assert.DoesNotContain("https://api.example.com", modelJson);
        Assert.DoesNotContain("ZmFrZS1iaW5hcnktY29uZmlnLXdlZWs3", modelJson);
    }

    [Fact]
    public void SecretInventory_EmitsOnlyMetadataAndKeyNames()
    {
        string inventory = Kubectl.SecretsMetadata("all");
        string alias = Kubectl.Secrets("team-a");
        string viewer = Kubectl.SecretPayloadInspectQuiet("team-a", "api-tls");

        Assert.Contains("K get secrets -A --request-timeout=15s -o go-template=", inventory);
        Assert.Contains("K get secrets -n 'team-a' --request-timeout=15s -o go-template=", alias);
        Assert.DoesNotContain("-o json", inventory);
        Assert.Contains(".metadata.namespace", inventory);
        Assert.Contains(".metadata.name", inventory);
        Assert.Contains(".type", inventory);
        Assert.Contains(".metadata.creationTimestamp", inventory);
        Assert.Contains(".data", inventory);
        Assert.Contains(".stringData", inventory);
        Assert.DoesNotContain("{{$_}}", inventory);
        Assert.DoesNotContain("{{$v}}", inventory);
        Assert.Contains("K get secret -n 'team-a' 'api-tls' --request-timeout=15s -o json", viewer);
        Assert.DoesNotContain(FakeSecretPassword, inventory + alias + viewer);
        Assert.DoesNotContain(FakeSecretToken, inventory + alias + viewer);
        Assert.DoesNotContain(FakeSecretPasswordBase64, inventory + alias + viewer);
    }

    [Fact]
    public void SecretParser_AcceptsOnlyProjectedMetadataWithoutPayloadValues()
    {
        IReadOnlyList<K8sSecretMetadata> secrets = K8sParser.ParseSecrets(SecretTableFixture);
        Assert.Equal(3, secrets.Count);
        Assert.Equal("api-tls", secrets[0].Name);
        Assert.Equal("kubernetes.io/tls", secrets[0].Type);
        Assert.Equal(["tls.crt", "tls.key"], secrets[0].Keys);
        Assert.Equal(Time(2026, 5, 1, 10), secrets[0].CreationTime);
        Assert.Empty(secrets[1].Keys);
        Assert.Equal([".dockerconfigjson"], secrets[2].Keys);
        Assert.Equal(JsonSerializer.Serialize(secrets), JsonSerializer.Serialize(K8sParser.ParseSecretMetadata(SecretTableFixture)));

        IReadOnlyList<K8sSecretMetadata> rejected = K8sParser.ParseSecrets(SecretJsonFixture);
        Assert.Empty(rejected);
        Assert.Empty(K8sParser.ParseSecretMetadata(SecretJsonFixture));
        string rejectedJson = JsonSerializer.Serialize(rejected);
        Assert.Equal("[]", rejectedJson);
        Assert.DoesNotContain(FakeSecretPassword, rejectedJson);
        Assert.DoesNotContain(FakeSecretToken, rejectedJson);
        Assert.DoesNotContain(FakeSecretPasswordBase64, rejectedJson);
        Assert.DoesNotContain("https://api.example.com", rejectedJson);
        Assert.DoesNotContain("ZmFrZS1jZXJ0aWZpY2F0ZS13ZWVrNw==", rejectedJson);
        Assert.DoesNotContain("ZmFrZS1rZXktd2Vlazc=", rejectedJson);

        string modelJson = JsonSerializer.Serialize(secrets);
        Assert.DoesNotContain(FakeSecretPassword, modelJson);
        Assert.DoesNotContain(FakeSecretToken, modelJson);
        Assert.DoesNotContain(FakeSecretPasswordBase64, modelJson);
        Assert.DoesNotContain("https://api.example.com", modelJson);
        Assert.DoesNotContain("ZmFrZS1jZXJ0aWZpY2F0ZS13ZWVrNw==", modelJson);
        Assert.DoesNotContain("ZmFrZS1rZXktd2Vlazc=", modelJson);
    }

    [Fact]
    public void NamespaceScope_IsCorrectForNamespacedAndClusterResources()
    {
        Assert.Contains("get configmaps -A", Kubectl.ConfigMaps("all"));
        Assert.Contains("get secrets -A", Kubectl.SecretsMetadata("all"));
        Assert.Contains("get roles -A", Kubectl.Roles("all"));
        Assert.Contains("get rolebindings -A", Kubectl.RoleBindings("all"));
        Assert.Contains("get configmaps -n 'team-a'", Kubectl.ConfigMaps("team-a"));
        Assert.Contains("get secrets -n 'team-a'", Kubectl.SecretsMetadata("team-a"));
        Assert.Contains("get roles -n 'team-a'", Kubectl.Roles("team-a"));
        Assert.Contains("get rolebindings -n 'team-a'", Kubectl.RoleBindings("team-a"));

        Assert.Contains("get clusterroles --request-timeout=15s -o json", Kubectl.ClusterRoles());
        Assert.Contains("get clusterrolebindings --request-timeout=15s -o json", Kubectl.ClusterRoleBindings());
        Assert.DoesNotContain("-n ", ActionArguments(Kubectl.ClusterRoles(), "clusterroles"));
        Assert.DoesNotContain("-n ", ActionArguments(Kubectl.ClusterRoleBindings(), "clusterrolebindings"));
        Assert.DoesNotContain("-A", ActionArguments(Kubectl.ClusterRoles(), "clusterroles"));
        Assert.DoesNotContain("-A", ActionArguments(Kubectl.ClusterRoleBindings(), "clusterrolebindings"));

        Assert.Throws<ArgumentException>(() => Kubectl.ConfigMapDataQuiet("all", "app-config"));
        Assert.Throws<ArgumentException>(() => Kubectl.SecretPayloadInspectQuiet("all", "api-tls"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("-bad")]
    [InlineData("bad/name")]
    [InlineData("bad name")]
    [InlineData("bad;id")]
    [InlineData("bad\nname")]
    public void InventoryBuilders_RejectInvalidNamespaces(string ns)
    {
        Assert.Throws<ArgumentException>(() => Kubectl.ConfigMaps(ns));
        Assert.Throws<ArgumentException>(() => Kubectl.SecretsMetadata(ns));
        Assert.Throws<ArgumentException>(() => Kubectl.Roles(ns));
        Assert.Throws<ArgumentException>(() => Kubectl.RoleBindings(ns));
    }

    [Theory]
    [InlineData("")]
    [InlineData("-name")]
    [InlineData("bad/name")]
    [InlineData("bad name")]
    [InlineData("bad;id")]
    [InlineData("bad'name")]
    [InlineData("bad\nname")]
    public void PayloadBuilders_RejectInvalidResourceNames(string name)
    {
        Assert.Throws<ArgumentException>(() => Kubectl.ConfigMapDataQuiet("team-a", name));
        Assert.Throws<ArgumentException>(() => Kubectl.SecretPayloadInspectQuiet("team-a", name));
    }

    [Fact]
    public void RbacParsers_ReadRulesSubjectsRoleRefsAndCreationTimes()
    {
        IReadOnlyList<K8sRole> roles = K8sParser.ParseRoles(RolesFixture);
        Assert.Equal(2, roles.Count);
        K8sRole role = Assert.Single(roles, r => r.Name == "reader");
        Assert.Equal("reader", role.Name);
        Assert.Equal("team-a", role.Namespace);
        Assert.Equal(Time(2026, 5, 1, 10), role.CreationTime);
        K8sPolicyRule rule = Assert.Single(role.Rules);
        Assert.Equal([""], rule.ApiGroups);
        Assert.Equal(["pods", "configmaps"], rule.Resources);
        Assert.Equal(["web-0"], rule.ResourceNames);
        Assert.Equal(["get", "list"], rule.Verbs);
        Assert.Empty(rule.NonResourceUrls);

        K8sClusterRole clusterRole = Assert.Single(K8sParser.ParseClusterRoles(ClusterRolesFixture));
        Assert.Equal("cluster-reader", clusterRole.Name);
        Assert.Equal(Time(2026, 5, 1, 10), clusterRole.CreationTime);
        Assert.Equal(2, clusterRole.Rules.Count);
        Assert.Equal(["/healthz", "/livez"], clusterRole.Rules[1].NonResourceUrls);
        Assert.DoesNotContain("ignored", JsonSerializer.Serialize(clusterRole));

        IReadOnlyList<K8sRoleBinding> bindings = K8sParser.ParseRoleBindings(RoleBindingsFixture);
        Assert.Equal(2, bindings.Count);
        K8sRoleBinding binding = bindings.Single(b => b.Name == "readers");
        Assert.Equal("team-a", binding.Namespace);
        Assert.Equal(Time(2026, 5, 1, 10), binding.CreationTime);
        Assert.Equal(3, binding.Subjects.Count);
        Assert.Equal("alice@example.com", binding.Subjects[1].Name);
        Assert.Equal("system:authenticated", binding.Subjects[2].Name);
        K8sRoleRef roleRef = Assert.IsType<K8sRoleRef>(binding.RoleRef);
        Assert.Equal("Role", roleRef.Kind);
        Assert.Equal("reader", roleRef.Name);
        Assert.Equal("", roleRef.ApiGroup);
        Assert.Null(bindings.Single(b => b.Name == "broken").RoleRef);

        K8sClusterRoleBinding clusterBinding = Assert.Single(K8sParser.ParseClusterRoleBindings(ClusterRoleBindingsFixture));
        Assert.Equal("cluster-admins", clusterBinding.Name);
        Assert.Equal(Time(2026, 5, 1, 10), clusterBinding.CreationTime);
        K8sRbacSubject subject = Assert.Single(clusterBinding.Subjects);
        Assert.Equal("Group", subject.Kind);
        Assert.Equal("system:masters", subject.Name);
        K8sRoleRef clusterRoleRef = Assert.IsType<K8sRoleRef>(clusterBinding.RoleRef);
        Assert.Equal("ClusterRole", clusterRoleRef.Kind);
        Assert.Equal("cluster-admin", clusterRoleRef.Name);
        Assert.Equal("rbac.authorization.k8s.io", clusterRoleRef.ApiGroup);
    }

    [Fact]
    public void Parsers_TolerateMalformedAndNoisyOutput()
    {
        string?[] malformed =
        [
            null,
            "",
            "warning: no json here",
            "{",
            "{\"items\": [",
            "{\"items\": {}}",
            "not json at all {{{"
        ];

        foreach (string? input in malformed)
        {
            Assert.Empty(K8sParser.ParseConfigMaps(input));
            Assert.Empty(K8sParser.ParseSecrets(input));
            Assert.Empty(K8sParser.ParseRoles(input));
            Assert.Empty(K8sParser.ParseClusterRoles(input));
            Assert.Empty(K8sParser.ParseRoleBindings(input));
            Assert.Empty(K8sParser.ParseClusterRoleBindings(input));
        }
    }

    [Fact]
    public void GetBuilders_UseBoundedRequestTimeout()
    {
        string[] commands =
        [
            Kubectl.ConfigMaps("team-a"),
            Kubectl.SecretsMetadata("team-a"),
            Kubectl.Secrets("team-a"),
            Kubectl.ConfigMapDataQuiet("team-a", "app-config"),
            Kubectl.SecretPayloadInspectQuiet("team-a", "api-tls"),
            Kubectl.Roles("team-a"),
            Kubectl.ClusterRoles(),
            Kubectl.RoleBindings("team-a"),
            Kubectl.ClusterRoleBindings()
        ];
        Assert.All(commands, command => Assert.Contains("--request-timeout=15s", command));
    }

    [Fact]
    public void Builders_ReuseElevationPreambles()
    {
        Assert.StartsWith(Kubectl.Ktl(PrivilegeEscalationMode.SudoNoPass), Kubectl.ConfigMaps("team-a", PrivilegeEscalationMode.SudoNoPass));
        Assert.StartsWith(Kubectl.Ktl(PrivilegeEscalationMode.Doas), Kubectl.SecretsMetadata("team-a", PrivilegeEscalationMode.Doas));
        Assert.StartsWith(Kubectl.Ktl(PrivilegeEscalationMode.SudoPrompt), Kubectl.Roles("team-a", PrivilegeEscalationMode.SudoPrompt));
        Assert.StartsWith(Kubectl.Ktl(PrivilegeEscalationMode.SudoNoPass), Kubectl.ClusterRoleBindings(PrivilegeEscalationMode.SudoNoPass));
    }

    private static string ActionArguments(string command, string resource)
    {
        string marker = "K get " + resource;
        int start = command.IndexOf(marker, StringComparison.Ordinal) + marker.Length;
        int end = command.IndexOf(" 2>&1", start, StringComparison.Ordinal);
        return command[start..end];
    }

    private static DateTimeOffset? Time(int year, int month, int day, int hour) =>
        new DateTimeOffset(year, month, day, hour, 0, 0, TimeSpan.Zero);
}
