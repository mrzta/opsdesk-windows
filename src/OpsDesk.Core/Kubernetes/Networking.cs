using System.Globalization;
using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sServicePort(string Name, int Port, string TargetPort, string Protocol, int NodePort);

public sealed record K8sService(
    string Ns,
    string Name,
    string Type,
    string ClusterIp,
    IReadOnlyList<string> ExternalIps,
    IReadOnlyList<K8sServicePort> Ports,
    IReadOnlyList<string> Selectors,
    DateTimeOffset? Created);

public sealed record K8sEndpoint(string Ns, string Name, IReadOnlyList<string> Ready, IReadOnlyList<string> NotReady);

public sealed record K8sIngressPath(string Path, string BackendService, string BackendPort);

public sealed record K8sIngressHost(string Host, IReadOnlyList<K8sIngressPath> Paths);

public sealed record K8sIngressTls(string SecretName, IReadOnlyList<string> Hosts);

public sealed record K8sIngress(
    string Ns,
    string Name,
    string Class,
    IReadOnlyList<K8sIngressHost> Hosts,
    IReadOnlyList<K8sIngressTls> Tls,
    DateTimeOffset? Created);

public sealed record K8sGatewayListener(string Name, string Hostname, int Port, string Protocol, int Routes);

public sealed record K8sGateway(
    string Ns,
    string Name,
    string Class,
    IReadOnlyList<string> Addresses,
    IReadOnlyList<K8sGatewayListener> Listeners,
    bool Ready,
    DateTimeOffset? Created);

public sealed record K8sGatewayClass(string Name, string Controller, string Description);

public sealed record K8sHttpRouteBackend(string Name, string Namespace, int Port, int Weight);

public sealed record K8sHttpRouteRule(string Path, IReadOnlyList<K8sHttpRouteBackend> Backends);

public sealed record K8sHttpRoute(
    string Ns,
    string Name,
    IReadOnlyList<string> Hostnames,
    IReadOnlyList<string> ParentRefs,
    IReadOnlyList<K8sHttpRouteRule> Rules,
    bool Ready,
    DateTimeOffset? Created);

public sealed record K8sGatewayRoute(
    string Kind,
    string Ns,
    string Name,
    IReadOnlyList<string> ParentRefs,
    IReadOnlyList<string> Hostnames,
    IReadOnlyList<string> Rules,
    bool Ready,
    DateTimeOffset? Created);

public sealed record K8sCertificateCondition(
    string Type,
    string Status,
    string Reason,
    string Message,
    DateTimeOffset? LastTransition);

public sealed record K8sCertificate(
    string Ns,
    string Name,
    bool Ready,
    string Issuer,
    string SecretName,
    DateTimeOffset? NotBefore,
    DateTimeOffset? NotAfter,
    DateTimeOffset? RenewalTime,
    IReadOnlyList<K8sCertificateCondition> Conditions,
    DateTimeOffset? Created);

public sealed record K8sCertificateRequest(
    string Ns,
    string Name,
    bool Ready,
    string Issuer,
    bool Issued,
    IReadOnlyList<K8sCertificateCondition> Conditions,
    DateTimeOffset? Created);

public sealed record K8sAcmeChallenge(
    string Ns,
    string Name,
    bool Ready,
    string DnsName,
    string Solver,
    string Issuer,
    string State,
    bool Presented,
    bool Processing,
    DateTimeOffset? Created);

public sealed record K8sNetworkingCore(
    IReadOnlyList<K8sService> Services,
    IReadOnlyList<K8sEndpoint> Endpoints,
    IReadOnlyList<K8sIngress> Ingresses);

public sealed record K8sGatewayApi(
    IReadOnlyList<K8sGateway> Gateways,
    IReadOnlyList<K8sHttpRoute> HttpRoutes);

public sealed record K8sCertManager(
    IReadOnlyList<K8sCertificate> Certificates,
    IReadOnlyList<K8sCertificateRequest> Requests,
    IReadOnlyList<K8sAcmeChallenge> Challenges);

public static partial class Kubectl
{
    private static string GetNamespacedJson(string resource, string ns, PrivilegeEscalationMode elevation)
    {
        string n = ValidateNamespace(ns);
        string scope = n == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(n);
        return Ktl(elevation) + $"K get {resource} {scope} -o json --request-timeout=15s 2>&1";
    }

    private static string GetNamespacedColumns(string resource, string ns, string columns, PrivilegeEscalationMode elevation)
    {
        string n = ValidateNamespace(ns);
        string scope = n == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(n);
        return Ktl(elevation) + $"K get {resource} {scope} --no-headers -o custom-columns={RemoteActionCommands.ShellQuote(columns)} --request-timeout=15s 2>&1";
    }

    public static string Services(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("services", ns, elevation);

    public static string Endpoints(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("endpoints", ns, elevation);

    public static string Ingresses(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("ingresses", ns, elevation);

    public static string Gateways(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("gateways.gateway.networking.k8s.io", ns, elevation);

    public static string GatewayClasses(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get gatewayclasses.gateway.networking.k8s.io -o json --request-timeout=15s 2>&1";

    public static string HttpRoutes(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("httproutes.gateway.networking.k8s.io", ns, elevation);

    // cert-manager specs can contain literal keystore passwords. Only projected, non-secret columns cross SSH.
    public static string Certificates(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedColumns("certificates.cert-manager.io", ns,
            "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,ISSUER:.spec.issuerRef.name,KIND:.spec.issuerRef.kind,SECRET:.spec.secretName,NOT-BEFORE:.status.notBefore,NOT-AFTER:.status.notAfter,RENEWAL:.status.renewalTime,CREATED:.metadata.creationTimestamp",
            elevation);

    public static string CertificateRequests(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedColumns("certificaterequests.cert-manager.io", ns,
            "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,ISSUER:.spec.issuerRef.name,KIND:.spec.issuerRef.kind,CREATED:.metadata.creationTimestamp",
            elevation);

    public static string AcmeChallenges(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedColumns("challenges.acme.cert-manager.io", ns,
            "NS:.metadata.namespace,NAME:.metadata.name,READY:.status.conditions[?(@.type==\"Ready\")].status,DNS:.spec.dnsName,ISSUER:.spec.issuerRef.name,STATE:.status.state,PROCESSING:.status.processing,PRESENTED:.status.presented,CREATED:.metadata.creationTimestamp",
            elevation);

    public static string NetworkingCore(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("services,endpoints,ingresses", ns, elevation);

    public static string GatewayApi(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("gateways.gateway.networking.k8s.io,httproutes.gateway.networking.k8s.io", ns, elevation);

    public static string GatewayRoutes(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GetNamespacedJson("grpcroutes.gateway.networking.k8s.io,tlsroutes.gateway.networking.k8s.io,tcproutes.gateway.networking.k8s.io,udproutes.gateway.networking.k8s.io", ns, elevation);
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sService> ParseServices(string? json)
    {
        var list = new List<K8sService>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                var ports = new List<K8sServicePort>();
                JsonElement portsJson = K8sJson.Value(spec, "ports");
                if (portsJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement p in portsJson.EnumerateArray())
                        ports.Add(new K8sServicePort(
                            K8sJson.Str(p, "name"),
                            K8sJson.Int(p, "port"),
                            K8sJson.Str(p, "targetPort"),
                            K8sJson.Str(p, "protocol") is { Length: > 0 } protocol ? protocol : "TCP",
                            K8sJson.Int(p, "nodePort")));
                }
                var external = new List<string>();
                external.AddRange(K8sJson.Strings(spec, "externalIPs"));
                JsonElement lb = K8sJson.Obj(K8sJson.Obj(e, "status"), "loadBalancer");
                JsonElement ingress = K8sJson.Value(lb, "ingress");
                if (ingress.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement a in ingress.EnumerateArray())
                    {
                        string value = K8sJson.Str(a, "ip");
                        if (value.Length == 0) value = K8sJson.Str(a, "hostname");
                        if (value.Length > 0 && !external.Contains(value, StringComparer.Ordinal)) external.Add(value);
                    }
                }
                list.Add(new K8sService(
                    K8sJson.Str(meta, "namespace"),
                    name,
                    K8sJson.Str(spec, "type") is { Length: > 0 } type ? type : "ClusterIP",
                    K8sJson.Str(spec, "clusterIP"),
                    external,
                    ports,
                    PropertyNames(K8sJson.Obj(spec, "selector")),
                    Created(meta)));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sEndpoint> ParseEndpoints(string? json)
    {
        var list = new List<K8sEndpoint>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                var ready = new List<string>();
                var notReady = new List<string>();
                JsonElement subsetsValue = K8sJson.Value(e, "subsets");
                if (subsetsValue.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement subset in subsetsValue.EnumerateArray())
                    {
                        AppendAddresses(K8sJson.Value(subset, "addresses"), ready);
                        AppendAddresses(K8sJson.Value(subset, "notReadyAddresses"), notReady);
                    }
                }
                list.Add(new K8sEndpoint(K8sJson.Str(meta, "namespace"), name, ready, notReady));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sIngress> ParseIngresses(string? json)
    {
        var list = new List<K8sIngress>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                string ingressClass = K8sJson.Str(spec, "ingressClassName");
                if (ingressClass.Length == 0)
                    ingressClass = K8sJson.Str(K8sJson.Obj(meta, "annotations"), "kubernetes.io/ingress.class");
                var hosts = new List<K8sIngressHost>();
                JsonElement rules = K8sJson.Value(spec, "rules");
                if (rules.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement rule in rules.EnumerateArray())
                        hosts.Add(new K8sIngressHost(K8sJson.Str(rule, "host"), ParseIngressPaths(K8sJson.Obj(rule, "http"))));
                }
                JsonElement defaultBackend = K8sJson.Obj(spec, "defaultBackend");
                if (defaultBackend.ValueKind == JsonValueKind.Object)
                {
                    var paths = ParseIngressPaths(defaultBackend);
                    if (paths.Count > 0) hosts.Add(new K8sIngressHost("(default)", paths));
                }
                var tls = new List<K8sIngressTls>();
                JsonElement tlsJson = K8sJson.Value(spec, "tls");
                if (tlsJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in tlsJson.EnumerateArray())
                        tls.Add(new K8sIngressTls(K8sJson.Str(item, "secretName"), K8sJson.Strings(item, "hosts")));
                }
                list.Add(new K8sIngress(K8sJson.Str(meta, "namespace"), name, ingressClass, hosts, tls, Created(meta)));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sGatewayClass> ParseGatewayClasses(string? json)
    {
        var list = new List<K8sGatewayClass>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                list.Add(new K8sGatewayClass(name, K8sJson.Str(spec, "controllerName"), K8sJson.Str(spec, "description")));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sGateway> ParseGateways(string? json)
    {
        var list = new List<K8sGateway>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                JsonElement status = K8sJson.Obj(e, "status");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                var addresses = new List<string>();
                JsonElement addressesJson = K8sJson.Value(status, "addresses");
                if (addressesJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement a in addressesJson.EnumerateArray())
                    {
                        string value = K8sJson.Str(a, "value");
                        if (value.Length > 0 && !addresses.Contains(value, StringComparer.Ordinal)) addresses.Add(value);
                    }
                }
                var listeners = new List<K8sGatewayListener>();
                JsonElement listenerJson = K8sJson.Value(spec, "listeners");
                if (listenerJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement l in listenerJson.EnumerateArray())
                    {
                        string listenerName = K8sJson.Str(l, "name");
                        int routes = 0;
                        JsonElement statuses = K8sJson.Value(status, "listeners");
                        if (statuses.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement s in statuses.EnumerateArray())
                                if (K8sJson.Str(s, "name") == listenerName) { routes = K8sJson.Int(s, "attachedRoutes"); break; }
                        }
                        listeners.Add(new K8sGatewayListener(
                            listenerName,
                            K8sJson.Str(l, "hostname"),
                            K8sJson.Int(l, "port"),
                            K8sJson.Str(l, "protocol") is { Length: > 0 } protocol ? protocol : "HTTP",
                            routes));
                    }
                }
                list.Add(new K8sGateway(
                    K8sJson.Str(meta, "namespace"),
                    name,
                    K8sJson.Str(spec, "gatewayClassName"),
                    addresses,
                    listeners,
                    ConditionStatus(K8sJson.Value(status, "conditions"), "Ready"),
                    Created(meta)));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sHttpRoute> ParseHttpRoutes(string? json)
    {
        var list = new List<K8sHttpRoute>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                JsonElement status = K8sJson.Obj(e, "status");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                var parents = new List<string>();
                JsonElement parentJson = K8sJson.Value(spec, "parentRefs");
                if (parentJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement p in parentJson.EnumerateArray())
                    {
                        string parent = K8sJson.Str(p, "name");
                        if (parent.Length > 0) parents.Add(parent);
                    }
                }
                var rules = new List<K8sHttpRouteRule>();
                JsonElement rulesJson = K8sJson.Value(spec, "rules");
                if (rulesJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement rule in rulesJson.EnumerateArray())
                    {
                        string path = "";
                        JsonElement matches = K8sJson.Value(rule, "matches");
                        if (matches.ValueKind == JsonValueKind.Array && matches.GetArrayLength() > 0)
                            path = K8sJson.Str(K8sJson.Obj(matches[0], "path"), "value");
                        var backends = new List<K8sHttpRouteBackend>();
                        JsonElement backendJson = K8sJson.Value(rule, "backendRefs");
                        if (backendJson.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement b in backendJson.EnumerateArray())
                            {
                                int weight = K8sJson.Int(b, "weight");
                                backends.Add(new K8sHttpRouteBackend(
                                    K8sJson.Str(b, "name"),
                                    K8sJson.Str(b, "namespace"),
                                    K8sJson.Int(b, "port"),
                                    weight > 0 ? weight : 1));
                            }
                        }
                        rules.Add(new K8sHttpRouteRule(path, backends));
                    }
                }
                list.Add(new K8sHttpRoute(
                    K8sJson.Str(meta, "namespace"),
                    name,
                    K8sJson.Strings(spec, "hostnames"),
                    parents,
                    rules,
                    ParentAccepted(K8sJson.Value(status, "parents")),
                    Created(meta)));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sCertificate> ParseCertificatesTable(string? output)
    {
        var list = new List<K8sCertificate>();
        foreach (string[] c in ColumnRows(output, 10))
        {
            string name = c[1];
            if (name.Length == 0 || name.Equals("NAME", StringComparison.OrdinalIgnoreCase)) continue;
            string ready = c[2];
            string issuer = c[3];
            string kind = c[4];
            string issuerName = kind.Length > 0 && kind != "Issuer" ? $"{kind}/{issuer}" : issuer;
            list.Add(new K8sCertificate(
                c[0], name, ready == "True", issuerName, c[5],
                K8sJson.TryTime(c[6]), K8sJson.TryTime(c[7]), K8sJson.TryTime(c[8]),
                [new K8sCertificateCondition("Ready", ready, "", "", null)], K8sJson.TryTime(c[9])));
        }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sCertificateRequest> ParseCertificateRequestsTable(string? output)
    {
        var list = new List<K8sCertificateRequest>();
        foreach (string[] c in ColumnRows(output, 6))
        {
            string name = c[1];
            if (name.Length == 0 || name.Equals("NAME", StringComparison.OrdinalIgnoreCase)) continue;
            string ready = c[2];
            string issuer = c[3];
            string kind = c[4];
            string issuerName = kind.Length > 0 && kind != "Issuer" ? $"{kind}/{issuer}" : issuer;
            list.Add(new K8sCertificateRequest(
                c[0], name, ready == "True", issuerName, ready == "True",
                [new K8sCertificateCondition("Ready", ready, "", "", null)], K8sJson.TryTime(c[5])));
        }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<K8sAcmeChallenge> ParseAcmeChallengesTable(string? output)
    {
        var list = new List<K8sAcmeChallenge>();
        foreach (string[] c in ColumnRows(output, 9))
        {
            string name = c[1];
            if (name.Length == 0 || name.Equals("NAME", StringComparison.OrdinalIgnoreCase)) continue;
            string ready = c[2];
            list.Add(new K8sAcmeChallenge(
                c[0], name, ready == "True", c[3], "", c[4], c[5],
                c[7] == "true", c[6] == "true", K8sJson.TryTime(c[8])));
        }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    private static IEnumerable<string[]> ColumnRows(string? output, int expected)
    {
        if (string.IsNullOrWhiteSpace(output)) yield break;
        foreach (string raw in output.Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            string[] cells = line.Split('\t');
            if (cells.Length < expected)
                cells = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (cells.Length < expected) continue;
            var row = new string[expected];
            for (int i = 0; i < expected; i++)
            {
                string value = cells[i].Trim();
                row[i] = value == "<none>" ? "" : value;
            }
            yield return row;
        }
    }

    public static IReadOnlyList<K8sGatewayRoute> ParseGatewayRoutes(string? json)
    {
        var list = new List<K8sGatewayRoute>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                JsonElement status = K8sJson.Obj(e, "status");
                string name = K8sJson.Str(meta, "name");
                string kind = K8sJson.Str(e, "kind");
                if (name.Length == 0 || kind.Length == 0) continue;
                var parents = new List<string>();
                JsonElement parentJson = K8sJson.Value(spec, "parentRefs");
                if (parentJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement p in parentJson.EnumerateArray())
                    {
                        string parent = K8sJson.Str(p, "name");
                        if (parent.Length > 0) parents.Add(parent);
                    }
                }
                var rules = new List<string>();
                JsonElement rulesJson = K8sJson.Value(spec, "rules");
                if (rulesJson.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement rule in rulesJson.EnumerateArray())
                    {
                        var matches = new List<string>();
                        JsonElement matchesJson = K8sJson.Value(rule, "matches");
                        if (matchesJson.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement match in matchesJson.EnumerateArray())
                            {
                                foreach (string field in new[] { "path", "host", "method", "port" })
                                {
                                    string value = field switch
                                    {
                                        "path" => K8sJson.Str(K8sJson.Obj(match, "path"), "value"),
                                        "method" => K8sJson.Str(K8sJson.Obj(match, "method"), "value"),
                                        "port" => K8sJson.Int(match, "port").ToString(CultureInfo.InvariantCulture),
                                        _ => K8sJson.Str(match, field)
                                    };
                                    if (value.Length > 0 && value != "0") matches.Add($"{field}={value}");
                                }
                            }
                        }
                        var backends = new List<string>();
                        JsonElement backendJson = K8sJson.Value(rule, "backendRefs");
                        if (backendJson.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement b in backendJson.EnumerateArray())
                            {
                                string backend = K8sJson.Str(b, "name");
                                int port = K8sJson.Int(b, "port");
                                if (backend.Length > 0) backends.Add(port > 0 ? $"{backend}:{port}" : backend);
                            }
                        }
                        if (matches.Count > 0 || backends.Count > 0)
                            rules.Add(string.Join(" ", matches) + (backends.Count > 0 ? " -> " + string.Join(",", backends) : ""));
                    }
                }
                list.Add(new K8sGatewayRoute(
                    kind,
                    K8sJson.Str(meta, "namespace"),
                    name,
                    parents,
                    K8sJson.Strings(spec, "hostnames"),
                    rules,
                    ParentAccepted(K8sJson.Value(status, "parents")),
                    Created(meta)));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(x => x.Ns, StringComparer.Ordinal).ThenBy(x => x.Name, StringComparer.Ordinal).ToList();
    }

    public static K8sNetworkingCore ParseNetworkingCore(string? json)
    {
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return new K8sNetworkingCore([], [], []);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            return new K8sNetworkingCore(
                ParseKind(doc.RootElement, "Service", ParseServices),
                ParseKind(doc.RootElement, "Endpoints", ParseEndpoints),
                ParseKind(doc.RootElement, "Ingress", ParseIngresses));
        }
        catch (JsonException)
        {
            return new K8sNetworkingCore([], [], []);
        }
    }

    public static K8sGatewayApi ParseGatewayApi(string? json)
    {
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return new K8sGatewayApi([], []);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            return new K8sGatewayApi(
                ParseKind(doc.RootElement, "Gateway", ParseGateways),
                ParseKind(doc.RootElement, "HTTPRoute", ParseHttpRoutes));
        }
        catch (JsonException)
        {
            return new K8sGatewayApi([], []);
        }
    }

    private static IReadOnlyList<T> ParseKind<T>(JsonElement root, string kind, Func<string, IReadOnlyList<T>> parser)
    {
        JsonElement[] matches = K8sJson.Items(root)
            .Where(e => string.Equals(K8sJson.Str(e, "kind"), kind, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        return matches.Length == 0 ? [] : parser(JsonSerializer.Serialize(matches));
    }

    private static IReadOnlyList<K8sIngressPath> ParseIngressPaths(JsonElement pathsOrBackend)
    {
        var result = new List<K8sIngressPath>();
        JsonElement paths = K8sJson.Value(pathsOrBackend, "paths");
        if (paths.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement p in paths.EnumerateArray())
                result.Add(IngressPath(K8sJson.Str(p, "path"), K8sJson.Obj(p, "backend")));
        }
        else if (pathsOrBackend.ValueKind == JsonValueKind.Object)
        {
            string path = K8sJson.Str(pathsOrBackend, "path");
            JsonElement backend = K8sJson.Obj(pathsOrBackend, "backend");
            if (backend.ValueKind == JsonValueKind.Object)
                result.Add(IngressPath(path.Length > 0 ? path : "/", backend));
            else if (K8sJson.Obj(pathsOrBackend, "service").ValueKind == JsonValueKind.Object)
                result.Add(IngressPath(path.Length > 0 ? path : "/", pathsOrBackend));
        }
        return result;
    }

    private static K8sIngressPath IngressPath(string path, JsonElement backend)
    {
        JsonElement service = K8sJson.Obj(backend, "service");
        if (service.ValueKind != JsonValueKind.Object) service = backend;
        string port = K8sJson.Str(K8sJson.Obj(service, "port"), "number");
        if (port.Length == 0) port = K8sJson.Str(K8sJson.Obj(service, "port"), "name");
        return new K8sIngressPath(string.IsNullOrWhiteSpace(path) ? "/" : path, K8sJson.Str(service, "name"), port);
    }

    private static bool ConditionStatus(JsonElement conditions, string type)
    {
        if (conditions.ValueKind != JsonValueKind.Array) return false;
        foreach (JsonElement c in conditions.EnumerateArray())
            if (K8sJson.Str(c, "type") == type && K8sJson.Str(c, "status") == "True") return true;
        return false;
    }

    private static bool ParentAccepted(JsonElement parents)
    {
        if (parents.ValueKind != JsonValueKind.Array || parents.GetArrayLength() == 0) return false;
        foreach (JsonElement parent in parents.EnumerateArray())
            if (ConditionStatus(K8sJson.Value(parent, "conditions"), "Accepted")) return true;
        return false;
    }

    private static IReadOnlyList<string> PropertyNames(JsonElement obj)
    {
        if (obj.ValueKind != JsonValueKind.Object) return [];
        return obj.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToList();
    }

    private static void AppendAddresses(JsonElement addresses, List<string> target)
    {
        if (addresses.ValueKind != JsonValueKind.Array) return;
        foreach (JsonElement a in addresses.EnumerateArray())
        {
            string ip = K8sJson.Str(a, "ip");
            if (ip.Length > 0 && !target.Contains(ip, StringComparer.Ordinal)) target.Add(ip);
        }
    }

    private static DateTimeOffset? Created(JsonElement meta) => K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp"));
}
