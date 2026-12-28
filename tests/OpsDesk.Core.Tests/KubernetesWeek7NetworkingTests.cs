using OpsDesk.Core.Kubernetes;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class KubernetesWeek7NetworkingTests
{
    [Fact]
    public void ParseServices_reads_ports_selectors_and_external_addresses()
    {
        const string json = """
            {
              "items": [
                {
                  "metadata": {"namespace":"team-a","name":"web","creationTimestamp":"2026-11-29T10:00:00Z"},
                  "spec": {
                    "type":"LoadBalancer",
                    "clusterIP":"192.0.2.10",
                    "externalIPs":["192.0.2.20"],
                    "selector":{"app":"web","tier":"frontend"},
                    "ports":[{"name":"https","port":443,"targetPort":"8443","protocol":"TCP","nodePort":30443}]
                  },
                  "status": {"loadBalancer":{"ingress":[{"ip":"192.0.2.21"}]}}
                }
              ]
            }
            """;
        K8sService service = Assert.Single(K8sParser.ParseServices(json));
        Assert.Equal("team-a", service.Ns);
        Assert.Equal("LoadBalancer", service.Type);
        Assert.Equal("192.0.2.10", service.ClusterIp);
        Assert.Equal(new[] { "192.0.2.20", "192.0.2.21" }, service.ExternalIps);
        Assert.Equal(new[] { "app", "tier" }, service.Selectors);
        K8sServicePort port = Assert.Single(service.Ports);
        Assert.Equal(443, port.Port);
        Assert.Equal("8443", port.TargetPort);
        Assert.Equal(30443, port.NodePort);
    }

    [Fact]
    public void ParseEndpoints_separates_ready_and_not_ready()
    {
        const string json = """
            {"items":[{"metadata":{"namespace":"team-a","name":"web"},"subsets":[
              {"addresses":[{"ip":"192.0.2.30"}],"notReadyAddresses":[{"ip":"192.0.2.31"}]}
            ]}]}
            """;
        K8sEndpoint endpoint = Assert.Single(K8sParser.ParseEndpoints(json));
        Assert.Equal(new[] { "192.0.2.30" }, endpoint.Ready);
        Assert.Equal(new[] { "192.0.2.31" }, endpoint.NotReady);
    }

    [Fact]
    public void ParseIngresses_reads_hosts_backends_tls_and_legacy_class()
    {
        const string json = """
            {"items":[{
              "metadata":{"namespace":"team-a","name":"web","annotations":{"kubernetes.io/ingress.class":"nginx"}},
              "spec":{
                "rules":[{"host":"app.example.com","http":{"paths":[{"path":"/","backend":{"service":{"name":"web","port":{"number":80}}}}]}}],
                "tls":[{"secretName":"web-tls","hosts":["app.example.com"]}]
              }
            }]}
            """;
        K8sIngress ingress = Assert.Single(K8sParser.ParseIngresses(json));
        Assert.Equal("nginx", ingress.Class);
        K8sIngressHost host = Assert.Single(ingress.Hosts);
        Assert.Equal("app.example.com", host.Host);
        K8sIngressPath path = Assert.Single(host.Paths);
        Assert.Equal("web", path.BackendService);
        Assert.Equal("80", path.BackendPort);
        Assert.Equal("web-tls", Assert.Single(ingress.Tls).SecretName);
    }

    [Fact]
    public void ParseGateways_and_routes_read_listeners_addresses_and_backends()
    {
        const string gateways = """
            {"items":[{
              "metadata":{"namespace":"team-a","name":"edge"},
              "spec":{"gatewayClassName":"nginx","listeners":[{"name":"https","hostname":"*.example.com","port":443,"protocol":"HTTPS"}]},
              "status":{"addresses":[{"value":"192.0.2.40"}],"listeners":[{"name":"https","attachedRoutes":2}],"conditions":[{"type":"Ready","status":"True"}]}
            }]}
            """;
        K8sGateway gateway = Assert.Single(K8sParser.ParseGateways(gateways));
        Assert.True(gateway.Ready);
        Assert.Equal("192.0.2.40", Assert.Single(gateway.Addresses));
        Assert.Equal(2, Assert.Single(gateway.Listeners).Routes);

        const string routes = """
            {"items":[{
              "metadata":{"namespace":"team-a","name":"app"},
              "spec":{
                "hostnames":["app.example.com"],
                "parentRefs":[{"name":"edge"}],
                "rules":[{"matches":[{"path":{"value":"/"}}],"backendRefs":[{"name":"web","namespace":"team-a","port":80,"weight":100}]}]
              },
              "status":{"parents":[{"conditions":[{"type":"Accepted","status":"True"}]}]}
            }]}
            """;
        K8sHttpRoute route = Assert.Single(K8sParser.ParseHttpRoutes(routes));
        Assert.True(route.Ready);
        Assert.Equal("app.example.com", Assert.Single(route.Hostnames));
        Assert.Equal("edge", Assert.Single(route.ParentRefs));
        Assert.Equal("web", Assert.Single(Assert.Single(route.Rules).Backends).Name);
    }

    [Fact]
    public void ParseGatewayClasses_is_cluster_scoped()
    {
        const string json = """
            {"items":[{"metadata":{"name":"nginx"},"spec":{"controllerName":"example.com/nginx","description":"demo"}}]}
            """;
        K8sGatewayClass gatewayClass = Assert.Single(K8sParser.ParseGatewayClasses(json));
        Assert.Equal("nginx", gatewayClass.Name);
        Assert.Equal("example.com/nginx", gatewayClass.Controller);
    }

    [Fact]
    public void ParseCertificatesTable_reads_readiness_and_renewal_without_sensitive_specs()
    {
        const string certificates =
            "team-a\tweb\tTrue\tletsencrypt\tClusterIssuer\tweb-tls\t2026-11-01T00:00:00Z\t2027-01-01T00:00:00Z\t2026-12-01T00:00:00Z\t2026-11-29T10:00:00Z";
        K8sCertificate certificate = Assert.Single(K8sParser.ParseCertificatesTable(certificates));
        Assert.True(certificate.Ready);
        Assert.Equal("ClusterIssuer/letsencrypt", certificate.Issuer);
        Assert.Equal("web-tls", certificate.SecretName);
        Assert.NotNull(certificate.RenewalTime);

        const string requests =
            "team-a\tweb-request\tTrue\tletsencrypt\tIssuer\t2026-11-29T10:00:00Z";
        K8sCertificateRequest request = Assert.Single(K8sParser.ParseCertificateRequestsTable(requests));
        Assert.True(request.Issued);
        string command = Kubectl.Certificates("all");
        Assert.Contains("custom-columns", command, StringComparison.Ordinal);
        Assert.DoesNotContain("-o json", command, StringComparison.Ordinal);
        Assert.DoesNotContain("keystores", command, StringComparison.Ordinal);
    }

    [Fact]
    public void ParseAcmeChallengesTable_reads_state_and_processing()
    {
        const string table =
            "team-a\tweb-challenge\tTrue\tapp.example.com\tletsencrypt\tvalid\tfalse\ttrue\t2026-11-29T10:00:00Z";
        K8sAcmeChallenge challenge = Assert.Single(K8sParser.ParseAcmeChallengesTable(table));
        Assert.True(challenge.Ready);
        Assert.True(challenge.Presented);
        Assert.False(challenge.Processing);
        Assert.Equal("valid", challenge.State);
    }

    [Fact]
    public void Parsers_tolerate_warnings_with_brackets_and_trailing_diagnostics()
    {
        const string noisy = "warning [retry] skipped\n{\"items\":[{\"metadata\":{\"namespace\":\"team-a\",\"name\":\"web\"},\"spec\":{\"clusterIP\":\"192.0.2.10\"}}]}\ntrailing diagnostic";
        Assert.Single(K8sParser.ParseServices(noisy));
        Assert.Empty(K8sParser.ParseServices("not json"));
        Assert.Empty(K8sParser.ParseServices(null));
    }

    [Fact]
    public void ParseGatewayRoutes_reads_non_http_route_kinds()
    {
        const string json = """
            {"items":[
              {"kind":"TLSRoute","metadata":{"namespace":"team-a","name":"tls"},"spec":{"hostnames":["secure.example.com"],"parentRefs":[{"name":"edge"}],"rules":[{"backendRefs":[{"name":"web","port":443}]}]},"status":{"parents":[{"conditions":[{"type":"Accepted","status":"True"}]}]}},
              {"kind":"TCPRoute","metadata":{"namespace":"team-a","name":"tcp"},"spec":{"parentRefs":[{"name":"edge"}],"rules":[{"matches":[{"port":5432}],"backendRefs":[{"name":"db","port":5432}]}]},"status":{"parents":[]}}
            ]}
            """;
        IReadOnlyList<K8sGatewayRoute> routes = K8sParser.ParseGatewayRoutes(json);
        Assert.Equal(2, routes.Count);
        Assert.True(routes.Single(r => r.Kind == "TLSRoute").Ready);
        Assert.Contains("port=5432", routes.Single(r => r.Kind == "TCPRoute").Rules[0]);
        Assert.Contains("grpcroutes.gateway.networking.k8s.io", Kubectl.GatewayRoutes("all"));
    }

    [Fact]
    public void Combined_parsers_split_items_by_kind()
    {
        const string core = """
            {"apiVersion":"v1","kind":"List","items":[
              {"kind":"Service","metadata":{"namespace":"team-a","name":"web"},"spec":{"clusterIP":"192.0.2.10"}},
              {"kind":"Endpoints","metadata":{"namespace":"team-a","name":"web"},"subsets":[]},
              {"kind":"Ingress","metadata":{"namespace":"team-a","name":"web"},"spec":{}}
            ]}
            """;
        K8sNetworkingCore parsed = K8sParser.ParseNetworkingCore(core);
        Assert.Single(parsed.Services);
        Assert.Single(parsed.Endpoints);
        Assert.Single(parsed.Ingresses);
        Assert.Contains("services,endpoints,ingresses", Kubectl.NetworkingCore("all"));
        Assert.Contains("certificates.cert-manager.io", Kubectl.Certificates("all"));
        Assert.Contains("certificaterequests.cert-manager.io", Kubectl.CertificateRequests("all"));
        Assert.Contains("challenges.acme.cert-manager.io", Kubectl.AcmeChallenges("all"));
    }

    [Fact]
    public void Commands_apply_namespace_scope_and_crd_names()
    {
        Assert.Contains("K get services -A -o json", Kubectl.Services("all"));
        Assert.Contains("K get services -n 'team-a' -o json", Kubectl.Services("team-a"));
        Assert.Contains("gatewayclasses.gateway.networking.k8s.io", Kubectl.GatewayClasses());
        Assert.DoesNotContain("-A", Kubectl.GatewayClasses());
        Assert.Contains("certificates.cert-manager.io", Kubectl.Certificates("all"));
        Assert.Throws<ArgumentException>(() => Kubectl.Services("all; rm -rf /"));
    }
}
