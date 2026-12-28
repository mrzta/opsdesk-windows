using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sServicePort(string Name, int Port, string TargetPort, string Protocol, int NodePort);
public sealed record K8sService(string Ns, string Name, string Type, string ClusterIp, IReadOnlyList<string> ExternalIps, IReadOnlyList<K8sServicePort> Ports, IReadOnlyList<string> Selectors, DateTimeOffset? Created);
public sealed record K8sEndpoint(string Ns, string Name, IReadOnlyList<string> Ready, IReadOnlyList<string> NotReady);
public sealed record K8sIngressPath(string Path, string BackendService, string BackendPort);
public sealed record K8sIngressHost(string Host, IReadOnlyList<K8sIngressPath> Paths);
public sealed record K8sIngressTls(string SecretName, IReadOnlyList<string> Hosts);
public sealed record K8sIngress(string Ns, string Name, string Class, IReadOnlyList<K8sIngressHost> Hosts, IReadOnlyList<K8sIngressTls> Tls, DateTimeOffset? Created);
public sealed record K8sGatewayListener(string Name, string Hostname, int Port, string Protocol, int Routes);
public sealed record K8sGateway(string Ns, string Name, string Class, IReadOnlyList<string> Addresses, IReadOnlyList<K8sGatewayListener> Listeners, bool Ready, DateTimeOffset? Created);
public sealed record K8sGatewayClass(string Name, string Controller, string Description);
public sealed record K8sHttpRouteBackend(string Name, string Namespace, int Port, int Weight);
public sealed record K8sHttpRouteRule(string Path, IReadOnlyList<K8sHttpRouteBackend> Backends);
public sealed record K8sHttpRoute(string Ns, string Name, IReadOnlyList<string> Hostnames, IReadOnlyList<string> ParentRefs, IReadOnlyList<K8sHttpRouteRule> Rules, bool Ready, DateTimeOffset? Created);
public sealed record K8sGatewayRoute(string Kind, string Ns, string Name, IReadOnlyList<string> ParentRefs, IReadOnlyList<string> Hostnames, IReadOnlyList<string> Rules, bool Ready, DateTimeOffset? Created);
public sealed record K8sCertificateCondition(string Type, string Status, string Reason, string Message, DateTimeOffset? LastTransition);
public sealed record K8sCertificate(string Ns, string Name, bool Ready, string Issuer, string SecretName, DateTimeOffset? NotBefore, DateTimeOffset? NotAfter, DateTimeOffset? RenewalTime, IReadOnlyList<K8sCertificateCondition> Conditions, DateTimeOffset? Created);
public sealed record K8sCertificateRequest(string Ns, string Name, bool Ready, string Issuer, bool Issued, IReadOnlyList<K8sCertificateCondition> Conditions, DateTimeOffset? Created);
public sealed record K8sAcmeChallenge(string Ns, string Name, bool Ready, string DnsName, string Solver, string Issuer, string State, bool Presented, bool Processing, DateTimeOffset? Created);
public sealed record K8sNetworkingCore(IReadOnlyList<K8sService> Services, IReadOnlyList<K8sEndpoint> Endpoints, IReadOnlyList<K8sIngress> Ingresses);
public sealed record K8sGatewayApi(IReadOnlyList<K8sGateway> Gateways, IReadOnlyList<K8sHttpRoute> HttpRoutes);
public sealed record K8sCertManager(
    IReadOnlyList<K8sCertificate> Certificates,
    IReadOnlyList<K8sCertificateRequest> Requests,
    IReadOnlyList<K8sAcmeChallenge> Challenges);

public static partial class Kubectl
{
    public static string Services(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("services", new { ns, elevation = (int)elevation });
    public static string Endpoints(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("endpoints", new { ns, elevation = (int)elevation });
    public static string Ingresses(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("ingresses", new { ns, elevation = (int)elevation });
    public static string Gateways(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("gateways", new { ns, elevation = (int)elevation });
    public static string GatewayClasses(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("gateway_classes", new { elevation = (int)elevation });
    public static string HttpRoutes(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("http_routes", new { ns, elevation = (int)elevation });
    public static string Certificates(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("certificates", new { ns, elevation = (int)elevation });
    public static string CertificateRequests(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("certificate_requests", new { ns, elevation = (int)elevation });
    public static string AcmeChallenges(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("acme_challenges", new { ns, elevation = (int)elevation });
    public static string NetworkingCore(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("networking_core", new { ns, elevation = (int)elevation });
    public static string GatewayApi(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("gateway_api", new { ns, elevation = (int)elevation });
    public static string GatewayRoutes(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("gateway_routes", new { ns, elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sService> ParseServices(string? json) => RustCore.K8sParseList<K8sService>("services", json);
    public static IReadOnlyList<K8sEndpoint> ParseEndpoints(string? json) => RustCore.K8sParseList<K8sEndpoint>("endpoints", json);
    public static IReadOnlyList<K8sIngress> ParseIngresses(string? json) => RustCore.K8sParseList<K8sIngress>("ingresses", json);
    public static IReadOnlyList<K8sGatewayClass> ParseGatewayClasses(string? json) => RustCore.K8sParseList<K8sGatewayClass>("gateway_classes", json);
    public static IReadOnlyList<K8sGateway> ParseGateways(string? json) => RustCore.K8sParseList<K8sGateway>("gateways", json);
    public static IReadOnlyList<K8sHttpRoute> ParseHttpRoutes(string? json) => RustCore.K8sParseList<K8sHttpRoute>("http_routes", json);
    public static IReadOnlyList<K8sGatewayRoute> ParseGatewayRoutes(string? json) => RustCore.K8sParseList<K8sGatewayRoute>("gateway_routes", json);
    public static IReadOnlyList<K8sCertificate> ParseCertificatesTable(string? output) => RustCore.K8sParseList<K8sCertificate>("certificates_table", output);
    public static IReadOnlyList<K8sCertificateRequest> ParseCertificateRequestsTable(string? output) => RustCore.K8sParseList<K8sCertificateRequest>("certificate_requests_table", output);
    public static IReadOnlyList<K8sAcmeChallenge> ParseAcmeChallengesTable(string? output) => RustCore.K8sParseList<K8sAcmeChallenge>("acme_challenges_table", output);
    public static K8sNetworkingCore ParseNetworkingCore(string? json) => new(
        RustCore.K8sParseList<K8sService>("services", json, new { itemKind = "Service" }),
        RustCore.K8sParseList<K8sEndpoint>("endpoints", json, new { itemKind = "Endpoints" }),
        RustCore.K8sParseList<K8sIngress>("ingresses", json, new { itemKind = "Ingress" }));
    public static K8sGatewayApi ParseGatewayApi(string? json) => new(
        RustCore.K8sParseList<K8sGateway>("gateways", json, new { itemKind = "Gateway" }),
        RustCore.K8sParseList<K8sHttpRoute>("http_routes", json, new { itemKind = "HTTPRoute" }));
}
