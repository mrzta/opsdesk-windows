using System.Diagnostics;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DnsResolverTests
{
    [Fact]
    public void DiscoveryCommand_IsBoundedReadOnlyAndCoversAllResolvers()
    {
        string command = DnsDiscovery.Command();

        Assert.DoesNotContain("\r", command);
        Assert.Contains("systemctl list-units", command);
        Assert.Contains("ss -H -lntp", command);
        Assert.Contains("timeout 5s", command);
        Assert.Contains("head -n", command);
        Assert.Contains("docker ps", command);
        Assert.Contains("podman ps", command);
        Assert.Contains("unbound", command);
        Assert.Contains("dnsmasq", command);
        Assert.Contains("coredns", command);
        Assert.Contains("technitium", command);
        Assert.Contains("adguardhome", command);
        Assert.Contains("pihole", command);
        Assert.Contains("haproxy", command);
        Assert.Contains("acme.sh", command);
        Assert.Contains("NetworkManager", command);
        Assert.Contains("systemd-resolved", command);
        Assert.DoesNotContain("unbound-control stats ", command);
        Assert.DoesNotContain(" systemctl restart", command);
        Assert.DoesNotContain("docker restart", command);
        Assert.DoesNotContain("rm -", command);
        Assert.DoesNotContain("{{.Env}}", command);
    }

    [Fact]
    public void DiscoveryParse_DeduplicatesEvidenceAndDerivesStableHostAndContainerIds()
    {
        const string output = """
            noise before tags
            @@DNSTARGET|unbound|host|native|unbound.service|local:53|unbound.service||/etc/unbound/unbound.conf|service
            @@DNSTARGET|unbound|host|native|unbound|local:53|||/etc/unbound/unbound.conf|config
            @@DNSTARGET|dnsmasq|host|native|dnsmasq.service|local:53|dnsmasq.service||/etc/dnsmasq.conf|service
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53|||/etc/dnsmasq.conf|config
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53||||listener
            @@DNSTARGET|coredns|host|native|coredns|local:53|||/etc/coredns/Corefile|config
            @@DNSTARGET|technitium|container|docker|technitium| | |0f1e2d3c| |container
            @@DNSTARGET|adguardhome|container|podman|adguard| | |aabbccdd| |container
            @@DNSTARGET|pihole|container|docker|pihole| | |deadbeef| |container
            @@DNSRELATED|haproxy|HAProxy|haproxy.service|service
            @@DNSRELATED|acmesh|acme.sh|acme.sh.timer|service
            """;

        DnsDiscoveryResult first = DnsDiscovery.Parse(output);
        DnsDiscoveryResult second = DnsDiscovery.Parse("prefix\n" + output);

        Assert.Equal(6, first.Targets.Count);
        Assert.Equal(first.Targets.Select(t => t.Id), second.Targets.Select(t => t.Id));
        Assert.All(first.Targets, t => Assert.Matches("^[a-z]+-(host|container)-[0-9a-f]{16}$", t.Id));
        Assert.All(first.Targets, t => Assert.DoesNotContain("password", t.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Single(first.Targets, t => t.Kind == DnsResolverKind.Unbound && t.Source == DnsResolverSourceKind.Host);
        Assert.Single(first.Targets, t => t.Kind == DnsResolverKind.Dnsmasq && t.Source == DnsResolverSourceKind.Host);
        Assert.Single(first.Targets, t => t.Kind == DnsResolverKind.CoreDns && t.Source == DnsResolverSourceKind.Host);
        Assert.Equal(3, first.Targets.Count(t => t.Source == DnsResolverSourceKind.Container));
        Assert.Contains(first.Targets, t => t.Kind == DnsResolverKind.Technitium && t.Runtime == DnsResolverRuntime.Docker);
        Assert.Contains(first.Targets, t => t.Kind == DnsResolverKind.AdGuardHome && t.Runtime == DnsResolverRuntime.Podman);
        Assert.Contains(first.Targets, t => t.Kind == DnsResolverKind.PiHole && t.Runtime == DnsResolverRuntime.Docker);
        Assert.Equal(2, first.Related.Count);
        Assert.All(first.Related, r => Assert.Matches("^[a-z]+-related-[0-9a-f]{16}$", r.Id));
    }

    [Fact]
    public void DiscoveryParse_IdDoesNotDependOnHostSuppliedNameOrEvidenceOrder()
    {
        const string first = "@@DNSTARGET|unbound|host|native|one|local:53|||/etc/unbound/unbound.conf|config";
        const string second = "@@DNSTARGET|unbound|host|native|two|local:53|||/etc/unbound/unbound.conf|config";
        const string service = "@@DNSTARGET|unbound|host|native|unbound.service|local:53|unbound.service||/etc/unbound/unbound.conf|service";

        DnsResolverTarget a = Assert.Single(DnsDiscovery.Parse(first + "\n" + service).Targets);
        DnsResolverTarget b = Assert.Single(DnsDiscovery.Parse(service + "\n" + second).Targets);

        Assert.Equal(a.Id, b.Id);
        Assert.Equal("unbound-host-" + a.Id[^16..], a.Id);
    }

    [Fact]
    public void DiscoveryParse_RejectsDnsmasqLoopbackAndNetworkManagerFalsePositives()
    {
        const string configOnly = "@@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53|||/etc/dnsmasq.conf|config";
        const string listenerOnly = "@@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53||||listener";
        const string networkManager = """
            @@DNSTARGET|dnsmasq|host|native|NetworkManager|local:53||||listener
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53|||/run/NetworkManager/dnsmasq.conf|config
            """;
        const string systemdResolved = """
            @@DNSTARGET|dnsmasq|host|native|systemd-resolved|local:53||||listener
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53|||/etc/dnsmasq.conf|config
            """;
        const string systemdResolvedStub = """
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|127.0.0.53:53||||listener
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|127.0.0.53:53|||/etc/dnsmasq.conf|config
            """;
        const string servicePlusListener = """
            @@DNSTARGET|dnsmasq|host|native|dnsmasq.service|local:53|dnsmasq.service||/etc/dnsmasq.conf|service
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53||||listener
            """;
        const string activeServiceOnly = "@@DNSTARGET|dnsmasq|host|native|dnsmasq.service|local:53|dnsmasq.service|||service";
        const string listenerPlusConfig = """
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53||||listener
            @@DNSTARGET|dnsmasq|host|native|dnsmasq|local:53|||/etc/dnsmasq.d/local.conf|config
            """;

        Assert.Empty(DnsDiscovery.Parse(configOnly).Targets);
        Assert.Empty(DnsDiscovery.Parse(listenerOnly).Targets);
        Assert.Empty(DnsDiscovery.Parse(networkManager).Targets);
        Assert.Empty(DnsDiscovery.Parse(systemdResolved).Targets);
        Assert.Empty(DnsDiscovery.Parse(systemdResolvedStub).Targets);
        Assert.Single(DnsDiscovery.Parse(activeServiceOnly).Targets);
        Assert.Single(DnsDiscovery.Parse(servicePlusListener).Targets);
        Assert.Single(DnsDiscovery.Parse(listenerPlusConfig).Targets);
    }

    [Fact]
    public void DiscoveryParse_ContainerIdIsStableByContainerNameNotEngineId()
    {
        const string first = "@@DNSTARGET|pihole|container|docker|pihole| | |aaaaaaaaaaaa| |container";
        const string second = "@@DNSTARGET|pihole|container|docker|pihole| | |bbbbbbbbbbbb| |container";

        DnsResolverTarget a = Assert.Single(DnsDiscovery.Parse(first).Targets);
        DnsResolverTarget b = Assert.Single(DnsDiscovery.Parse(second).Targets);

        Assert.Equal(a.Id, b.Id);
        Assert.Equal("aaaaaaaaaaaa", a.ContainerId);
        Assert.Equal("bbbbbbbbbbbb", b.ContainerId);
    }

    [Fact]
    public void DiscoveryParse_RejectsMalformedUnsafeRowsWithoutThrowing()
    {
        const string output = """
            @@DNSTARGET|bogus|host|native|bad|local:53|||/etc/unbound/unbound.conf|service
            @@DNSTARGET|unbound|container|native|bad| | |abc| |container
            @@DNSTARGET|pihole|container|docker|bad;rm -rf /| | |abc| |container
            @@DNSTARGET|coredns|host|native|coredns|local:53|||../../etc/passwd|config
            @@DNSTARGET|unbound|host|native|unbound|local:53|||/etc/../passwd|config
            @@DNSRELATED|haproxy||broken unit|service
            """;

        DnsDiscoveryResult result = DnsDiscovery.Parse(output);
        Assert.Empty(result.Targets);
        Assert.Empty(result.Related);
        Assert.Empty(DnsDiscovery.Parse(null).Targets);
        Assert.Empty(DnsDiscovery.Parse("@@DNSTARGET|only|three").Targets);
    }

    [Fact]
    public void DiscoveryParse_RedactsCredentialLikeDisplayNames()
    {
        DnsResolverTarget target = Assert.Single(DnsDiscovery.Parse(
            "@@DNSTARGET|unbound|host|native|password=fake-secret|local:53|||/etc/unbound/unbound.conf|config").Targets);

        Assert.DoesNotContain("fake-secret", target.Name, StringComparison.Ordinal);
        Assert.Contains("[redacted]", target.Name, StringComparison.Ordinal);
        Assert.DoesNotContain("fake-secret", target.Id, StringComparison.Ordinal);
    }

    [Fact]
    public void UnboundCommand_UsesStatsNoresetAndReadOnlyConfigProjection()
    {
        string command = UnboundProbe.Command(Target(DnsResolverKind.Unbound));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("unbound-control stats_noreset", command);
        Assert.Contains("unbound-control list_local_data", command);
        Assert.Contains("local-data", command);
        Assert.Contains("forward-addr", command);
        Assert.Contains("timeout", command);
        Assert.Contains("head -n", command);
        Assert.DoesNotContain("unbound-control stats\n", command);
        Assert.DoesNotContain("stats_reset", command);
        Assert.DoesNotContain("unbound-control reload", command);
        Assert.DoesNotContain("flush_zone", command);
        Assert.DoesNotContain("remote-control", command);
    }

    [Fact]
    public void UnboundParse_ReadsHealthRewritesForwardersAndUnknownMetrics()
    {
        const string output = """
            @@UNBOUND_STATUS|ok|
            @@UNBOUND_STATUSLINE|version: 1.19.2
            @@UNBOUND_STATUSLINE|uptime: 3600 seconds
            @@UNBOUND_STATSLINE|total.num.queries=12000
            @@UNBOUND_STATSLINE|total.num.cachehits=9000
            @@UNBOUND_STATSLINE|total.num.cachemiss=1000
            @@UNBOUND_STATSLINE|num.answer.bogus=0
            @@UNBOUND_LOCALDATA|www.example.com. 300 IN A 192.0.2.10
            @@UNBOUND_LOCALDATA|alias.example.com. IN CNAME www.example.com.
            @@UNBOUND_LOCAL|legacy.example.com. 60 IN A 192.0.2.11
            @@UNBOUND_LOCAL|bad_name.example.com. 60 IN A 192.0.2.12
            @@UNBOUND_UPSTREAM|192.0.2.53
            @@UNBOUND_UPSTREAM|tls://192.0.2.54@853
            plain noisy text
            """;

        DnsResolverProbeResult result = UnboundProbe.Parse(output, Target(DnsResolverKind.Unbound));

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Equal("1.19.2", result.Health.Version);
        Assert.Equal(TimeSpan.FromHours(1), result.Health.Uptime);
        Assert.Equal(12000, result.Health.Queries);
        Assert.Equal(200, result.Health.QueriesPerMinute);
        Assert.Equal(9000, result.Health.CacheHits);
        Assert.Equal(1000, result.Health.CacheMisses);
        Assert.Equal(90, result.Health.CacheHitPercent);
        Assert.Null(result.Health.BlockedPercent);
        Assert.Equal("lifetime", result.Health.QueryWindow);
        Assert.Equal(2, result.Health.Upstreams.Count);
        Assert.Equal(3, result.Health.Rewrites.Count);
        Assert.Contains(result.Health.Rewrites, r => r.Type == "CNAME" && r.Value == "www.example.com");
        Assert.Null(result.Health.Error);

        DnsResolverProbeResult statsOnly = UnboundProbe.Parse("""
            @@UNBOUND_STATSLINE|time.up=120
            @@UNBOUND_STATSLINE|total.num.queries=60
            """, Target(DnsResolverKind.Unbound));
        Assert.Equal(TimeSpan.FromMinutes(2), statsOnly.Health.Uptime);
        Assert.Equal(30, statsOnly.Health.QueriesPerMinute);
    }

    [Fact]
    public void UnboundParse_DistinguishesPermissionUnsupportedAndMalformedOutput()
    {
        DnsResolverProbeResult permission = UnboundProbe.Parse(
            "@@UNBOUND_STATUSLINE|error: permission denied", Target(DnsResolverKind.Unbound));
        Assert.Equal(DnsResolverStatus.PermissionDenied, permission.Status);
        Assert.Null(permission.Health.Queries);

        DnsResolverProbeResult unsupported = UnboundProbe.Parse("""
            @@UNBOUND_STATUS|unsupported|unbound-control was not found
            @@UNBOUND_LOCAL|www.example.com. IN A 192.0.2.10
            """, Target(DnsResolverKind.Unbound));
        Assert.Equal(DnsResolverStatus.Degraded, unsupported.Status);
        Assert.Single(unsupported.Health.Rewrites);

        DnsResolverProbeResult noise = UnboundProbe.Parse("nothing useful", Target(DnsResolverKind.Unbound));
        Assert.Equal(DnsResolverStatus.Unknown, noise.Status);
        Assert.Null(noise.Health.Queries);
        Assert.Null(noise.Health.QueriesPerMinute);
        Assert.Null(noise.Health.CacheHitPercent);
        Assert.Null(noise.Health.BlockedPercent);

        DnsResolverProbeResult malformed = UnboundProbe.Parse("""
            @@UNBOUND_STATSLINE|total.num.queries=not-a-number
            @@UNBOUND_STATSLINE|total.num.cachehits=-4
            @@UNBOUND_STATUSLINE|uptime: NaN
            @@UNBOUND_LOCALDATA|broken
            @@UNBOUND_UPSTREAM|bad address
            """, Target(DnsResolverKind.Unbound));
        Assert.Null(malformed.Health.Queries);
        Assert.Null(malformed.Health.Uptime);
        Assert.Null(malformed.Health.CacheHitPercent);
        Assert.Empty(malformed.Health.Upstreams);
    }

    [Fact]
    public void DnsmasqCommand_UsesOnlyTestAndAllowlistedConfigLines()
    {
        string command = DnsmasqProbe.Command(Target(DnsResolverKind.Dnsmasq));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("dnsmasq --test", command);
        Assert.Contains("/etc/dnsmasq.conf", command);
        Assert.Contains("host-record", command);
        Assert.Contains("cname", command);
        Assert.Contains("head -n", command);
        Assert.DoesNotContain("systemctl", command);
        Assert.DoesNotContain("kill", command);
        Assert.DoesNotContain("--dhcp", command);
        Assert.DoesNotContain("restart", command);
    }

    [Fact]
    public void DnsmasqParse_ReadsVersionUpstreamsAndLocalRewrites()
    {
        const string output = """
            @@DNSMASQ_STATUS|ok|
            @@DNSMASQ_VERSION|Dnsmasq version 2.90 Copyright (C) 2000-2024 Simon Kelley
            @@DNSMASQ_TEST|dnsmasq: syntax check OK.
            @@DNSMASQ_CONF|server=192.0.2.53
            @@DNSMASQ_CONF|server=/example.com/192.0.2.54#5353
            @@DNSMASQ_CONF|address=/www.example.com/192.0.2.10
            @@DNSMASQ_CONF|host-record=app.example.com,api.example.com,192.0.2.11
            @@DNSMASQ_CONF|cname=alias.example.com,www.example.com
            @@DNSMASQ_CONF|dhcp-host=aa:bb:cc:dd:ee:ff,192.0.2.99
            """;

        DnsResolverProbeResult result = DnsmasqProbe.Parse(output, Target(DnsResolverKind.Dnsmasq));

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Equal("2.90", result.Health.Version);
        Assert.Null(result.Health.Queries);
        Assert.Null(result.Health.QueriesPerMinute);
        Assert.Null(result.Health.CacheHitPercent);
        Assert.Null(result.Health.BlockedPercent);
        Assert.Equal(2, result.Health.Upstreams.Count);
        Assert.Contains(result.Health.Upstreams, u => u.Address == "192.0.2.54#5353" && u.Zone == "example.com");
        Assert.Equal(4, result.Health.Rewrites.Count);
        Assert.Contains(result.Health.Rewrites, r => r.Name == "www.example.com" && r.Type == "A" && r.Value == "192.0.2.10");
        Assert.Contains(result.Health.Rewrites, r => r.Name == "alias.example.com" && r.Type == "CNAME");
    }

    [Fact]
    public void DnsmasqParse_HandlesBadConfigMissingBinaryAndNoise()
    {
        DnsResolverProbeResult bad = DnsmasqProbe.Parse("""
            @@DNSMASQ_TEST|dnsmasq: bad option at line 4
            @@DNSMASQ_CONF|address=/www.example.com/192.0.2.10
            """, Target(DnsResolverKind.Dnsmasq));
        Assert.Equal(DnsResolverStatus.Degraded, bad.Status);
        Assert.NotNull(bad.Health.Error);

        DnsResolverProbeResult unsupported = DnsmasqProbe.Parse("@@DNSMASQ_STATUS|unsupported|dnsmasq was not found",
            Target(DnsResolverKind.Dnsmasq));
        Assert.Equal(DnsResolverStatus.Unsupported, unsupported.Status);

        DnsResolverProbeResult noise = DnsmasqProbe.Parse("unrelated output", Target(DnsResolverKind.Dnsmasq));
        Assert.Equal(DnsResolverStatus.Unknown, noise.Status);
        Assert.Null(noise.Health.Queries);
        Assert.Empty(noise.Health.Upstreams);
    }

    [Fact]
    public void CoreDnsCommand_UsesBoundedLocalhostMetricsAndConfigProjection()
    {
        string command = CoreDnsProbe.Command(Target(DnsResolverKind.CoreDns));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("http://127.0.0.1:9153/metrics", command);
        Assert.Contains("--max-time 5", command);
        Assert.Contains("head -c 262144", command);
        Assert.Contains("/etc/coredns/Corefile", command);
        Assert.Contains("/etc/coredns/hosts", command);
        Assert.DoesNotContain("http://0.0.0.0", command);
        Assert.DoesNotContain("Authorization", command);
        Assert.DoesNotContain("systemctl", command);
        Assert.DoesNotContain("restart", command);
    }

    [Fact]
    public void CoreDnsParse_ReadsMetricsHostsForwardersAndUnknownBlockedPercent()
    {
        const string output = """
            @@COREDNS_STATUS|ok|
            @@COREDNS_METRIC|# HELP coredns_dns_requests_total Counter of DNS requests.
            @@COREDNS_METRIC|coredns_build_info{version="1.11.3",goversion="go1.22"} 1
            @@COREDNS_METRIC|coredns_dns_requests_total{server="dns://:53",proto="udp",type="A"} 100
            @@COREDNS_METRIC|coredns_dns_requests_total{server="dns://:53",proto="tcp",type="AAAA"} 50
            @@COREDNS_METRIC|coredns_cache_hits_total{server="dns://:53",type="A"} 90
            @@COREDNS_METRIC|coredns_cache_misses_total{server="dns://:53",type="A"} 10
            @@COREDNS_METRIC|process_start_time_seconds 1700000000
            @@COREDNS_METRICS|done|
            @@COREDNS_UPSTREAM|192.0.2.53
            @@COREDNS_UPSTREAM|tls://192.0.2.54
            @@COREDNS_HOSTS|192.0.2.10|www.example.com
            @@COREDNS_HOSTS|192.0.2.11|api.example.com
            """;

        DnsResolverProbeResult result = CoreDnsProbe.Parse(output, Target(DnsResolverKind.CoreDns));

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Equal("1.11.3", result.Health.Version);
        Assert.Equal(150, result.Health.Queries);
        Assert.Equal(90, result.Health.CacheHits);
        Assert.Equal(10, result.Health.CacheMisses);
        Assert.Equal(90, result.Health.CacheHitPercent);
        Assert.True(result.Health.QueriesPerMinute is > 0);
        Assert.NotNull(result.Health.Uptime);
        Assert.Null(result.Health.BlockedPercent);
        Assert.Equal(2, result.Health.Upstreams.Count);
        Assert.Equal(2, result.Health.Rewrites.Count);
        Assert.Null(result.Health.Error);

        DnsResolverProbeResult timestamped = CoreDnsProbe.Parse(
            "@@COREDNS_METRIC|coredns_dns_requests_total{server=\"dns://:53\"} 42 1700000000000",
            Target(DnsResolverKind.CoreDns));
        Assert.Equal(42, timestamped.Health.Queries);
    }

    [Fact]
    public void CoreDnsParse_HandlesHttpErrorsAndMalformedMetrics()
    {
        DnsResolverProbeResult forbidden = CoreDnsProbe.Parse("""
            @@COREDNS_METRIC|curl: (22) The requested URL returned error: 403
            @@COREDNS_METRICS|done|
            """, Target(DnsResolverKind.CoreDns));
        Assert.Equal(DnsResolverStatus.PermissionDenied, forbidden.Status);
        Assert.Null(forbidden.Health.Queries);

        DnsResolverProbeResult malformed = CoreDnsProbe.Parse("""
            @@COREDNS_METRIC|coredns_dns_requests_total{server="dns://:53"} NaN
            @@COREDNS_METRIC|coredns_build_info{version="1.11.3"} not-a-number
            @@COREDNS_METRIC|coredns_cache_hits_total
            @@COREDNS_METRICS|done|
            """, Target(DnsResolverKind.CoreDns));
        Assert.Equal(DnsResolverStatus.Degraded, malformed.Status);
        Assert.Null(malformed.Health.Queries);
        Assert.Null(malformed.Health.CacheHitPercent);

        DnsResolverProbeResult noise = CoreDnsProbe.Parse("no metrics here", Target(DnsResolverKind.CoreDns));
        Assert.Equal(DnsResolverStatus.Unknown, noise.Status);
    }

    [Fact]
    public void PiHoleCommand_UsesReadOnlyChronometerAndLocalFiles()
    {
        string command = PiHoleProbe.Command(Target(DnsResolverKind.PiHole));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("pihole -c -j", command);
        Assert.Contains("/etc/pihole/custom.list", command);
        Assert.Contains("pihole-FTL.db", command);
        Assert.Contains("sqlite3 -readonly", command);
        Assert.Contains("setupVars.conf", command);
        Assert.Contains("head -c 131072", command);
        Assert.DoesNotContain("pihole -a", command);
        Assert.DoesNotContain("token", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("restartdns", command);
    }

    [Fact]
    public void PiHoleParse_ReadsJsonCountersLocalDnsAndVersion()
    {
        const string output = """
            @@PIHOLE_STATUS|ok|
            @@PIHOLE_JSON|{"dns_queries_today":5000,"ads_blocked_today":1000,"ads_percentage_today":20.0,"queries_cached":2500,"queries_per_minute":12.5,"status":"enabled"}
            @@PIHOLE_VERSIONLINE|  FTL version is v5.25.2
            @@PIHOLE_CUSTOM|192.0.2.10|www.example.com
            @@PIHOLE_CNAME|alias.example.com,www.example.com
            @@PIHOLE_UPSTREAM|192.0.2.53#53
            @@PIHOLE_DB|5000|1000
            """;

        DnsResolverProbeResult result = PiHoleProbe.Parse(output, Target(DnsResolverKind.PiHole));

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Equal("5.25.2", result.Health.Version);
        Assert.Equal(5000, result.Health.Queries);
        Assert.Equal(20, result.Health.BlockedPercent);
        Assert.Equal(50, result.Health.CacheHitPercent);
        Assert.Equal(12.5, result.Health.QueriesPerMinute);
        Assert.Equal("today", result.Health.QueryWindow);
        Assert.Single(result.Health.Upstreams);
        Assert.Equal(2, result.Health.Rewrites.Count);
        Assert.Contains(result.Health.Rewrites, r => r.Type == "CNAME" && r.Value == "www.example.com");
        Assert.Null(result.Health.Error);
    }

    [Fact]
    public void PiHoleParse_HandlesMalformedJsonPermissionAndMissingBinary()
    {
        DnsResolverProbeResult malformed = PiHoleProbe.Parse("""
            @@PIHOLE_JSON|{"dns_queries_today":
            """, Target(DnsResolverKind.PiHole));
        Assert.Equal(DnsResolverStatus.Degraded, malformed.Status);
        Assert.Null(malformed.Health.Queries);

        DnsResolverProbeResult permission = PiHoleProbe.Parse("@@PIHOLE_STATUS|permission|denied",
            Target(DnsResolverKind.PiHole));
        Assert.Equal(DnsResolverStatus.PermissionDenied, permission.Status);

        DnsResolverProbeResult unsupported = PiHoleProbe.Parse("@@PIHOLE_STATUS|unsupported|pihole was not found",
            Target(DnsResolverKind.PiHole));
        Assert.Equal(DnsResolverStatus.Unsupported, unsupported.Status);

        DnsResolverProbeResult configOnly = PiHoleProbe.Parse("""
            @@PIHOLE_CUSTOM|192.0.2.10|www.example.com
            """, Target(DnsResolverKind.PiHole));
        Assert.Equal(DnsResolverStatus.Degraded, configOnly.Status);
        Assert.Null(configOnly.Health.Queries);
        Assert.Single(configOnly.Health.Rewrites);
    }

    [Fact]
    public void AdGuardCommand_UsesOnlyLocalAllowlistedEndpointsWithoutCredentials()
    {
        string command = AdGuardHomeProbe.Command(Target(DnsResolverKind.AdGuardHome));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("http://127.0.0.1:3000/control/status", command);
        Assert.Contains("http://127.0.0.1:3000/control/stats", command);
        Assert.Contains("--max-time 5", command);
        Assert.Contains("AdGuardHome.yaml", command);
        Assert.DoesNotContain("Authorization", command);
        Assert.DoesNotContain("token=", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("users:", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("systemctl", command);
    }

    [Fact]
    public void AdGuardParse_ReadsApiCountersConfigRewritesAndIgnoresSecrets()
    {
        const string output = """
            @@ADGUARD_STATUS|ok|
            @@ADGUARD_STATUSJSON|{"version":"v0.107.52","running":true,"password":"fake-hash","users":[{"name":"admin"}]}
            @@ADGUARD_STATSJSON|{"num_dns_queries":10000,"num_blocked_filtering":2500,"token":"not-retained"}
            @@ADGUARD_VERSION|0.107.52
            @@ADGUARD_UPSTREAM|https://dns.example.com/dns-query
            @@ADGUARD_REWRITE|www.example.com|192.0.2.10
            @@ADGUARD_REWRITE|alias.example.com|www.example.com
            """;

        DnsResolverProbeResult result = AdGuardHomeProbe.Parse(output, Target(DnsResolverKind.AdGuardHome));

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Equal("0.107.52", result.Health.Version);
        Assert.Equal(10000, result.Health.Queries);
        Assert.Equal(25, result.Health.BlockedPercent);
        Assert.Single(result.Health.Upstreams);
        Assert.Equal(2, result.Health.Rewrites.Count);
        Assert.Contains(result.Health.Rewrites, r => r.Type == "CNAME");
        Assert.Null(result.Health.Error);
        Assert.DoesNotContain("fake-hash", result.Health.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("not-retained", result.Health.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void AdGuardParse_HandlesForbiddenMalformedAndConfigOnlyOutput()
    {
        DnsResolverProbeResult forbidden = AdGuardHomeProbe.Parse("""
            @@ADGUARD_STATUSJSON|curl: (22) The requested URL returned error: 403
            """, Target(DnsResolverKind.AdGuardHome));
        Assert.Equal(DnsResolverStatus.PermissionDenied, forbidden.Status);

        DnsResolverProbeResult malformed = AdGuardHomeProbe.Parse("""
            @@ADGUARD_STATUSJSON|{"version":
            """, Target(DnsResolverKind.AdGuardHome));
        Assert.Equal(DnsResolverStatus.Degraded, malformed.Status);
        Assert.Null(malformed.Health.Queries);

        DnsResolverProbeResult configOnly = AdGuardHomeProbe.Parse("""
            @@ADGUARD_VERSION|0.107.52
            @@ADGUARD_REWRITE|www.example.com|192.0.2.10
            """, Target(DnsResolverKind.AdGuardHome));
        Assert.Equal(DnsResolverStatus.Degraded, configOnly.Status);
        Assert.Null(configOnly.Health.Queries);
        Assert.Single(configOnly.Health.Rewrites);
    }

    [Fact]
    public void TechnitiumCommand_UsesConfigAndZoneProjectionWithoutApiTokens()
    {
        string command = TechnitiumProbe.Command(Target(DnsResolverKind.Technitium));

        Assert.DoesNotContain("\r", command);
        Assert.Contains("<Forwarders>", command);
        Assert.Contains("/etc/dnsconfig/dns.config", command);
        Assert.Contains("/etc/dnsconfig/zones", command);
        Assert.Contains("$ORIGIN", command);
        Assert.DoesNotContain("/api/", command);
        Assert.DoesNotContain("token", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("systemctl", command);
    }

    [Fact]
    public void TechnitiumParse_ReadsConfigForwardersAndZoneRewrites()
    {
        const string output = """
            @@TECHNITIUM_STATUS|ok|
            @@TECHNITIUM_CONFIG|present
            @@TECHNITIUM_VERSION|13.2
            @@TECHNITIUM_UPSTREAM|192.0.2.53|Udp
            @@TECHNITIUM_ZONE|www.example.com|A|192.0.2.10
            @@TECHNITIUM_ZONE|alias.example.com|CNAME|www.example.com
            @@TECHNITIUM_ZONE|bad_name.example.com|A|192.0.2.11
            """;

        DnsResolverProbeResult result = TechnitiumProbe.Parse(output, Target(DnsResolverKind.Technitium));

        Assert.Equal(DnsResolverStatus.Degraded, result.Status);
        Assert.Equal("13.2", result.Health.Version);
        Assert.Null(result.Health.Queries);
        Assert.Null(result.Health.QueriesPerMinute);
        Assert.Null(result.Health.CacheHitPercent);
        Assert.Null(result.Health.BlockedPercent);
        Assert.Single(result.Health.Upstreams);
        Assert.Equal("udp", result.Health.Upstreams[0].Protocol);
        Assert.Equal(2, result.Health.Rewrites.Count);
        Assert.DoesNotContain(result.Health.Rewrites, r => r.Name.Contains('_', StringComparison.Ordinal));
    }

    [Fact]
    public void TechnitiumParse_HandlesUnsupportedPermissionAndNoise()
    {
        Assert.Equal(DnsResolverStatus.Unsupported,
            TechnitiumProbe.Parse("@@TECHNITIUM_STATUS|unsupported|missing", Target(DnsResolverKind.Technitium)).Status);
        Assert.Equal(DnsResolverStatus.PermissionDenied,
            TechnitiumProbe.Parse("@@TECHNITIUM_STATUS|permission|denied", Target(DnsResolverKind.Technitium)).Status);
        DnsResolverProbeResult noise = TechnitiumProbe.Parse("nothing useful", Target(DnsResolverKind.Technitium));
        Assert.Equal(DnsResolverStatus.Unknown, noise.Status);
        Assert.Null(noise.Health.Queries);
    }

    [Fact]
    public void ValidatePlans_UseFixedSyntaxChecksAndNoMutation()
    {
        Assert.Contains("unbound-checkconf /etc/unbound/unbound.conf", DnsActions.Validate(DnsActionService.Unbound).Command);
        Assert.Contains("dnsmasq --test", DnsActions.Validate(DnsActionService.Dnsmasq).Command);
        Assert.Contains("caddy validate --config /etc/caddy/Caddyfile", DnsActions.Validate(DnsActionService.Caddy).Command);
        Assert.Contains("haproxy -c -f /etc/haproxy/haproxy.cfg", DnsActions.Validate(DnsActionService.Haproxy).Command);
        Assert.Contains("nginx -t -c /etc/nginx/nginx.conf", DnsActions.Validate(DnsActionService.Nginx).Command);

        foreach (DnsActionPlan plan in new[]
                 {
                     DnsActions.Validate(DnsActionService.Unbound),
                     DnsActions.Validate(DnsActionService.Dnsmasq),
                     DnsActions.Validate(DnsActionService.Caddy),
                     DnsActions.Validate(DnsActionService.Haproxy),
                     DnsActions.Validate(DnsActionService.Nginx)
                 })
        {
            Assert.True(plan.Supported);
            Assert.False(plan.RequiresConfirmation);
            Assert.DoesNotContain("reload", plan.Command, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("restart", plan.Command, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("\r", plan.Command);
        }

        foreach (DnsActionService service in new[]
                 {
                     DnsActionService.CoreDns, DnsActionService.AdGuardHome,
                     DnsActionService.PiHole, DnsActionService.Technitium
                 })
        {
            DnsActionPlan plan = DnsActions.Validate(service);
            Assert.False(plan.Supported);
            Assert.Equal("", plan.Command);
            Assert.False(string.IsNullOrWhiteSpace(plan.UnsupportedReason));
        }
    }

    [Fact]
    public void ReloadPlans_ValidateBeforeReloadAndRequireConfirmation()
    {
        DnsActionPlan unbound = DnsActions.Reload(DnsActionService.Unbound);
        Assert.True(unbound.Supported);
        Assert.True(unbound.RequiresConfirmation);
        Assert.True(unbound.Command.IndexOf("unbound-checkconf", StringComparison.Ordinal)
            < unbound.Command.IndexOf("unbound-control reload", StringComparison.Ordinal));

        DnsActionPlan dnsmasq = DnsActions.Reload(DnsActionService.Dnsmasq);
        Assert.True(dnsmasq.Command.IndexOf("dnsmasq --test", StringComparison.Ordinal)
            < dnsmasq.Command.IndexOf("systemctl reload", StringComparison.Ordinal));

        DnsActionPlan caddy = DnsActions.Reload(DnsActionService.Caddy);
        Assert.True(caddy.Command.IndexOf("caddy validate", StringComparison.Ordinal)
            < caddy.Command.IndexOf("systemctl reload", StringComparison.Ordinal));

        DnsActionPlan haproxy = DnsActions.Reload(DnsActionService.Haproxy);
        Assert.True(haproxy.Command.IndexOf("haproxy -c", StringComparison.Ordinal)
            < haproxy.Command.IndexOf("systemctl reload", StringComparison.Ordinal));

        DnsActionPlan nginx = DnsActions.Reload(DnsActionService.Nginx);
        Assert.True(nginx.Command.IndexOf("nginx -t", StringComparison.Ordinal)
            < nginx.Command.IndexOf("systemctl reload", StringComparison.Ordinal));
    }

    [Fact]
    public void FlushPlans_AreSupportedOnlyWhereACacheCommandExists()
    {
        DnsActionPlan unbound = DnsActions.FlushCache(DnsActionService.Unbound);
        Assert.True(unbound.Supported);
        Assert.Contains("unbound-control flush_zone .", unbound.Command);
        Assert.True(unbound.RequiresConfirmation);

        Assert.Contains("systemctl reload dnsmasq.service", DnsActions.FlushCache(DnsActionService.Dnsmasq).Command);
        Assert.Contains("pihole restartdns", DnsActions.FlushCache(DnsActionService.PiHole).Command);
        Assert.False(DnsActions.FlushCache(DnsActionService.CoreDns).Supported);
        Assert.False(DnsActions.FlushCache(DnsActionService.Technitium).Supported);
        Assert.False(DnsActions.FlushCache(DnsActionService.Haproxy).Supported);
    }

    [Fact]
    public void Actions_RejectInjectionWrongUnitsWrongPathsAndInvalidEnums()
    {
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, container: "dns1;reboot"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, container: "-dns1"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, container: "dns 1"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, container: "dns1", runtime: DnsResolverRuntime.Native));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, runtime: DnsResolverRuntime.Docker));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, unit: "unbound.service; reboot"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, unit: "dnsmasq.service"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, configPath: "/etc/unbound/unbound.conf; reboot"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, configPath: "/etc/passwd"));
        Assert.Throws<ArgumentException>(() => DnsActions.Reload(DnsActionService.Unbound, configPath: "/etc/unbound/../passwd"));
        Assert.Throws<ArgumentException>(() => DnsActions.Plan((DnsActionKind)99, DnsActionService.Unbound));
        Assert.Throws<ArgumentException>(() => DnsActions.Plan(DnsActionKind.Reload, (DnsActionService)99));
        Assert.Throws<ArgumentException>(() => DnsActions.Plan(DnsActionKind.Reload, DnsActionService.Unbound,
            elevation: (PrivilegeEscalationMode)99));
        Assert.Throws<ArgumentException>(() => DnsActions.Plan(DnsActionKind.Reload, DnsActionService.Unbound, unit: "unbound.service", container: "dns1", runtime: DnsResolverRuntime.Docker));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateConfigPath("/etc/unbound/unbound.conf;reboot"));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateConfigPath("/etc/unbound/$(reboot)"));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateEndpoint("evil;reboot:53"));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateEndpoint("local:99999"));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateContainer("dns-1\nreboot"));
        Assert.Throws<ArgumentException>(() => DnsResolverTargets.ValidateServiceUnit("unbound.service\nreboot"));
    }

    [Fact]
    public void ContainerActions_QuoteTheContainerAndUseDockerOrPodman()
    {
        DnsActionPlan docker = DnsActions.Reload(DnsActionService.Unbound, container: "dns1", runtime: DnsResolverRuntime.Docker);
        Assert.Contains("docker exec 'dns1' sh -c", docker.Command);
        Assert.Contains("unbound-control reload", docker.Command);
        Assert.DoesNotContain("\r", docker.Command);

        DnsActionPlan podman = DnsActions.Validate(DnsActionService.Dnsmasq);
        Assert.DoesNotContain("podman", podman.Command);
        DnsActionPlan podmanPlan = DnsActions.Plan(DnsActionKind.Validate, DnsActionService.Dnsmasq,
            container: "dns2", runtime: DnsResolverRuntime.Podman);
        Assert.Contains("podman exec 'dns2' sh -c", podmanPlan.Command);
        Assert.Contains("dnsmasq --test", podmanPlan.Command);
    }

    [Fact]
    public void ForResolver_UsesCanonicalCommandsAndIgnoresHostSuppliedConfig()
    {
        var target = new DnsResolverTarget("unbound-host-test", DnsResolverKind.Unbound, "unbound.service",
            DnsResolverSourceKind.Host, DnsResolverRuntime.Native, ServiceUnit: "unbound.service",
            Endpoint: "local:53", ConfigPath: "/etc/unbound/unbound.conf");

        DnsActionPlan plan = DnsActions.ForResolver(DnsActionKind.Reload, target);
        Assert.Contains("unbound-checkconf /etc/unbound/unbound.conf", plan.Command);
        Assert.DoesNotContain("unbound.service\nsystemctl", plan.Command);

        var container = new DnsResolverTarget("pihole-container-test", DnsResolverKind.PiHole, "pihole",
            DnsResolverSourceKind.Container, DnsResolverRuntime.Docker, ContainerId: "abc123");
        DnsActionPlan flush = DnsActions.ForResolver(DnsActionKind.FlushCache, container);
        Assert.False(flush.Supported);

        var acme = new DnsRelatedService("acme-related-test", DnsRelatedServiceKind.AcmeSh, "acme.sh",
            "acme.sh.timer", "service");
        DnsActionPlan acmePlan = DnsActions.ForRelatedService(DnsActionKind.Validate, acme);
        Assert.False(acmePlan.Supported);
        Assert.Equal(DnsActionService.AcmeSh, acmePlan.Service);
        Assert.False(string.IsNullOrWhiteSpace(acmePlan.UnsupportedReason));
    }

    [Fact]
    public void ProbeOutput_DoesNotRetainCredentialBearingUpstreamsOrErrors()
    {
        DnsResolverProbeResult result = UnboundProbe.Parse("""
            @@UNBOUND_UPSTREAM|https://user:fake@dns.example.com/dns-query
            @@UNBOUND_UPSTREAM|token=fake-token
            @@UNBOUND_STATUSLINE|error: authorization=Bearer-fake-token denied
            """, Target(DnsResolverKind.Unbound));

        Assert.Empty(result.Health.Upstreams);
        Assert.NotNull(result.Health.Error);
        Assert.DoesNotContain("fake-token", result.Health.Error!, StringComparison.Ordinal);
        Assert.Contains("[redacted]", result.Health.Error!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AllGeneratedScripts_AreLfOnlyAndPassBashSyntaxCheck()
    {
        string? bash = FindBash();
        if (bash is null) return;

        var targets = new Dictionary<string, DnsResolverTarget>
        {
            ["unbound"] = Target(DnsResolverKind.Unbound),
            ["dnsmasq"] = Target(DnsResolverKind.Dnsmasq),
            ["coredns"] = Target(DnsResolverKind.CoreDns),
            ["technitium"] = Target(DnsResolverKind.Technitium),
            ["adguard"] = Target(DnsResolverKind.AdGuardHome),
            ["pihole"] = Target(DnsResolverKind.PiHole),
            ["unbound-container"] = new DnsResolverTarget("unbound-container-test", DnsResolverKind.Unbound,
                "unbound", DnsResolverSourceKind.Container, DnsResolverRuntime.Docker, ContainerId: "dns1")
        };
        var scripts = new Dictionary<string, string>
        {
            ["discovery"] = DnsDiscovery.Command(),
            ["unbound"] = UnboundProbe.Command(targets["unbound"]),
            ["dnsmasq"] = DnsmasqProbe.Command(targets["dnsmasq"]),
            ["coredns"] = CoreDnsProbe.Command(targets["coredns"]),
            ["technitium"] = TechnitiumProbe.Command(targets["technitium"]),
            ["adguard"] = AdGuardHomeProbe.Command(targets["adguard"]),
            ["pihole"] = PiHoleProbe.Command(targets["pihole"]),
            ["unbound-container"] = UnboundProbe.Command(targets["unbound-container"]),
            ["unbound-elevated"] = UnboundProbe.Command(targets["unbound"], PrivilegeEscalationMode.SudoNoPass)
        };

        foreach (DnsActionService service in Enum.GetValues<DnsActionService>())
        {
            foreach (DnsActionKind kind in Enum.GetValues<DnsActionKind>())
            {
                DnsActionPlan plan = DnsActions.Plan(kind, service);
                if (plan.Supported) scripts[$"action-{service}-{kind}"] = plan.Command;
            }
        }
        scripts["action-unbound-container"] = DnsActions.Plan(DnsActionKind.Reload, DnsActionService.Unbound,
            "dns1", DnsResolverRuntime.Docker).Command;
        scripts["action-nginx-container"] = DnsActions.Plan(DnsActionKind.Reload, DnsActionService.Nginx,
            "proxy1", DnsResolverRuntime.Docker).Command;
        scripts["action-unbound-sudo"] = DnsActions.Plan(DnsActionKind.Reload, DnsActionService.Unbound,
            elevation: PrivilegeEscalationMode.SudoPrompt).Command;

        foreach ((string name, string script) in scripts)
        {
            Assert.DoesNotContain("\r", script);
            (bool ok, string error) = await BashSyntaxAsync(bash, script);
            Assert.True(ok, name + ": " + error);
        }
    }

    private static DnsResolverTarget Target(DnsResolverKind kind) =>
        new($"{kind}-host-test", kind, kind.ToString(), DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");

    private static string? FindBash()
    {
        string[] candidates =
        [
            @"C:\Program Files\Git\bin\bash.exe",
            @"C:\Program Files\Git\usr\bin\bash.exe",
            "bash", // after Git's: on Windows this can be the Linux subsystem, which knows no C:\ paths
            "/bin/bash"
        ];
        foreach (string candidate in candidates)
        {
            try
            {
                using Process? process = Process.Start(new ProcessStartInfo(candidate, "-c \"exit 0\"")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                if (process is null) continue;
                process.WaitForExit(5000);
                if (process.ExitCode == 0) return candidate;
            }
            catch (Exception)
            {
            }
        }
        return null;
    }

    private static async Task<(bool Ok, string Error)> BashSyntaxAsync(string bash, string script)
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "dns-bash-syntax");
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".sh");
        await File.WriteAllTextAsync(file, script.Replace("\r\n", "\n"), TestContext.Current.CancellationToken);
        try
        {
            var info = new ProcessStartInfo(bash)
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            info.ArgumentList.Add("-n");
            info.ArgumentList.Add(file.Replace('\\', '/'));
            using Process process = Process.Start(info)!;
            string error = await process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
            await process.WaitForExitAsync(TestContext.Current.CancellationToken);
            return (process.ExitCode == 0, error);
        }
        finally
        {
            File.Delete(file);
        }
    }

    private sealed class FakeDnsClient(DnsQueryResult result) : IDnsQueryClient
    {
        public Task<DnsQueryResult> QueryAsync(string name, string type, string? resolver = null, CancellationToken ct = default) =>
            Task.FromResult(result);
    }
}
