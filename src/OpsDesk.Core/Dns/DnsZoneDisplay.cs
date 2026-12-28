namespace OpsDesk.Core.Dns;

/// <summary>Display helpers shared by the records table and snapshot tools.</summary>
public static class DnsZoneDisplay
{
    public static string RelativeName(DnsRecordInfo record) => RelativeName(record.Name, record.ZoneName);

    /// <summary>One source of truth for the records-table Proxy column.</summary>
    public static string ProxySymbol(DnsRecordInfo record) => record.Proxied ? "☁" : "○";

    public static string RelativeName(string? name, string? zone) =>
        DnsCore.Text("relativeName", new() { ["name"] = name, ["zone"] = zone });

    public static string Fqdn(DnsRecordInfo record) =>
        DnsCore.Text("fqdn", new() { ["name"] = record.Name, ["zone"] = record.ZoneName });

    public static string Ttl(int ttl) => DnsCore.Text("ttl", new() { ["value"] = ttl });

    /// <summary>Short semantic label for TXT values and common record types.</summary>
    public static string Label(DnsRecordInfo record) =>
        DnsCore.Text("recordLabel", new() { ["type"] = record.Type, ["content"] = record.Content });

    public static bool IsLong(DnsRecordInfo record) => record.Content.Length > 64;

    public static string DkimBits(DnsRecordInfo record) =>
        DnsCore.Text("dkimBits", new() { ["type"] = record.Type, ["content"] = record.Content });
}

/// <summary>Gathers live DNS answers for one zone with bounded queries. Read-only.</summary>
public static class DnsZoneProbeBuilder
{
    public static async Task<DnsZoneProbe> BuildAsync(
        DnsZoneInfo zone,
        IReadOnlyList<DnsRecordInfo> records,
        IDnsQueryClient dns,
        CancellationToken ct = default,
        IReadOnlyList<string>? resolvers = null)
    {
        DnsZoneProbeData found = await DnsCore.RunAsync(
            "zoneProbe",
            new()
            {
                ["zone"] = DnsCore.Node(zone, DnsCoreJson.Default.DnsZoneInfo),
                ["records"] = DnsCore.Node(records, DnsCoreJson.Default.IReadOnlyListDnsRecordInfo),
                ["resolvers"] = DnsCore.Strings(resolvers)
            },
            DnsCoreJson.Default.DnsZoneProbeData,
            query => dns.QueryAsync(query.Name, query.Type, query.Resolver, ct),
            fetch: null,
            keepPartial: true).ConfigureAwait(false);
        return new(found.PublicNameServers, zone.NameServers, found.Caa, found.Spf, found.Dmarc,
            DnsNamedValues.ToDictionary(found.Dkim), found.DnssecPresent,
            DnsNamedValues.ToDictionary(found.TargetAddresses), found.QuerySucceeded);
    }
}
