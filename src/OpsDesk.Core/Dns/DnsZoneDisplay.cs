using System.Globalization;

namespace OpsDesk.Core.Dns;

/// <summary>Display helpers shared by the records table and snapshot tools.</summary>
public static class DnsZoneDisplay
{
    public static string RelativeName(DnsRecordInfo record) => RelativeName(record.Name, record.ZoneName);

    /// <summary>One source of truth for the records-table Proxy column.</summary>
    public static string ProxySymbol(DnsRecordInfo record) => record.Proxied ? "☁" : "○";

    public static string ProxyWord(DnsRecordInfo record) => record.Proxied ? "proxied" : "DNS only";

    public static string RelativeName(string? name, string? zone)
    {
        string value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        string domain = (zone ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value is "" or "@") return "@";
        if (domain.Length > 0 && value == domain) return "@";
        if (domain.Length > 0 && value.EndsWith("." + domain, StringComparison.Ordinal)) return value[..^(domain.Length + 1)];
        return value;
    }

    public static string Fqdn(DnsRecordInfo record)
    {
        string name = record.Name.Trim().TrimEnd('.').ToLowerInvariant();
        if (name is "@" or "") name = record.ZoneName.TrimEnd('.').ToLowerInvariant();
        else if (!name.EndsWith("." + record.ZoneName.TrimEnd('.').ToLowerInvariant(), StringComparison.Ordinal)
                 && !string.Equals(name, record.ZoneName.TrimEnd('.').ToLowerInvariant(), StringComparison.Ordinal))
            name += "." + record.ZoneName.TrimEnd('.').ToLowerInvariant();
        return name + ".";
    }

    public static string Ttl(int ttl) => ttl switch
    {
        <= 0 => "auto",
        1 => "auto",
        < 60 => ttl.ToString(CultureInfo.InvariantCulture) + "s",
        < 3600 => (ttl / 60).ToString(CultureInfo.InvariantCulture) + "m",
        < 86400 => (ttl / 3600).ToString(CultureInfo.InvariantCulture) + "h",
        _ => (ttl / 86400).ToString(CultureInfo.InvariantCulture) + "d"
    };

    /// <summary>Short semantic label for TXT values and common record types.</summary>
    public static string Label(DnsRecordInfo record)
    {
        if (record.Type == "TXT")
        {
            string text = DnsEmailRecords.Unquote(record.Content);
            if (text.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)) return "SPF";
            if (text.StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase)) return "DMARC";
            if (text.Contains("v=DKIM1", StringComparison.OrdinalIgnoreCase)) return "DKIM";
            if (text.StartsWith("v=STSv1", StringComparison.OrdinalIgnoreCase)) return "MTA-STS";
            if (text.StartsWith("v=TLSRPTv1", StringComparison.OrdinalIgnoreCase)) return "TLS-RPT";
        }

        return record.Type;
    }

    public static bool IsLong(DnsRecordInfo record) => record.Content.Length > 64;

    public static string DkimBits(DnsRecordInfo record)
    {
        if (Label(record) != "DKIM") return "";
        DnsEmailRecords.DkimAnalysis dkim = DnsEmailRecords.AnalyzeDkim([record.Content]);
        return dkim.Bits > 0 ? $"{dkim.Bits}-bit {dkim.KeyType}" : dkim.State;
    }
}

/// <summary>Gathers live DNS answers for one zone with bounded queries. Read-only.</summary>
public static class DnsZoneProbeBuilder
{
    private static readonly string[] DefaultSelectors = ["default", "google", "selector1", "selector2", "k1"];
    private static readonly string[] DefaultResolvers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];

    public static async Task<DnsZoneProbe> BuildAsync(
        DnsZoneInfo zone,
        IReadOnlyList<DnsRecordInfo> records,
        IDnsQueryClient dns,
        CancellationToken ct = default,
        IReadOnlyList<string>? resolvers = null)
    {
        IReadOnlyList<string> useResolvers = resolvers is { Count: > 0 } ? resolvers : DefaultResolvers;
        string name = zone.Name.TrimEnd('.').ToLowerInvariant();
        List<string> ns = [];
        List<string> caa = [];
        List<string> spf = [];
        List<string> dmarc = [];
        var dkim = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var targets = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        bool dnssec = false;

        try
        {
            ns = await QueryValues(dns, name, "NS", useResolvers, ct).ConfigureAwait(false);
            caa = await QueryValues(dns, name, "CAA", useResolvers, ct).ConfigureAwait(false);
            spf = await QueryValues(dns, name, "TXT", useResolvers, ct).ConfigureAwait(false);
            dmarc = await QueryValues(dns, "_dmarc." + name, "TXT", useResolvers, ct).ConfigureAwait(false);
            dnssec = (await dns.QueryAsync(name, "DS", null, ct).ConfigureAwait(false)).Answers.Count > 0
                || (await dns.QueryAsync(name, "DNSKEY", null, ct).ConfigureAwait(false)).Answers.Count > 0;

            List<string> selectors = [.. DefaultSelectors];
            foreach (DnsRecordInfo txt in records.Where(r => r.Type == "TXT" && r.Name.Contains("_domainkey", StringComparison.OrdinalIgnoreCase)))
            {
                string selector = RelativeFirstLabel(txt.Name, name);
                if (selector.Length > 0 && !selectors.Contains(selector, StringComparer.OrdinalIgnoreCase)) selectors.Add(selector);
            }

            foreach (string selector in selectors.Take(10))
            {
                List<string> values = await QueryValues(dns, selector + "._domainkey." + name, "TXT", useResolvers, ct).ConfigureAwait(false);
                dkim[selector] = values.Count > 0 ? values : ["missing"];
            }

            foreach (DnsRecordInfo targetRecord in records.Where(r => r.Type is "MX" or "CNAME").Take(20))
            {
                string target = targetRecord.Type == "MX"
                    ? targetRecord.Content.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.TrimEnd('.') ?? ""
                    : targetRecord.Content.Trim().TrimEnd('.');
                if (target.Length == 0 || targets.ContainsKey(target)) continue;
                List<string> addresses = [];
                addresses.AddRange(await QueryValues(dns, target, "A", useResolvers, ct).ConfigureAwait(false));
                addresses.AddRange(await QueryValues(dns, target, "AAAA", useResolvers, ct).ConfigureAwait(false));
                if (addresses.Count == 0)
                    addresses.AddRange(await QueryValues(dns, target, "CNAME", useResolvers, ct).ConfigureAwait(false));
                targets[target] = addresses;
            }

            return new DnsZoneProbe(ns, zone.NameServers, caa, spf, dmarc, dkim, dnssec, targets);
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            return new DnsZoneProbe(ns, zone.NameServers, caa, spf, dmarc, dkim, dnssec, targets, false);
        }
    }

    private static async Task<List<string>> QueryValues(IDnsQueryClient dns, string name, string type, IReadOnlyList<string> resolvers, CancellationToken ct)
    {
        List<string> values = [];
        foreach (string resolver in resolvers)
        {
            DnsQueryResult result = await dns.QueryAsync(name, type, resolver, ct).ConfigureAwait(false);
            foreach (string value in result.Answers.Where(a => string.Equals(a.Type, type, StringComparison.OrdinalIgnoreCase))
                         .Select(a => a.Data.Trim()).Where(v => v.Length > 0))
                if (!values.Contains(value, StringComparer.OrdinalIgnoreCase)) values.Add(value);
        }

        return values;
    }

    private static string RelativeFirstLabel(string recordName, string zone)
    {
        string relative = DnsZoneDisplay.RelativeName(recordName, zone);
        int dot = relative.IndexOf('.');
        return dot > 0 ? relative[..dot] : relative;
    }
}
