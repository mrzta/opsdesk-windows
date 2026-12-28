namespace OpsDesk.Core.Dns;

/// <summary>Read-only recommended Terraform snippets for common DNS findings. Users copy them into their IaC repo.</summary>
public static class DnsZoneFixes
{

    public static string? RecommendedFor(DnsZoneIssue issue, DnsZoneInfo zone, IReadOnlyList<DnsRecordInfo> records) =>
        DnsCore.Call("zoneFix", new()
        {
            ["issueId"] = issue.Id,
            ["zone"] = DnsCore.Node(zone, DnsCoreJson.Default.DnsZoneInfo),
            ["records"] = DnsCore.Node(records, DnsCoreJson.Default.IReadOnlyListDnsRecordInfo)
        }, DnsCoreJson.Default.String);
}
