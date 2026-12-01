namespace OpsDesk.Core.Dns;

/// <summary>Read-only recommended Terraform snippets for common DNS findings. Users copy them into their IaC repo.</summary>
public static class DnsZoneFixes
{
    public static string CaaTerraform(string zoneId, string domain, string ca = "letsencrypt.org")
    {
        string safeZone = TerraformString(zoneId);
        string safeCa = TerraformString(ca);
        return $$"""
            resource "cloudflare_record" "caa_issue" {
              zone_id = {{safeZone}}
              name    = "@"
              type    = "CAA"
              ttl     = 1

              data {
                flags = 0
                tag   = "issue"
                value = {{safeCa}}
              }
            }

            resource "cloudflare_record" "caa_issuewild" {
              zone_id = {{safeZone}}
              name    = "@"
              type    = "CAA"
              ttl     = 1

              data {
                flags = 0
                tag   = "issuewild"
                value = {{safeCa}}
              }
            }
            """;
    }

    /// <summary>Keeps the existing rua tag when the current DMARC record has one.</summary>
    public static string DmarcTerraform(string zoneId, string domain, string? currentDmarc)
    {
        Dictionary<string, string> tags = currentDmarc is { Length: > 0 } ? DnsEmailRecords.ParseTags(currentDmarc) : [];
        string rua = tags.TryGetValue("rua", out string? existing) && existing.Length > 0
            ? existing
            : "mailto:postmaster@" + domain.TrimEnd('.');
        string value = $"v=DMARC1; p=quarantine; rua={rua}";
        return $$"""
            resource "cloudflare_record" "dmarc" {
              zone_id = {{TerraformString(zoneId)}}
              name    = "_dmarc"
              type    = "TXT"
              value   = {{TerraformString(value)}}
              ttl     = 1
            }
            """;
    }

    public static string? RecommendedFor(DnsZoneIssue issue, DnsZoneInfo zone, IReadOnlyList<DnsRecordInfo> records)
    {
        if (issue.Id == "caa-missing") return CaaTerraform(zone.Id, zone.Name);
        if (issue.Id == "dmarc-none")
        {
            string? current = records.Where(r => r.Type == "TXT" && r.Name.StartsWith("_dmarc", StringComparison.OrdinalIgnoreCase))
                .Select(r => r.Content).FirstOrDefault();
            return DmarcTerraform(zone.Id, zone.Name, current);
        }
        return null;
    }

    private static string TerraformString(string value)
    {
        string escaped = value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal).Replace("\r", "", StringComparison.Ordinal);
        return "\"" + escaped + "\"";
    }
}
