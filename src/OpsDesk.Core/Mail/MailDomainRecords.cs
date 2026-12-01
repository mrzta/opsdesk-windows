using System.Net;
using System.Text;

namespace OpsDesk.Core.Mail;

/// <summary>The full DNS record set a mail domain needs. Read-only guidance: records are shown and copied, never pushed to a DNS provider.</summary>
public static class MailDomainRecords
{
    public static IReadOnlyList<GeneratedDnsRecord> Build(string domain, string? mailHost, string? serverIp, DkimKeyInfo? dkim)
    {
        domain = MailValidation.ValidateDomain(domain.Trim());
        string host = string.IsNullOrWhiteSpace(mailHost) ? "mail." + domain : MailValidation.ValidateDomain(mailHost.Trim());
        bool ipOk = IPAddress.TryParse(serverIp, out IPAddress? ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        var list = new List<GeneratedDnsRecord>();

        list.Add(Make(domain, "@", "MX", $"10 {host}.", ["Priority 10. Points inbound mail at your server."]));

        if (ipOk)
            list.Add(Make(host, host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase) ? host[..^(domain.Length + 1)] : host, "A", ip!.ToString(),
                ["The mail host name must resolve to the server."]));
        else
            list.Add(new GeneratedDnsRecord(host, "A", "<server-public-ip>", "", ["Server address is not a literal IPv4 address; fill in the public IP."]));

        SpfPolicyConfig spf = new(domain, AllowMx: true, AllowA: false, ipOk ? [ip!.ToString()] : [], [], [], "~all");
        list.Add(MailDnsAuth.BuildSpfRecord(spf));

        if (dkim is not null && !string.IsNullOrWhiteSpace(dkim.PublicKeyTxt))
            list.Add(Make($"{dkim.Selector}._domainkey.{domain}", $"{dkim.Selector}._domainkey", "TXT", $"v=DKIM1; k=rsa; p={dkim.PublicKeyTxt}", []));
        else
            list.Add(new GeneratedDnsRecord($"mail._domainkey.{domain}", "TXT", "", "", ["No DKIM key yet: generate one on the Email Auth tab, then this record appears here."]));

        list.Add(MailDnsAuth.BuildDmarcRecord(new DmarcPolicyConfig(domain, "none", null, 100, "r", "r", $"postmaster@{domain}", null)));

        list.Add(Make($"autoconfig.{domain}", "autoconfig", "CNAME", host + ".", ["Optional: lets Thunderbird find the server settings."]));
        list.Add(Make($"autodiscover.{domain}", "autodiscover", "CNAME", host + ".", ["Optional: lets Outlook find the server settings."]));
        return list;
    }

    private static GeneratedDnsRecord Make(string fqdn, string name, string type, string value, IReadOnlyList<string> warnings)
    {
        string zone = fqdn.Contains("._domainkey", StringComparison.Ordinal) ? fqdn[(fqdn.IndexOf("._domainkey.", StringComparison.Ordinal) + 12)..]
            : name == "@" ? fqdn : fqdn.Length > name.Length + 1 && fqdn.StartsWith(name + ".", StringComparison.OrdinalIgnoreCase) ? fqdn[(name.Length + 1)..] : fqdn;
        var sb = new StringBuilder();
        sb.Append($"resource \"cloudflare_record\" \"{Slug(type + "_" + name + "_" + zone)}\" {{\n");
        sb.Append($"  zone_name = \"{zone}\"\n  name      = \"{name}\"\n  type      = \"{type}\"\n");
        string tfValue = type == "MX" ? value[(value.IndexOf(' ') + 1)..] : value;
        sb.Append($"  value     = \"{tfValue.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("$", "$$")}\"\n");
        if (type == "MX") sb.Append("  priority  = 10\n");
        sb.Append("  ttl       = 3600\n}");
        return new GeneratedDnsRecord(fqdn, type, value, sb.ToString(), warnings);
    }

    private static string Slug(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in s.ToLowerInvariant()) sb.Append(char.IsAsciiLetterOrDigit(c) ? c : '_');
        return sb.ToString().Trim('_');
    }
}
