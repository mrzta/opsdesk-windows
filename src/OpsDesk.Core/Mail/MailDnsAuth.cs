using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Mail;

public static partial class MailDnsAuth
{
    [GeneratedRegex("\"([^\"]*)\"")]
    private static partial Regex QuotedChunkRx();

    public static string JoinTxtChunks(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
            return string.Empty;
        MatchCollection matches = QuotedChunkRx().Matches(raw);
        if (matches.Count == 0)
            return raw.Trim().Trim('"').Trim();
        var sb = new StringBuilder();
        foreach (Match m in matches)
            sb.Append(m.Groups[1].Value);
        return sb.ToString();
    }

    private static string NormalizeDmarcPolicy(string? value, string label, bool allowEmpty)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            if (allowEmpty)
                return string.Empty;
            throw new ArgumentException($"{label} cannot be empty.", label);
        }
        string lower = value.Trim().ToLowerInvariant();
        if (lower is not ("none" or "quarantine" or "reject"))
            throw new ArgumentException($"{label} must be one of none, quarantine, reject.", label);
        return lower;
    }

    private static string NormalizeAlignment(string? value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "r";
        string lower = value.Trim().ToLowerInvariant();
        if (lower is not ("r" or "s"))
            throw new ArgumentException($"{label} must be 'r' or 's'.", label);
        return lower;
    }

    private static string? NormalizeRuaRuf(string? value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        string trimmed = value.Trim();
        if (trimmed.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed[7..];
        string email = MailValidation.ValidateEmail(trimmed.Trim());
        return "mailto:" + email;
    }

    private static string TerraformEscape(string value) =>
        value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("$", "$$");

    private static string TerraformName(string prefix, string domain)
    {
        var sb = new StringBuilder(prefix);
        foreach (char c in domain.ToLowerInvariant())
            sb.Append(char.IsAsciiLetterOrDigit(c) ? c : '_');
        string name = sb.ToString();
        while (name.Contains("__", StringComparison.Ordinal))
            name = name.Replace("__", "_", StringComparison.Ordinal);
        return name.Trim('_');
    }

    public static GeneratedDnsRecord BuildDmarcRecord(DmarcPolicyConfig cfg)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        string domain = MailValidation.ValidateDomain(cfg.Domain.Trim());
        string policy = NormalizeDmarcPolicy(cfg.Policy, "Policy", allowEmpty: false);
        string spolicy = NormalizeDmarcPolicy(cfg.SubdomainPolicy, "SubdomainPolicy", allowEmpty: true);
        int pct = Math.Clamp(cfg.Percent, 0, 100);
        string adkim = NormalizeAlignment(cfg.Adkim, "Adkim");
        string aspf = NormalizeAlignment(cfg.Aspf, "Aspf");
        string? rua = NormalizeRuaRuf(cfg.RuaEmail, "RuaEmail");
        string? ruf = NormalizeRuaRuf(cfg.RufEmail, "RufEmail");

        var parts = new List<string> { "v=DMARC1", $"p={policy}" };
        if (spolicy.Length > 0)
            parts.Add($"sp={spolicy}");
        if (pct != 100)
            parts.Add($"pct={pct}");
        if (adkim == "s")
            parts.Add("adkim=s");
        if (aspf == "s")
            parts.Add("aspf=s");
        if (rua is not null)
            parts.Add($"rua={rua}");
        if (ruf is not null)
            parts.Add($"ruf={ruf}");
        string recordValue = string.Join("; ", parts);

        var warnings = new List<string>();
        if (policy == "none")
            warnings.Add("DMARC policy is none (monitoring only): no action is taken on failing mail.");
        if (rua is null)
            warnings.Add("No rua address: aggregate reports will not be sent.");
        if (pct < 100)
            warnings.Add($"Policy applies to only {pct}% of mail (pct={pct}).");

        string host = "_dmarc." + domain;
        string terraform =
            $"resource \"cloudflare_record\" \"{TerraformName("dmarc_", domain)}\" {{\n" +
            $"  zone_name = \"{TerraformEscape(domain)}\"\n" +
            $"  name      = \"_dmarc\"\n" +
            $"  type      = \"TXT\"\n" +
            $"  value     = \"{TerraformEscape(recordValue)}\"\n" +
            $"  ttl       = 3600\n" +
            $"}}";
        return new GeneratedDnsRecord(host, "TXT", recordValue, terraform, warnings);
    }

    private static string ValidateSpfIpEntry(string entry, bool wantV4, string label)
    {
        if (string.IsNullOrWhiteSpace(entry))
            throw new ArgumentException($"{label} cannot be empty.", label);
        if (entry.Any(c => c == '\0' || char.IsControl(c) || c is '\r' or '\n'))
            throw new ArgumentException($"{label} contains invalid characters.", label);
        string trimmed = entry.Trim();
        if (trimmed.StartsWith('-'))
            throw new ArgumentException($"{label} cannot start with '-'.", label);

        string addrText = trimmed;
        int maxPrefix = wantV4 ? 32 : 128;
        if (trimmed.Contains('/'))
        {
            string[] halves = trimmed.Split('/');
            if (halves.Length != 2)
                throw new ArgumentException($"{label} '{entry}' is not a valid CIDR.", label);
            addrText = halves[0].Trim();
            string prefixText = halves[1].Trim();
            if (!int.TryParse(prefixText, out int prefix) || prefix < 0 || prefix > maxPrefix)
                throw new ArgumentException($"{label} '{entry}' has an invalid prefix length.", label);
            if (string.IsNullOrWhiteSpace(addrText))
                throw new ArgumentException($"{label} '{entry}' is not a valid IP address.", label);
        }
        if (!IPAddress.TryParse(addrText, out IPAddress? addr))
            throw new ArgumentException($"{label} '{entry}' is not a valid IP address.", label);
        if (addrText.Contains('%'))
            throw new ArgumentException($"{label} '{entry}' must not contain a scope id.", label);
        bool isV4 = addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        if (wantV4 != isV4)
            throw new ArgumentException($"{label} '{entry}' is not a valid {(wantV4 ? "IPv4" : "IPv6")} address.", label);
        if (isV4 && addrText.Split('.').Length != 4)
            throw new ArgumentException($"{label} '{entry}' must use four dotted octets.", label);
        return trimmed.Contains('/') ? addr + "/" + trimmed.Split('/')[1].Trim() : addr.ToString();
    }

    public static GeneratedDnsRecord BuildSpfRecord(SpfPolicyConfig cfg)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        string domain = MailValidation.ValidateDomain(cfg.Domain.Trim());

        var ip4 = new List<string>();
        foreach (string raw in cfg.Ip4 ?? [])
            ip4.Add(ValidateSpfIpEntry(raw, wantV4: true, "Ip4"));

        var ip6 = new List<string>();
        foreach (string raw in cfg.Ip6 ?? [])
            ip6.Add(ValidateSpfIpEntry(raw, wantV4: false, "Ip6"));

        var includes = new List<string>();
        foreach (string raw in cfg.Includes ?? [])
            includes.Add(MailValidation.ValidateDomain(raw.Trim()));

        bool defaultedQualifier = string.IsNullOrWhiteSpace(cfg.AllQualifier);
        string qualifier = defaultedQualifier ? "~all" : cfg.AllQualifier.Trim();
        if (qualifier is not ("~all" or "-all" or "+all" or "?all"))
            throw new ArgumentException("AllQualifier must be one of ~all, -all, +all, ?all.", nameof(cfg));

        var parts = new List<string> { "v=spf1" };
        if (cfg.AllowMx)
            parts.Add("mx");
        if (cfg.AllowA)
            parts.Add("a");
        parts.AddRange(ip4.Select(x => "ip4:" + x));
        parts.AddRange(ip6.Select(x => "ip6:" + x));
        parts.AddRange(includes.Select(x => "include:" + x));
        parts.Add(qualifier);
        string recordValue = string.Join(' ', parts);

        int lookupCount = (cfg.AllowMx ? 1 : 0) + (cfg.AllowA ? 1 : 0) + includes.Count;

        var warnings = new List<string>();
        if (lookupCount > 10)
            warnings.Add($"SPF requires {lookupCount} DNS lookups, exceeding the RFC 7208 limit of 10 - messages may fail SPF.");
        if (qualifier == "+all")
            warnings.Add("SPF uses +all: authorizes the whole internet to send as this domain.");
        if (defaultedQualifier)
            warnings.Add("No all qualifier specified; defaulted to ~all (softfail).");

        string terraform =
            $"resource \"cloudflare_record\" \"{TerraformName("spf_", domain)}\" {{\n" +
            $"  zone_name = \"{TerraformEscape(domain)}\"\n" +
            $"  name      = \"@\"\n" +
            $"  type      = \"TXT\"\n" +
            $"  value     = \"{TerraformEscape(recordValue)}\"\n" +
            $"  ttl       = 3600\n" +
            $"}}";
        return new GeneratedDnsRecord(domain, "TXT", recordValue, terraform, warnings);
    }

    public static (string? Policy, int Pct, bool HasRua) ParseDmarcRecord(string? txt)
    {
        if (string.IsNullOrWhiteSpace(txt))
            return (null, 100, false);
        string? policy = null;
        int pct = 100;
        bool hasRua = false;
        foreach (string rawTag in txt.Split(';'))
        {
            string tag = rawTag.Trim();
            if (tag.Length == 0)
                continue;
            int eq = tag.IndexOf('=');
            if (eq <= 0)
                continue;
            string key = tag[..eq].Trim().ToLowerInvariant();
            string val = tag[(eq + 1)..].Trim();
            switch (key)
            {
                case "p" when val.Length > 0:
                    policy = val.ToLowerInvariant();
                    break;
                case "pct":
                    if (int.TryParse(val, out int parsed))
                        pct = Math.Clamp(parsed, 0, 100);
                    break;
                case "rua" when val.Length > 0:
                    hasRua = true;
                    break;
            }
        }
        return (policy, pct, hasRua);
    }

    public static (bool IsSpf, int LookupCount, bool HasPlusAll, string? Redirect) ParseSpfRecord(string? txt)
    {
        if (string.IsNullOrWhiteSpace(txt))
            return (false, 0, false, null);
        string trimmed = txt.Trim().Trim('"').Trim();
        if (!trimmed.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase))
            return (false, 0, false, null);

        int lookups = 0;
        bool hasPlusAll = false;
        string? redirect = null;

        string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 1; i < tokens.Length; i++)
        {
            string token = tokens[i].Trim().Trim('"').Trim('\'');
            if (token.Length == 0)
                continue;
            char qualifier = '+';
            string body = token;
            if (body is ['+' or '-' or '~' or '?', ..])
            {
                qualifier = body[0];
                body = body[1..];
            }
            int eq = body.IndexOf('=');
            if (eq >= 0)
            {
                string lhs = body[..eq].Trim().ToLowerInvariant();
                string rhs = body[(eq + 1)..].Trim().Trim('"').Trim();
                if (lhs == "redirect")
                {
                    lookups++;
                    redirect ??= rhs.Length > 0 ? rhs : null;
                }
                else if (lhs == "exp")
                {
                    lookups++;
                }
                continue;
            }
            string name = body.ToLowerInvariant();
            int cut = name.IndexOfAny([':', '/']);
            if (cut >= 0)
                name = name[..cut];
            switch (name)
            {
                case "include":
                case "mx":
                case "a":
                case "ptr":
                case "exists":
                    lookups++;
                    break;
                case "all":
                    if (qualifier == '+')
                        hasPlusAll = true;
                    break;
            }
        }
        return (true, lookups, hasPlusAll, redirect);
    }

    public static string BuildDnsVerifyProbe(string domain, string? dkimSelector, string? serverIp)
    {
        string safeDomain = MailValidation.ValidateDomain(domain.Trim());
        string? selector = string.IsNullOrWhiteSpace(dkimSelector) ? null : MailValidation.ValidateDkimSelector(dkimSelector.Trim());
        string? ip = null;
        if (!string.IsNullOrWhiteSpace(serverIp))
        {
            string candidate = serverIp.Trim();
            if (!IPAddress.TryParse(candidate, out _) || candidate.Contains('%'))
                throw new ArgumentException($"Invalid server IP '{serverIp}'.", nameof(serverIp));
            ip = candidate;
        }

        // dig has no safe "--" separator, so a leading '-' must never reach it.
        if (safeDomain.StartsWith('-') || (selector is not null && selector.StartsWith('-')))
            throw new ArgumentException("DNS names cannot start with '-'.", nameof(domain));

        string qDomain = RemoteActionCommands.ShellQuote(safeDomain);
        string qDmarc = RemoteActionCommands.ShellQuote("_dmarc." + safeDomain);
        string qMtasts = RemoteActionCommands.ShellQuote("_mta-sts." + safeDomain);

        var sb = new StringBuilder();
        sb.Append("export LC_ALL=C LANG=C;\n");
        sb.Append($"echo \"@@DNS|MX|$(dig +short MX {qDomain} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        sb.Append($"echo \"@@DNS|TXT|$(dig +short TXT {qDomain} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        sb.Append($"echo \"@@DNS|DMARC|$(dig +short TXT {qDmarc} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        if (selector is not null)
        {
            string qDkim = RemoteActionCommands.ShellQuote(selector + "._domainkey." + safeDomain);
            sb.Append($"echo \"@@DNS|DKIM|$(dig +short TXT {qDkim} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        }
        sb.Append($"echo \"@@DNS|MTASTS|$(dig +short TXT {qMtasts} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        if (ip is not null)
        {
            string qIp = RemoteActionCommands.ShellQuote(ip);
            // "-x" consumes the next argument as its address, so a "--" here would be taken as the address.
            sb.Append($"echo \"@@DNS|PTR|$(dig +short -x {qIp} 2>/dev/null | tr '\\n' ' ' || echo none)\"\n");
        }
        string script = sb.ToString().Replace("\r\n", "\n");
        return script;
    }

    private static string? PayloadFor(IReadOnlyDictionary<string, string> map, string kind) =>
        map.TryGetValue(kind, out string? v) ? v : null;

    private static bool IsMissing(string? payload) =>
        string.IsNullOrWhiteSpace(payload) || payload.Trim() == "none";

    private static string? ExtractDkimP(string dkimRecord)
    {
        foreach (string rawTag in dkimRecord.Split(';'))
        {
            string tag = rawTag.Trim();
            int eq = tag.IndexOf('=');
            if (eq <= 0)
                continue;
            if (tag[..eq].Trim().Equals("p", StringComparison.OrdinalIgnoreCase))
                return tag[(eq + 1)..];
        }
        return null;
    }

    /// <summary>Key material of a local DKIM file: the p= value of a BIND-style .txt, or the whole text when it has no p= tag.</summary>
    private static string LocalDkimKey(string text)
    {
        int p = text.IndexOf("p=", StringComparison.OrdinalIgnoreCase);
        if (p < 0)
            return NormKey(text);
        var sb = new StringBuilder();
        for (int i = p + 2; i < text.Length; i++)
        {
            char c = text[i];
            if (c is ';' or ')')
                break;
            if (char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=')
                sb.Append(c);
        }
        return sb.ToString();
    }

    private static string NormKey(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
            if (!char.IsWhiteSpace(c))
                sb.Append(c);
        return sb.ToString();
    }

    public static MailDnsAudit EvaluateDnsAudit(string domain, string probeOutput, DkimKeyInfo? localDkim)
    {
        string safeDomain = MailValidation.ValidateDomain(domain.Trim());
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in (probeOutput ?? string.Empty).Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            if (!line.StartsWith("@@DNS|", StringComparison.Ordinal))
                continue;
            string[] f = line.Split('|', 3);
            if (f.Length < 3)
                continue;
            string kind = f[1].Trim().ToUpperInvariant();
            string payload = f[2];
            if (kind is "MX" or "TXT" or "DMARC" or "DKIM" or "MTASTS" or "PTR")
                map[kind] = payload.Trim();
        }

        string? mxPayload = PayloadFor(map, "MX");
        var mxRecords = new List<string>();
        bool hasMx = false;
        if (!IsMissing(mxPayload))
        {
            string[] toks = mxPayload!.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < toks.Length; i += 2)
            {
                if (i + 1 < toks.Length)
                    mxRecords.Add(toks[i].Trim() + " " + toks[i + 1].Trim());
                else
                    mxRecords.Add(toks[i].Trim());
            }
            hasMx = mxRecords.Count > 0;
        }

        string? txtPayload = PayloadFor(map, "TXT");
        string? spfRecord = null;
        if (!IsMissing(txtPayload))
        {
            MatchCollection chunks = QuotedChunkRx().Matches(txtPayload!);
            if (chunks.Count > 0)
            {
                for (int i = 0; i < chunks.Count; i++)
                {
                    string candidate = chunks[i].Groups[1].Value.Trim();
                    if (candidate.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!candidate.Contains("all", StringComparison.OrdinalIgnoreCase) && i + 1 < chunks.Count)
                            candidate += chunks[i + 1].Groups[1].Value;
                        spfRecord = candidate.Trim();
                        break;
                    }
                }
                if (spfRecord is null)
                {
                    string joined = JoinTxtChunks(txtPayload);
                    int idx = joined.IndexOf("v=spf1", StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0)
                        spfRecord = joined[idx..].Trim();
                }
            }
            else
            {
                string flat = txtPayload!.Trim().Trim('"').Trim();
                if (flat.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase))
                    spfRecord = flat;
            }
        }
        var spfParsed = ParseSpfRecord(spfRecord);
        int spfLookups = spfParsed.IsSpf ? spfParsed.LookupCount : 0;

        string? dmarcPayload = PayloadFor(map, "DMARC");
        string? dmarcRecord = null;
        string? dmarcPolicy = null;
        int dmarcPct = 100;
        if (!IsMissing(dmarcPayload))
        {
            string joined = JoinTxtChunks(dmarcPayload);
            if (joined.Contains("v=DMARC1", StringComparison.OrdinalIgnoreCase))
            {
                dmarcRecord = joined.Trim();
                var parsed = ParseDmarcRecord(joined);
                dmarcPolicy = parsed.Policy;
                dmarcPct = parsed.Pct;
            }
        }

        string? dkimPayload = PayloadFor(map, "DKIM");
        string? dkimDnsRecord = null;
        if (!IsMissing(dkimPayload))
            dkimDnsRecord = JoinTxtChunks(dkimPayload).Trim();

        bool dkimChecked = localDkim is not null;
        bool dkimMatchesLocal = false;
        string? dkimSelector = localDkim?.Selector;
        if (localDkim is not null && dkimDnsRecord is not null)
        {
            string? dnsP = ExtractDkimP(dkimDnsRecord);
            if (dnsP is not null)
                dkimMatchesLocal = string.Equals(NormKey(dnsP), LocalDkimKey(localDkim.PublicKeyTxt), StringComparison.Ordinal);
        }

        string? mtastsPayload = PayloadFor(map, "MTASTS");
        string? mtastsRecord = null;
        if (!IsMissing(mtastsPayload))
        {
            string joined = JoinTxtChunks(mtastsPayload).Trim();
            mtastsRecord = joined.Length > 0 ? joined : null;
        }

        string? ptrPayload = PayloadFor(map, "PTR");
        string? ptrRecord = IsMissing(ptrPayload) ? null : ptrPayload!.Trim();

        var passing = new List<string>();
        var warnings = new List<string>();

        if (hasMx)
            passing.Add($"MX records present ({mxRecords.Count})");
        else
            warnings.Add("No MX records found.");

        if (spfRecord is null)
        {
            warnings.Add("No SPF record found.");
        }
        else if (spfLookups > 10)
        {
            warnings.Add($"SPF requires {spfLookups} DNS lookups, exceeding the RFC 7208 limit of 10.");
        }
        else
        {
            passing.Add($"SPF within lookup limit ({spfLookups}/10)");
        }
        if (spfParsed.HasPlusAll)
            warnings.Add("SPF uses +all: authorizes the whole internet to send as this domain.");

        if (dmarcRecord is null || dmarcPolicy is null)
        {
            warnings.Add("No valid DMARC record found.");
        }
        else
        {
            passing.Add($"DMARC policy {dmarcPolicy} (pct {dmarcPct})");
            if (dmarcPolicy == "none")
                warnings.Add("DMARC policy is none (monitoring only).");
        }

        if (!dkimChecked)
        {
            warnings.Add("No local DKIM key to compare.");
        }
        else if (dkimDnsRecord is null)
        {
            warnings.Add($"No DKIM record found for selector '{dkimSelector}'.");
        }
        else if (dkimMatchesLocal)
        {
            passing.Add("DKIM matches server key");
        }
        else
        {
            warnings.Add("DKIM DNS record does not match local key.");
        }

        if (mtastsRecord is null)
            warnings.Add("No MTA-STS record found.");
        else
            passing.Add("MTA-STS record present");

        if (ptrRecord is null)
            warnings.Add("No reverse DNS (PTR) record found.");
        else
            passing.Add($"Reverse DNS present: {ptrRecord}");

        return new MailDnsAudit(
            safeDomain, hasMx, mxRecords, spfRecord, spfLookups,
            dmarcRecord, dmarcPolicy, dkimChecked, dkimMatchesLocal,
            dkimSelector, dkimDnsRecord, mtastsRecord, ptrRecord,
            passing, warnings);
    }
}
