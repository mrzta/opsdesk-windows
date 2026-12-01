using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Dns;

/// <summary>
/// Read-only DNS and email posture audit. Every check is observational: no DNS zone is
/// modified, no report is sent and no URL taken from DMARC, TLS-RPT or CAA is fetched.
/// </summary>
public sealed class DnsAuditEngine : IDisposable
{
    private const string SpfVersion = "v=spf1";
    private const string DmarcVersion = "v=DMARC1";
    private const string DkimVersion = "v=DKIM1";
    private const string MtaStsVersion = "v=STSv1";
    private const string TlsRptVersion = "v=TLSRPTv1";

    private readonly IDnsQueryClient _dns;
    private readonly HttpClient _http;
    private readonly TimeSpan _httpTimeout;

    public DnsAuditEngine(
        IDnsQueryClient dns,
        HttpMessageHandler? httpHandler = null,
        TimeSpan? httpTimeout = null)
    {
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
        _httpTimeout = httpTimeout ?? DnsAuditLimits.HttpTimeout;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_httpTimeout, TimeSpan.Zero, nameof(httpTimeout));

        _http = new HttpClient(httpHandler ?? CreateHttpHandler(), disposeHandler: httpHandler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public async Task<DnsDomainAudit> AuditDomainAsync(
        string domain,
        DnsAuditOptions? options = null,
        CancellationToken ct = default)
    {
        string name = DnsNames.ValidateDomain(domain);
        DnsAuditOptions effective = NormalizeOptions(options ?? new DnsAuditOptions());

        using var budget = new DnsQueryBudget(
            _dns,
            DnsAuditLimits.MaxQueriesPerDomain,
            DnsAuditLimits.MaxConcurrentQueries);

        SpfAudit spf = await AuditSpfAsync(name, budget, ct).ConfigureAwait(false);
        DmarcAudit dmarc = await AuditDmarcAsync(name, budget, ct).ConfigureAwait(false);
        DkimAudit dkim = await AuditDkimAsync(name, effective.DkimSelectors, budget, ct).ConfigureAwait(false);
        MtaStsAudit mta = await AuditMtaStsAsync(name, budget, ct).ConfigureAwait(false);
        TlsRptAudit tls = await AuditTlsRptAsync(name, budget, ct).ConfigureAwait(false);
        CaaAudit caa = await AuditCaaAsync(name, budget, ct).ConfigureAwait(false);
        DnssecAudit dnssec = await AuditDnssecAsync(name, budget, ct).ConfigureAwait(false);
        PtrAudit ptr = await AuditPtrAsync(effective.MailIp, budget, ct).ConfigureAwait(false);
        DnsblAudit dnsbl = await AuditDnsblAsync(effective.MailIp, effective.DnsblZones, budget, ct).ConfigureAwait(false);

        var checks = new List<DnsCheckResult>();
        checks.AddRange(spf.Checks);
        checks.AddRange(dmarc.Checks);
        checks.AddRange(dkim.Checks);
        checks.AddRange(mta.Checks);
        checks.AddRange(tls.Checks);
        checks.AddRange(caa.Checks);
        checks.AddRange(dnssec.Checks);
        checks.AddRange(ptr.Checks);
        checks.AddRange(dnsbl.Checks);

        if (effective.IncludeRdap)
            checks.Add(await AuditRdapAsync(name, ct).ConfigureAwait(false));

        DnsEmailPosture posture = BuildEmailPosture(spf, dmarc, dkim, mta, tls, effective.DkimSelectors);
        int score = ComputeScore(checks);

        return new DnsDomainAudit(name, DateTimeOffset.UtcNow, checks, score)
        {
            EmailPosture = posture
        };
    }

    /// <summary>Alias used by callers that audit a single domain.</summary>
    public Task<DnsDomainAudit> AuditAsync(
        string domain,
        DnsAuditOptions? options = null,
        CancellationToken ct = default) =>
        AuditDomainAsync(domain, options, ct);

    /// <summary>
    /// Weighted posture score in the range 0-100. Unknown checks are excluded; warnings
    /// receive half credit and failures receive none.
    /// </summary>
    public static int ComputeScore(IReadOnlyList<DnsCheckResult> checks)
    {
        ArgumentNullException.ThrowIfNull(checks);
        double total = 0;
        double earned = 0;
        foreach (DnsCheckResult check in checks)
        {
            if (check.Status == DnsCheckStatus.Unknown) continue;
            double weight = check.Severity switch
            {
                DnsCheckSeverity.Critical => 4,
                DnsCheckSeverity.High => 3,
                DnsCheckSeverity.Medium => 2,
                _ => 1
            };
            total += weight;
            if (check.Status == DnsCheckStatus.Pass) earned += weight;
            else if (check.Status == DnsCheckStatus.Warn) earned += weight / 2;
        }

        if (total <= 0) return 0;
        return (int)Math.Round(100 * earned / total, MidpointRounding.AwayFromZero);
    }

    public void Dispose()
    {
        _http.Dispose();
        GC.SuppressFinalize(this);
    }

    private static DnsAuditOptions NormalizeOptions(DnsAuditOptions options)
    {
        string? mailIp = string.IsNullOrWhiteSpace(options.MailIp)
            ? null
            : DnsNames.RequireIp(options.MailIp);

        List<string> selectors = (options.DkimSelectors ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(DnsNames.ValidateSelector)
            .Distinct(StringComparer.Ordinal)
            .Take(DnsAuditOptions.MaxDkimSelectors)
            .ToList();

        List<string> zones = (options.DnsblZones ?? [])
            .Where(static z => !string.IsNullOrWhiteSpace(z))
            .Select(static z => DnsNames.ValidateDomain(z, "DNSBL zone"))
            .Distinct(StringComparer.Ordinal)
            .Take(DnsAuditOptions.MaxDnsblZones)
            .ToList();

        return options with
        {
            MailIp = mailIp,
            DkimSelectors = selectors,
            DnsblZones = zones
        };
    }

    // ---------------------------------------------------------------- SPF

    private static async Task<SpfAudit> AuditSpfAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        DnsQueryResult txt = await budget.QueryAsync(domain, "TXT", ct).ConfigureAwait(false);
        if (IsTransportFailure(txt))
        {
            return new SpfAudit(
                [Check(DnsCheckNames.SpfRecords, DnsCheckStatus.Unknown, DnsCheckSeverity.High,
                    "SPF lookup failed", "One v=spf1 TXT record", DescribeFailure(txt))],
                false, 0, null);
        }

        List<string> records = TxtValues(txt)
            .Where(static v => v.TrimStart().StartsWith(SpfVersion, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (records.Count == 0)
        {
            return new SpfAudit(
                [Check(DnsCheckNames.SpfRecords, DnsCheckStatus.Fail, DnsCheckSeverity.High,
                    "No SPF record", "One v=spf1 TXT record",
                    "SPF authorizes sending infrastructure; without it receivers have no explicit sender policy.")],
                false, 0, null);
        }

        SpfParse parse = ParseSpf(records[0]);
        var checks = new List<DnsCheckResult>
        {
            Check(DnsCheckNames.SpfRecords,
                records.Count == 1 ? DnsCheckStatus.Pass : DnsCheckStatus.Fail,
                DnsCheckSeverity.High,
                $"{records.Count} SPF record(s)",
                "Exactly one v=spf1 TXT record",
                records.Count == 1 ? null : "Multiple SPF records are invalid and produce unpredictable results.")
        };

        checks.Add(Check(DnsCheckNames.SpfSyntax,
            parse.Issues.Count == 0 ? DnsCheckStatus.Pass : DnsCheckStatus.Fail,
            DnsCheckSeverity.High,
            parse.Issues.Count == 0 ? "Record syntax is valid" : $"{parse.Issues.Count} syntax issue(s)",
            "RFC 7208 mechanism and modifier syntax",
            parse.Issues.Count == 0 ? null : JoinLimited(parse.Issues)));

        checks.Add(Check(DnsCheckNames.SpfLookups,
            parse.Lookups.Count <= 10 ? DnsCheckStatus.Pass : DnsCheckStatus.Fail,
            DnsCheckSeverity.Medium,
            $"{parse.Lookups.Count} DNS-querying term(s)",
            "At most 10 DNS-querying terms",
            parse.Lookups.Count <= 10 ? null : "Includes, a, mx, ptr, exists and redirect each count toward the RFC 7208 limit."));

        (int voids, int evaluated, int unknown) = await EvaluateSpfVoidsAsync(domain, parse, budget, ct)
            .ConfigureAwait(false);
        DnsCheckStatus voidStatus = voids > 2
            ? DnsCheckStatus.Fail
            : unknown > 0
                ? DnsCheckStatus.Unknown
                : DnsCheckStatus.Pass;
        checks.Add(Check(DnsCheckNames.SpfVoids, voidStatus, DnsCheckSeverity.Low,
            $"{voids} void lookup(s) in {evaluated} evaluated",
            "At most 2 void DNS lookups",
            unknown > 0 ? $"{unknown} lookup(s) could not be evaluated (timeout or error)." : null));

        (DnsCheckStatus allStatus, string observed) = parse.AllQualifier switch
        {
            "-" => (DnsCheckStatus.Pass, "-all (hard fail)"),
            "~" => (DnsCheckStatus.Warn, "~all (soft fail)"),
            "?" => (DnsCheckStatus.Warn, "?all (neutral)"),
            "+" => (DnsCheckStatus.Fail, "+all (allows everyone)"),
            _ => (DnsCheckStatus.Fail, "No all mechanism")
        };
        checks.Add(Check(DnsCheckNames.SpfAll, allStatus, DnsCheckSeverity.High,
            observed, "-all at the end of the record",
            allStatus == DnsCheckStatus.Pass ? null : "An explicit -all is recommended; ~all and ?all are weaker, +all or no all is unsafe."));

        return new SpfAudit(checks, true, parse.Lookups.Count,
            parse.AllQualifier is { } qualifier ? qualifier + "all" : null);
    }

    private static async Task<(int Voids, int Evaluated, int Unknown)> EvaluateSpfVoidsAsync(
        string domain,
        SpfParse parse,
        DnsQueryBudget budget,
        CancellationToken ct)
    {
        int voids = 0;
        int evaluated = 0;
        int unknown = 0;

        foreach (SpfLookup lookup in parse.Lookups.Take(DnsAuditLimits.MaxSpfVoidEvaluations))
        {
            string? queryType = lookup.Kind switch
            {
                SpfLookupKind.Include or SpfLookupKind.Redirect => "TXT",
                SpfLookupKind.Mx => "MX",
                SpfLookupKind.Exists or SpfLookupKind.A => "A",
                _ => null
            };
            if (queryType is null)
            {
                unknown++;
                continue;
            }

            string target = lookup.Target ?? domain;
            if (target.Contains('%', StringComparison.Ordinal) || !IsQueryableName(target))
            {
                unknown++;
                continue;
            }

            DnsQueryResult result = await budget.QueryAsync(target, queryType, ct).ConfigureAwait(false);
            if (IsTransportFailure(result))
            {
                unknown++;
                continue;
            }

            evaluated++;
            if (NoAnswers(result)) voids++;
        }

        int skipped = parse.Lookups.Count - evaluated - unknown;
        if (skipped > 0) unknown += skipped;
        return (voids, evaluated, unknown);
    }

    private static SpfParse ParseSpf(string record)
    {
        var parse = new SpfParse();
        string[] terms = record.Replace('\t', ' ').Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (terms.Length == 0 || !string.Equals(terms[0], SpfVersion, StringComparison.OrdinalIgnoreCase))
        {
            parse.Issues.Add("Record does not start with v=spf1.");
            return parse;
        }

        bool sawRedirect = false;
        for (int i = 1; i < terms.Length; i++)
        {
            string term = terms[i];
            if (parse.HasAll)
            {
                parse.Issues.Add("Mechanism follows all; all must be last.");
                break;
            }

            int equals = term.IndexOf('=');
            int colon = term.IndexOf(':');
            bool isModifier = equals > 0 && (colon < 0 || equals < colon);
            if (isModifier)
            {
                string key = term[..equals].ToLowerInvariant();
                string value = term[(equals + 1)..].Trim();
                if (!IsToken(key))
                {
                    parse.Issues.Add($"Invalid modifier name '{Truncate(key, 32)}'.");
                    continue;
                }

                if (value.Length == 0)
                {
                    parse.Issues.Add($"Modifier '{key}' has an empty value.");
                    continue;
                }

                if (key == "redirect")
                {
                    if (sawRedirect) parse.Issues.Add("Duplicate redirect modifier.");
                    sawRedirect = true;
                    ValidateSpfDomain(value, term, parse);
                    parse.Lookups.Add(new SpfLookup(SpfLookupKind.Redirect, value));
                }
                else if (key == "exp")
                {
                    ValidateSpfDomain(value, term, parse);
                }

                continue;
            }

            char qualifier = '+';
            if (term.Length > 0 && term[0] is '+' or '-' or '~' or '?')
            {
                qualifier = term[0];
                term = term[1..];
            }

            if (term.Length == 0)
            {
                parse.Issues.Add("Mechanism has no name.");
                continue;
            }

            int firstSeparator = FirstSeparator(term);
            string mechanism = (firstSeparator < 0 ? term : term[..firstSeparator]).ToLowerInvariant();
            string rest = firstSeparator < 0 ? "" : term[firstSeparator..];

            switch (mechanism)
            {
                case "all":
                    if (rest.Length != 0) parse.Issues.Add("The all mechanism cannot have arguments.");
                    parse.HasAll = true;
                    parse.AllQualifier = qualifier.ToString();
                    break;

                case "include":
                    if (!RequireColonTarget(rest, "include", parse, out string includeTarget)) break;
                    ValidateSpfDomain(includeTarget, term, parse);
                    parse.Lookups.Add(new SpfLookup(SpfLookupKind.Include, includeTarget));
                    break;

                case "exists":
                    if (!RequireColonTarget(rest, "exists", parse, out string existsTarget)) break;
                    ValidateSpfDomain(existsTarget, term, parse);
                    parse.Lookups.Add(new SpfLookup(SpfLookupKind.Exists, existsTarget));
                    break;

                case "a":
                    ParseAddressMechanism(rest, SpfLookupKind.A, term, parse);
                    break;

                case "mx":
                    ParseAddressMechanism(rest, SpfLookupKind.Mx, term, parse);
                    break;

                case "ptr":
                    ParsePtrMechanism(rest, term, parse);
                    break;

                case "ip4":
                case "ip6":
                    if (!RequireColonTarget(rest, mechanism, parse, out string cidr))
                        break;
                    ValidateCidr(cidr, mechanism == "ip4" ? 4 : 6, parse);
                    break;

                default:
                    parse.Issues.Add($"Unknown mechanism '{Truncate(mechanism, 32)}'.");
                    break;
            }
        }

        return parse;
    }

    private static void ParseAddressMechanism(string rest, SpfLookupKind kind, string term, SpfParse parse)
    {
        string? target = null;
        string cidr = "";
        if (rest.Length > 0 && rest[0] == ':')
        {
            int slash = rest.IndexOf('/', 1);
            target = (slash < 0 ? rest[1..] : rest[1..slash]).Trim();
            cidr = slash < 0 ? "" : rest[slash..];
            if (target.Length == 0)
            {
                parse.Issues.Add($"Mechanism '{term}' has an empty domain.");
                return;
            }

            ValidateSpfDomain(target, term, parse);
        }
        else if (rest.Length > 0 && rest[0] == '/')
        {
            cidr = rest;
        }
        else if (rest.Length > 0)
        {
            parse.Issues.Add($"Mechanism '{Truncate(term, 48)}' has invalid arguments.");
            return;
        }

        ValidateDualCidr(cidr, term, parse);
        parse.Lookups.Add(new SpfLookup(kind, target));
    }

    private static void ParsePtrMechanism(string rest, string term, SpfParse parse)
    {
        string? target = null;
        if (rest.Length > 0)
        {
            if (rest[0] != ':')
            {
                parse.Issues.Add($"Mechanism '{Truncate(term, 48)}' has invalid arguments.");
                return;
            }

            target = rest[1..].Trim();
            if (target.Length == 0)
            {
                parse.Issues.Add($"Mechanism '{term}' has an empty domain.");
                return;
            }

            ValidateSpfDomain(target, term, parse);
        }

        parse.Lookups.Add(new SpfLookup(SpfLookupKind.Ptr, target));
    }

    private static bool RequireColonTarget(string rest, string mechanism, SpfParse parse, out string target)
    {
        target = "";
        if (rest.Length < 2 || rest[0] != ':')
        {
            parse.Issues.Add($"Mechanism '{mechanism}' requires a domain after ':'.");
            return false;
        }

        target = rest[1..].Trim();
        if (target.Length == 0)
        {
            parse.Issues.Add($"Mechanism '{mechanism}' has an empty domain.");
            return false;
        }

        return true;
    }

    private static void ValidateSpfDomain(string target, string term, SpfParse parse)
    {
        if (target.Contains('%', StringComparison.Ordinal)) return;
        if (!IsQueryableName(target))
            parse.Issues.Add($"Invalid domain in '{Truncate(term, 64)}'.");
    }

    private static bool IsQueryableName(string value)
    {
        string name = value.Trim().TrimEnd('.');
        if (name.Length is 0 or >253 || IPAddress.TryParse(name, out _)) return false;
        foreach (string label in name.Split('.'))
        {
            if (label.Length is 0 or >63) return false;
            foreach (char c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) return false;
            }
        }

        return true;
    }

    private static void ValidateCidr(string cidr, int family, SpfParse parse)
    {
        string[] parts = cidr.Split('/');
        if (parts.Length > 2)
        {
            parse.Issues.Add($"Invalid CIDR '{Truncate(cidr, 48)}'.");
            return;
        }

        if (!IPAddress.TryParse(parts[0], out IPAddress? address) ||
            (family == 4 && address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) ||
            (family == 6 && address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6))
        {
            parse.Issues.Add($"Invalid CIDR '{Truncate(cidr, 48)}'.");
            return;
        }

        if (parts.Length == 2 &&
            (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) ||
             prefix < 0 || prefix > (family == 4 ? 32 : 128)))
        {
            parse.Issues.Add($"Invalid CIDR '{Truncate(cidr, 48)}'.");
        }
    }

    private static void ValidateDualCidr(string cidr, string term, SpfParse parse)
    {
        if (cidr.Length == 0) return;
        if (cidr[0] != '/')
        {
            parse.Issues.Add($"Invalid CIDR in '{Truncate(term, 48)}'.");
            return;
        }

        bool ipv4Missing = cidr.Length > 1 && cidr[1] == '/';
        int index = ipv4Missing ? 2 : 1;
        int numbers = 0;
        while (index < cidr.Length)
        {
            if (cidr[index] == '/')
            {
                index++;
                continue;
            }

            int start = index;
            while (index < cidr.Length && char.IsAsciiDigit(cidr[index])) index++;
            if (index == start ||
                !int.TryParse(cidr.AsSpan(start, index - start), NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) ||
                numbers > 1 ||
                (ipv4Missing && numbers > 0))
            {
                parse.Issues.Add($"Invalid CIDR in '{Truncate(term, 48)}'.");
                return;
            }

            int position = ipv4Missing ? numbers + 1 : numbers;
            if ((position == 0 && prefix > 32) || (position == 1 && prefix > 128))
            {
                parse.Issues.Add($"Invalid CIDR in '{Truncate(term, 48)}'.");
                return;
            }

            numbers++;
            if (index < cidr.Length && cidr[index] != '/')
            {
                parse.Issues.Add($"Invalid CIDR in '{Truncate(term, 48)}'.");
                return;
            }
        }

        if (numbers == 0)
            parse.Issues.Add($"Invalid CIDR in '{Truncate(term, 48)}'.");
    }

    private static int FirstSeparator(string term)
    {
        int colon = term.IndexOf(':');
        int slash = term.IndexOf('/');
        if (colon < 0) return slash;
        if (slash < 0) return colon;
        return Math.Min(colon, slash);
    }

    private static bool IsToken(string value)
    {
        if (value.Length == 0) return false;
        foreach (char c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')) return false;
        }

        return true;
    }

    // ---------------------------------------------------------------- DMARC

    private static async Task<DmarcAudit> AuditDmarcAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        DnsQueryResult txt = await budget.QueryAsync($"_dmarc.{domain}", "TXT", ct).ConfigureAwait(false);
        if (IsTransportFailure(txt))
        {
            return new DmarcAudit(
                [Check(DnsCheckNames.Dmarc, DnsCheckStatus.Unknown, DnsCheckSeverity.High,
                    "DMARC lookup failed", "v=DMARC1 record with p=quarantine or p=reject", DescribeFailure(txt))],
                false, null);
        }

        List<string> records = TxtValues(txt).Where(HasDmarcVersion).ToList();
        if (records.Count == 0)
        {
            return new DmarcAudit(
                [Check(DnsCheckNames.Dmarc, DnsCheckStatus.Fail, DnsCheckSeverity.High,
                    "No DMARC record", "v=DMARC1 record with p=quarantine or p=reject",
                    "A DMARC record tells receivers how to handle mail that fails SPF and DKIM alignment.")],
                false, null);
        }

        var issues = new List<string>();
        var warnings = new List<string>();
        if (records.Count > 1)
            issues.Add("Multiple DMARC records are present.");

        string record = records[0];
        Dictionary<string, string> tags = ParseTags(record, issues);
        ValidateDmarcVersion(record, tags, issues);

        tags.TryGetValue("p", out string? policy);
        policy = policy?.ToLowerInvariant();
        if (policy is null)
        {
            issues.Add("Required p tag is missing.");
        }
        else if (policy is not ("none" or "quarantine" or "reject"))
        {
            issues.Add($"Invalid p value '{Truncate(policy, 24)}'.");
        }

        ValidatePolicyTag(tags, "sp", issues);
        ValidatePolicyTag(tags, "np", issues);

        if (tags.TryGetValue("pct", out string? pct) &&
            (!int.TryParse(pct, NumberStyles.None, CultureInfo.InvariantCulture, out int pctValue) || pctValue is < 0 or > 100))
            issues.Add("pct must be an integer from 0 to 100.");

        ValidateAlignmentTag(tags, "adkim", issues);
        ValidateAlignmentTag(tags, "aspf", issues);

        if (tags.TryGetValue("ri", out string? ri) &&
            (!long.TryParse(ri, NumberStyles.None, CultureInfo.InvariantCulture, out long riValue) || riValue < 0))
            issues.Add("ri must be a non-negative integer.");

        if (tags.TryGetValue("fo", out string? fo) && !IsValidFo(fo))
            issues.Add("fo must contain 0, 1, d or s options.");

        if (tags.TryGetValue("rf", out string? rf) && !IsTokenList(rf))
            issues.Add("rf must be a colon-separated token list.");

        ValidateReportUriTag(tags, "rua", issues);
        ValidateReportUriTag(tags, "ruf", issues);

        foreach (string binary in new[] { "t", "psd" })
        {
            if (tags.TryGetValue(binary, out string? value) && value is not ("y" or "n"))
                issues.Add($"{binary} must be y or n.");
        }

        string[] known = ["v", "p", "sp", "np", "pct", "rua", "ruf", "fo", "rf", "ri", "adkim", "aspf", "t", "psd"];
        foreach (string key in tags.Keys)
        {
            if (!known.Contains(key, StringComparer.Ordinal))
                warnings.Add($"Unknown tag '{Truncate(key, 32)}' is ignored.");
        }

        DnsCheckStatus status;
        if (issues.Count > 0) status = DnsCheckStatus.Fail;
        else if (warnings.Count > 0 || policy == "none") status = DnsCheckStatus.Warn;
        else status = DnsCheckStatus.Pass;

        string observed = policy is null ? "p missing" : $"p={policy}";
        string? evidence = issues.Count > 0
            ? JoinLimited(issues.Concat(warnings))
            : warnings.Count > 0
                ? JoinLimited(warnings)
                : policy == "none"
                    ? "p=none only monitors; messages are not quarantined or rejected."
                    : "pct, rf and ri are deliberately ignored for the policy decision.";

        return new DmarcAudit(
            [Check(DnsCheckNames.Dmarc, status, DnsCheckSeverity.High, observed,
                "v=DMARC1 record with p=quarantine or p=reject", evidence)],
            true, policy);
    }

    private static bool HasDmarcVersion(string value)
    {
        string trimmed = value.TrimStart();
        return trimmed.StartsWith(DmarcVersion, StringComparison.OrdinalIgnoreCase) &&
               (trimmed.Length == DmarcVersion.Length || trimmed[DmarcVersion.Length] is ';' or ' ' or '\t');
    }

    private static void ValidateDmarcVersion(string record, Dictionary<string, string> tags, List<string> issues)
    {
        string first = record.Split(';').Select(static p => p.Trim()).FirstOrDefault(static p => p.Length > 0) ?? "";
        int equals = first.IndexOf('=');
        if (equals <= 0 ||
            !string.Equals(first[..equals].Trim(), "v", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(first[(equals + 1)..].Trim(), "DMARC1", StringComparison.OrdinalIgnoreCase))
        {
            issues.Add("v=DMARC1 must be the first tag.");
        }

        if (!tags.TryGetValue("v", out string? version) ||
            !string.Equals(version, "DMARC1", StringComparison.OrdinalIgnoreCase))
            issues.Add("v must be DMARC1.");
    }

    private static void ValidatePolicyTag(Dictionary<string, string> tags, string key, List<string> issues)
    {
        if (!tags.TryGetValue(key, out string? value)) return;
        string lower = value.ToLowerInvariant();
        if (lower is not ("none" or "quarantine" or "reject"))
            issues.Add($"{key} must be none, quarantine or reject.");
    }

    private static void ValidateAlignmentTag(Dictionary<string, string> tags, string key, List<string> issues)
    {
        if (tags.TryGetValue(key, out string? value) && value is not ("r" or "s"))
            issues.Add($"{key} must be r or s.");
    }

    private static void ValidateReportUriTag(Dictionary<string, string> tags, string key, List<string> issues)
    {
        if (!tags.TryGetValue(key, out string? value)) return;
        string[] uris = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (uris.Length == 0)
        {
            issues.Add($"{key} has no report URI.");
            return;
        }

        foreach (string uri in uris)
        {
            if (!IsSafeReportUri(uri))
                issues.Add($"{key} contains an invalid report URI.");
        }
    }

    private static bool IsValidFo(string value)
    {
        string[] options = value.Split(':', StringSplitOptions.RemoveEmptyEntries);
        if (options.Length == 0) return false;
        foreach (string option in options)
        {
            if (option is not ("0" or "1" or "d" or "s")) return false;
        }

        return true;
    }

    private static bool IsTokenList(string value)
    {
        string[] tokens = value.Split(':', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0) return false;
        foreach (string token in tokens)
        {
            if (!IsToken(token)) return false;
        }

        return true;
    }

    private static bool IsSafeReportUri(string uri)
    {
        string value = uri.Trim();
        if (value.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
        {
            string address = value[7..];
            return address.Contains('@', StringComparison.Ordinal) &&
                   !address.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c) || c is ';' or ',');
        }

        if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return Uri.TryCreate(value, UriKind.Absolute, out Uri? parsed) &&
                   parsed.Scheme == Uri.UriSchemeHttps &&
                   string.IsNullOrEmpty(parsed.UserInfo);

        return false;
    }

    // ---------------------------------------------------------------- DKIM

    private static async Task<DkimAudit> AuditDkimAsync(
        string domain,
        IReadOnlyList<string> selectors,
        DnsQueryBudget budget,
        CancellationToken ct)
    {
        if (selectors.Count == 0)
        {
            return new DkimAudit(
                [Check(DnsCheckNames.Dkim, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "No selectors configured", "At least one DKIM selector supplied")],
                false);
        }

        Task<DkimProbe>[] tasks = selectors
            .Select(selector => ProbeDkimAsync(domain, selector, budget, ct))
            .ToArray();
        DkimProbe[] probes = await Task.WhenAll(tasks).ConfigureAwait(false);

        DnsCheckStatus status;
        if (probes.Any(static p => p.Status == DnsCheckStatus.Fail)) status = DnsCheckStatus.Fail;
        else if (probes.Any(static p => p.Status == DnsCheckStatus.Warn)) status = DnsCheckStatus.Warn;
        else if (probes.Any(static p => p.Status == DnsCheckStatus.Pass)) status = DnsCheckStatus.Pass;
        else status = DnsCheckStatus.Unknown;

        int usable = probes.Count(static p => p.Status is DnsCheckStatus.Pass or DnsCheckStatus.Warn);
        string observed = $"{usable}/{selectors.Count} selector(s) returned a key";
        string details = string.Join("; ", probes.Select(static p => $"{p.Selector}: {p.Detail}"));
        if (usable == 0)
            details += ". Absence at the configured selector(s) is not proof that no DKIM key exists.";
        if (probes.Any(static p => p.Status == DnsCheckStatus.Unknown) && usable > 0)
            details += ". Some selector lookups were inconclusive.";

        DnsCheckSeverity severity = status switch
        {
            DnsCheckStatus.Fail => DnsCheckSeverity.High,
            DnsCheckStatus.Warn => DnsCheckSeverity.Medium,
            DnsCheckStatus.Pass => DnsCheckSeverity.Medium,
            _ => DnsCheckSeverity.Low
        };

        return new DkimAudit(
            [Check(DnsCheckNames.Dkim, status, severity, observed,
                "At least one usable DKIM key for a configured selector", details)],
            usable > 0);
    }

    private static async Task<DkimProbe> ProbeDkimAsync(
        string domain,
        string selector,
        DnsQueryBudget budget,
        CancellationToken ct)
    {
        string name = $"{selector}._domainkey.{domain}";
        DnsQueryResult txt = await budget.QueryAsync(name, "TXT", ct).ConfigureAwait(false);
        if (IsTransportFailure(txt))
            return new DkimProbe(selector, DnsCheckStatus.Unknown, $"lookup failed ({DescribeFailure(txt)})");

        List<string> records = TxtValues(txt).Where(LooksLikeDkim).ToList();
        if (records.Count == 0)
            return new DkimProbe(selector, DnsCheckStatus.Unknown, "no key record");

        var issues = new List<string>();
        Dictionary<string, string> tags = ParseTags(records[0], issues);
        if (records.Count > 1) issues.Add("multiple key records");

        if (tags.TryGetValue("v", out string? version) &&
            !string.Equals(version, "DKIM1", StringComparison.OrdinalIgnoreCase))
            return new DkimProbe(selector, DnsCheckStatus.Fail, "v is not DKIM1");

        string keyType = tags.TryGetValue("k", out string? k) ? k.ToLowerInvariant() : "rsa";
        string? publicKey = tags.TryGetValue("p", out string? p) ? p : null;

        if (publicKey is null)
            return new DkimProbe(selector, DnsCheckStatus.Fail, "missing p tag");

        if (publicKey.Length == 0)
            return new DkimProbe(selector, DnsCheckStatus.Fail, "revoked (empty p)");

        string compact = new(publicKey.Where(static c => !char.IsWhiteSpace(c)).ToArray());
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(compact);
        }
        catch (FormatException)
        {
            return new DkimProbe(selector, DnsCheckStatus.Warn,
                $"k={Truncate(keyType, 16)}; public key is not valid base64");
        }

        if (issues.Count > 0)
            return new DkimProbe(selector, DnsCheckStatus.Warn,
                $"k={Truncate(keyType, 16)}; {Truncate(string.Join(", ", issues), 120)}");

        if (keyType == "rsa")
        {
            if (!TryGetRsaBits(decoded, out int bits))
                return new DkimProbe(selector, DnsCheckStatus.Warn,
                    "k=rsa; public key is present but the RSA key could not be parsed");

            if (bits < 1024)
                return new DkimProbe(selector, DnsCheckStatus.Fail, $"k=rsa; {bits}-bit key is below 1024 bits");
            if (bits < 2048)
                return new DkimProbe(selector, DnsCheckStatus.Warn, $"k=rsa; {bits}-bit key is weaker than 2048 bits");
            return new DkimProbe(selector, DnsCheckStatus.Pass, $"k=rsa; {bits}-bit key");
        }

        if (keyType == "ed25519")
        {
            return decoded.Length == 32
                ? new DkimProbe(selector, DnsCheckStatus.Pass, "k=ed25519; 32-byte public key")
                : new DkimProbe(selector, DnsCheckStatus.Warn, $"k=ed25519; unexpected key length {decoded.Length}");
        }

        return new DkimProbe(selector, DnsCheckStatus.Warn, $"unknown key type '{Truncate(keyType, 24)}'");
    }

    private static bool LooksLikeDkim(string value)
    {
        string trimmed = value.TrimStart();
        return trimmed.StartsWith(DkimVersion, StringComparison.OrdinalIgnoreCase) ||
               (trimmed.Contains("p=", StringComparison.OrdinalIgnoreCase) &&
                trimmed.Contains("k=", StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryGetRsaBits(byte[] key, out int bits)
    {
        bits = 0;
        ReadOnlySpan<byte> outer = key;
        if (!TryReadTlv(ref outer, 0x30, out ReadOnlySpan<byte> sequence)) return false;
        if (!TryReadTlv(ref sequence, 0x30, out _)) return false; // AlgorithmIdentifier
        if (!TryReadTlv(ref sequence, 0x03, out ReadOnlySpan<byte> bitString)) return false;
        if (bitString.Length < 2 || bitString[0] != 0) return false;

        ReadOnlySpan<byte> rsa = bitString[1..];
        if (!TryReadTlv(ref rsa, 0x30, out ReadOnlySpan<byte> rsaSequence)) return false;
        if (!TryReadTlv(ref rsaSequence, 0x02, out ReadOnlySpan<byte> modulus)) return false;

        int start = 0;
        while (start < modulus.Length && modulus[start] == 0) start++;
        if (start >= modulus.Length) return false;

        bits = (modulus.Length - start - 1) * 8 + (32 - BitOperations.LeadingZeroCount((uint)modulus[start]));
        return bits > 0;
    }

    private static bool TryReadTlv(ref ReadOnlySpan<byte> data, byte tag, out ReadOnlySpan<byte> value)
    {
        value = default;
        if (data.Length < 2 || data[0] != tag) return false;

        int index = 1;
        int length = data[index++];
        if ((length & 0x80) != 0)
        {
            int count = length & 0x7F;
            if (count is 0 or > 3 || data.Length < index + count) return false;
            length = 0;
            for (int i = 0; i < count; i++)
                length = (length << 8) | data[index++];
        }

        if (length < 0 || data.Length < index + length) return false;
        value = data.Slice(index, length);
        data = data[(index + length)..];
        return true;
    }

    // ---------------------------------------------------------------- MTA-STS

    private async Task<MtaStsAudit> AuditMtaStsAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        DnsQueryResult txt = await budget.QueryAsync($"_mta-sts.{domain}", "TXT", ct).ConfigureAwait(false);
        if (IsTransportFailure(txt))
        {
            return new MtaStsAudit(
                [Check(DnsCheckNames.MtaSts, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "MTA-STS lookup failed", "v=STSv1 TXT record", DescribeFailure(txt))],
                false);
        }

        List<string> records = TxtValues(txt).Where(HasMtaStsVersion).ToList();
        if (records.Count == 0)
        {
            return new MtaStsAudit(
                [Check(DnsCheckNames.MtaSts, DnsCheckStatus.Warn, DnsCheckSeverity.Low,
                    "No MTA-STS TXT record", "v=STSv1 TXT record at _mta-sts",
                    "MTA-STS is optional but protects inbound SMTP with authenticated TLS policies.")],
                false);
        }

        var issues = new List<string>();
        Dictionary<string, string> tags = ParseTags(records[0], issues);
        if (records.Count > 1) issues.Add("Multiple MTA-STS TXT records are present.");
        if (!tags.TryGetValue("v", out string? version) ||
            !string.Equals(version, "STSv1", StringComparison.OrdinalIgnoreCase))
            issues.Add("v must be STSv1.");
        if (!tags.TryGetValue("id", out string? id) || !IsMtaStsId(id))
            issues.Add("id must be 1-32 ASCII alphanumeric characters.");

        DnsCheckStatus txtStatus = issues.Count == 0 ? DnsCheckStatus.Pass : DnsCheckStatus.Warn;
        var checks = new List<DnsCheckResult>
        {
            Check(DnsCheckNames.MtaSts, txtStatus, DnsCheckSeverity.Low,
                $"{records.Count} MTA-STS record(s)", "Exactly one v=STSv1 record with a valid id",
                issues.Count == 0 ? null : JoinLimited(issues))
        };

        checks.Add(await FetchMtaStsPolicyAsync(domain, ct).ConfigureAwait(false));
        return new MtaStsAudit(checks, true);
    }

    private static bool HasMtaStsVersion(string value)
    {
        string trimmed = value.TrimStart();
        return trimmed.StartsWith(MtaStsVersion, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsMtaStsId(string value)
    {
        if (value.Length is < 1 or > 32) return false;
        foreach (char c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c)) return false;
        }

        return true;
    }

    private async Task<DnsCheckResult> FetchMtaStsPolicyAsync(string domain, CancellationToken ct)
    {
        var uri = new Uri($"https://mta-sts.{domain}/.well-known/mta-sts.txt");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_httpTimeout);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/plain"));
            using HttpResponseMessage response = await _http
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token)
                .ConfigureAwait(false);

            if (IsRedirect(response.StatusCode))
            {
                return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                    $"HTTP {(int)response.StatusCode} redirect", "HTTPS policy served directly",
                    "MTA-STS policy redirects are not followed.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                    $"HTTP {(int)response.StatusCode}", "HTTPS policy with version, mode and max_age",
                    "The policy endpoint did not return a usable response.");
            }

            byte[] body;
            try
            {
                body = await ReadCappedAsync(response.Content, DnsAuditLimits.MaxMtaStsPolicyBytes, cts.Token)
                    .ConfigureAwait(false);
            }
            catch (DnsResponseTooLargeException)
            {
                return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                    "Policy exceeded 64 KiB", "Policy no larger than 64 KiB",
                    "Oversized responses are not parsed.");
            }

            return ParseMtaStsPolicy(Encoding.UTF8.GetString(body));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                "Policy request timed out", "HTTPS policy with version, mode and max_age",
                $"No response within {_httpTimeout.TotalSeconds:0} seconds.");
        }
        catch (HttpRequestException ex)
        {
            return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                "Policy request failed", "HTTPS policy with version, mode and max_age", ex.Message);
        }
        catch (IOException)
        {
            return Check(DnsCheckNames.MtaStsPolicy, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                "Policy response could not be read", "HTTPS policy with version, mode and max_age");
        }
    }

    private static DnsCheckResult ParseMtaStsPolicy(string text)
    {
        var errors = new List<string>();
        string? version = null;
        string? mode = null;
        long? maxAge = null;
        var mx = new List<string>();

        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            int colon = line.IndexOf(':');
            if (colon <= 0)
            {
                errors.Add("Malformed policy line.");
                continue;
            }

            string key = line[..colon].Trim().ToLowerInvariant();
            string value = line[(colon + 1)..].Trim();
            switch (key)
            {
                case "version":
                    if (version is not null) errors.Add("Duplicate version.");
                    version = value;
                    break;
                case "mode":
                    if (mode is not null) errors.Add("Duplicate mode.");
                    mode = value.ToLowerInvariant();
                    break;
                case "max_age":
                    if (maxAge is not null) errors.Add("Duplicate max_age.");
                    if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long parsed) ||
                        parsed is < 0 or > 31557600)
                        errors.Add("max_age must be 0-31557600 seconds.");
                    else
                        maxAge = parsed;
                    break;
                case "mx":
                    try
                    {
                        mx.Add(DnsNames.ValidateDomain(value, "Policy MX"));
                    }
                    catch (ArgumentException)
                    {
                        errors.Add("Policy contains an invalid MX host.");
                    }

                    break;
                default:
                    break;
            }
        }

        if (!string.Equals(version, "STSv1", StringComparison.OrdinalIgnoreCase))
            errors.Add("version must be STSv1.");
        if (mode is not ("enforce" or "testing" or "none"))
            errors.Add("mode must be enforce, testing or none.");
        if (maxAge is null) errors.Add("max_age is required.");
        if (mode is not ("none" or null) && mx.Count == 0)
            errors.Add("At least one mx host is required for this mode.");

        DnsCheckStatus status = errors.Count > 0
            ? DnsCheckStatus.Fail
            : mode == "enforce"
                ? DnsCheckStatus.Pass
                : DnsCheckStatus.Warn;

        string observed = $"mode={mode ?? "missing"}; max_age={maxAge?.ToString(CultureInfo.InvariantCulture) ?? "missing"}; mx={mx.Count}";
        string? evidence = errors.Count > 0
            ? JoinLimited(errors)
            : mode == "enforce"
                ? "Policy is served over HTTPS and enforces MTA-STS."
                : "Policy is valid but not enforcing.";

        return Check(DnsCheckNames.MtaStsPolicy, status, DnsCheckSeverity.Medium,
            observed, "version STSv1, mode enforce, max_age and at least one mx", evidence);
    }

    // ---------------------------------------------------------------- TLS-RPT

    private static async Task<TlsRptAudit> AuditTlsRptAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        DnsQueryResult txt = await budget.QueryAsync($"_smtp._tls.{domain}", "TXT", ct).ConfigureAwait(false);
        if (IsTransportFailure(txt))
        {
            return new TlsRptAudit(
                [Check(DnsCheckNames.TlsRpt, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "TLS-RPT lookup failed", "v=TLSRPTv1 TXT record with rua", DescribeFailure(txt))],
                false);
        }

        List<string> records = TxtValues(txt).Where(HasTlsRptVersion).ToList();
        if (records.Count == 0)
        {
            return new TlsRptAudit(
                [Check(DnsCheckNames.TlsRpt, DnsCheckStatus.Warn, DnsCheckSeverity.Low,
                    "No TLS-RPT record", "v=TLSRPTv1 TXT record with rua",
                    "TLS-RPT is optional; it reports TLS failures to the domain owner.")],
                false);
        }

        var issues = new List<string>();
        Dictionary<string, string> tags = ParseTags(records[0], issues);
        if (records.Count > 1) issues.Add("Multiple TLS-RPT records are present.");

        if (!tags.TryGetValue("v", out string? version) ||
            !string.Equals(version, "TLSRPTv1", StringComparison.OrdinalIgnoreCase))
            issues.Add("v must be TLSRPTv1.");

        if (!tags.TryGetValue("rua", out string? rua))
        {
            issues.Add("rua tag is missing.");
        }
        else
        {
            string[] uris = rua.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (uris.Length == 0) issues.Add("rua has no report URI.");
            foreach (string uri in uris)
            {
                if (!IsSafeReportUri(uri)) issues.Add("rua contains an invalid report URI.");
            }
        }

        DnsCheckStatus status = issues.Count == 0 ? DnsCheckStatus.Pass : DnsCheckStatus.Warn;
        return new TlsRptAudit(
            [Check(DnsCheckNames.TlsRpt, status, DnsCheckSeverity.Low,
                records.Count == 1 ? "TLS-RPT record present" : $"{records.Count} TLS-RPT records",
                "Exactly one v=TLSRPTv1 record with valid rua",
                issues.Count == 0 ? "Report URIs are recorded only; nothing is fetched or sent." : JoinLimited(issues))],
            true);
    }

    private static bool HasTlsRptVersion(string value)
    {
        string trimmed = value.TrimStart();
        return trimmed.StartsWith(TlsRptVersion, StringComparison.OrdinalIgnoreCase);
    }

    // ---------------------------------------------------------------- CAA

    private static async Task<CaaAudit> AuditCaaAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        string[] labels = domain.Split('.');
        string? owner = null;
        List<string> records = [];
        var lookupErrors = new List<string>();

        for (int i = 0; i < labels.Length; i++)
        {
            string candidate = string.Join('.', labels[i..]);
            DnsQueryResult result = await budget.QueryAsync(candidate, "CAA", ct).ConfigureAwait(false);
            if (IsTransportFailure(result))
            {
                lookupErrors.Add($"{candidate}: {DescribeFailure(result)}");
                continue;
            }

            List<string> found = AnswersOfType(result, "CAA");
            if (found.Count > 0)
            {
                owner = candidate;
                records = found;
                break;
            }
        }

        if (owner is null)
        {
            if (lookupErrors.Count > 0)
            {
                return new CaaAudit(
                    [Check(DnsCheckNames.Caa, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                        "CAA lookup failed", "CAA issue or issuewild record",
                        JoinLimited(lookupErrors))],
                    false);
            }

            return new CaaAudit(
                [Check(DnsCheckNames.Caa, DnsCheckStatus.Warn, DnsCheckSeverity.Medium,
                    "No CAA record in the domain hierarchy", "CAA issue or issuewild record",
                    "Without CAA any public CA may issue certificates for this domain.")],
                false);
        }

        var issues = new List<string>();
        var issuers = new List<string>();
        var wildcardIssuers = new List<string>();
        var iodef = new List<string>();

        foreach (string data in records)
        {
            if (!TryParseCaa(data, out int flags, out string tag, out string value))
            {
                issues.Add("Malformed CAA record.");
                continue;
            }

            if (flags is < 0 or > 255) issues.Add("CAA flags are out of range.");
            if (flags != 0) issues.Add($"CAA {tag} record has the critical flag set.");

            switch (tag)
            {
                case "issue":
                    AddCaaIssuer(value, issuers, issues);
                    break;
                case "issuewild":
                    AddCaaIssuer(value, wildcardIssuers, issues);
                    break;
                case "iodef":
                    if (!IsSafeReportUri(value)) issues.Add("CAA iodef URI is invalid.");
                    iodef.Add(value);
                    break;
                default:
                    issues.Add($"Unknown CAA tag '{Truncate(tag, 24)}'.");
                    break;
            }
        }

        bool hasPolicy = issuers.Count > 0 || wildcardIssuers.Count > 0;
        DnsCheckStatus status = hasPolicy
            ? issues.Count == 0 ? DnsCheckStatus.Pass : DnsCheckStatus.Warn
            : DnsCheckStatus.Warn;

        string observed = $"CAA at {owner}; issue={string.Join(",", issuers)}; issuewild={string.Join(",", wildcardIssuers)}";
        string? evidence = iodef.Count > 0
            ? $"iodef={string.Join(",", iodef)}. iodef values are reported only and never fetched. {JoinLimited(issues)}".Trim()
            : issues.Count > 0
                ? JoinLimited(issues)
                : "CAA records restrict which public CAs may issue certificates.";

        return new CaaAudit(
            [Check(DnsCheckNames.Caa, status, DnsCheckSeverity.Medium, observed,
                "CAA issue or issuewild record in the domain hierarchy", evidence)],
            true);
    }

    private static void AddCaaIssuer(string value, List<string> issuers, List<string> issues)
    {
        string issuer = value.Split(';')[0].Trim();
        if (issuer.Length == 0)
        {
            issuers.Add("(deny all)");
            return;
        }

        try
        {
            issuers.Add(DnsNames.ValidateDomain(issuer, "CAA issuer"));
        }
        catch (ArgumentException)
        {
            issues.Add($"Invalid CAA issuer '{Truncate(issuer, 48)}'.");
        }
    }

    private static bool TryParseCaa(string data, out int flags, out string tag, out string value)
    {
        flags = 0;
        tag = "";
        value = "";
        string[] parts = data.Trim().Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) return false;
        if (!int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out flags)) return false;
        tag = parts[1].Trim().ToLowerInvariant();
        value = UnquoteTxt(parts[2]).Trim();
        return tag.Length > 0;
    }

    // ---------------------------------------------------------------- DNSSEC

    private static async Task<DnssecAudit> AuditDnssecAsync(string domain, DnsQueryBudget budget, CancellationToken ct)
    {
        Task<DnsQueryResult> dsTask = budget.QueryAsync(domain, "DS", ct);
        Task<DnsQueryResult> keyTask = budget.QueryAsync(domain, "DNSKEY", ct);
        await Task.WhenAll(dsTask, keyTask).ConfigureAwait(false);

        DnsQueryResult ds = await dsTask.ConfigureAwait(false);
        DnsQueryResult key = await keyTask.ConfigureAwait(false);

        string dsPresence = Presence(ds, "DS");
        string keyPresence = Presence(key, "DNSKEY");
        bool dsResolved = ds.Error is null && ds.Status is 0 or 3;
        bool keyResolved = key.Error is null && key.Status is 0 or 3;
        bool? ad = dsResolved || keyResolved
            ? (dsResolved && ds.AuthenticatedData) || (keyResolved && key.AuthenticatedData)
            : null;

        bool dsPresent = dsPresence == "present";
        bool keyPresent = keyPresence == "present";
        bool unknown = dsPresence == "unknown" || keyPresence == "unknown";

        DnsCheckStatus status;
        if (unknown)
            status = DnsCheckStatus.Unknown;
        else if (dsPresent && keyPresent && ad == true)
            status = DnsCheckStatus.Pass;
        else if (!dsPresent && !keyPresent && ad != true)
            status = DnsCheckStatus.Warn;
        else
            status = DnsCheckStatus.Warn;

        string observed = $"DS={dsPresence}; DNSKEY={keyPresence}; AD={(ad is null ? "unknown" : ad.Value ? "true" : "false")}";
        string? evidence = status switch
        {
            DnsCheckStatus.Pass => "DS and DNSKEY are present and the resolver set the AD flag. Presence and AD only; no cryptographic chain validation was performed.",
            DnsCheckStatus.Unknown => "At least one DNSSEC lookup failed; presence could not be determined. No cryptographic chain validation was performed.",
            _ => "DS/DNSKEY presence and the AD flag are reported only; no cryptographic chain validation was performed."
        };

        return new DnssecAudit(
            [Check(DnsCheckNames.Dnssec, status, DnsCheckSeverity.Medium, observed,
                "DS and DNSKEY present with AD set by the resolver", evidence)],
            dsPresent && keyPresent);
    }

    private static string Presence(DnsQueryResult result, string type)
    {
        if (IsTransportFailure(result)) return "unknown";
        return result.Answers.Any(a => string.Equals(a.Type, type, StringComparison.OrdinalIgnoreCase))
            ? "present"
            : "absent";
    }

    // ---------------------------------------------------------------- PTR

    private static async Task<PtrAudit> AuditPtrAsync(string? mailIp, DnsQueryBudget budget, CancellationToken ct)
    {
        if (mailIp is null)
        {
            return new PtrAudit(
                [Check(DnsCheckNames.PtrLookup, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "Not evaluated (no mail IP)", "PTR that resolves back to the mail IP")],
                false);
        }

        IPAddress address = IPAddress.Parse(mailIp);
        string reverse = DnsNames.ReverseName(mailIp);
        DnsQueryResult ptr = await budget.QueryAsync(reverse, "PTR", ct).ConfigureAwait(false);
        if (IsTransportFailure(ptr))
        {
            return new PtrAudit(
                [Check(DnsCheckNames.PtrLookup, DnsCheckStatus.Unknown, DnsCheckSeverity.Medium,
                    "PTR lookup failed", $"PTR for {mailIp} that forward-confirms",
                    DescribeFailure(ptr))],
                false);
        }

        List<string> names = AnswersOfType(ptr, "PTR")
            .Select(static n => n.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(IsQueryableName)
            .Take(DnsAuditLimits.MaxPtrAnswers)
            .ToList();

        if (names.Count == 0)
        {
            return new PtrAudit(
                [Check(DnsCheckNames.PtrLookup, DnsCheckStatus.Fail, DnsCheckSeverity.Medium,
                    "No PTR record", $"PTR for {mailIp} that forward-confirms",
                    "Mail servers commonly reject or penalize connections without reverse DNS.")],
                false);
        }

        string forwardType = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA";
        Task<PtrForward>[] tasks = names
            .Select(async name =>
            {
                DnsQueryResult forward = await budget.QueryAsync(name, forwardType, ct).ConfigureAwait(false);
                if (IsTransportFailure(forward))
                    return new PtrForward(name, false, false);
                bool matched = AnswersOfType(forward, forwardType)
                    .Select(static data => data.Trim())
                    .Any(data => IPAddress.TryParse(data, out IPAddress? candidate) && candidate.Equals(address));
                return new PtrForward(name, true, matched);
            })
            .ToArray();
        PtrForward[] forwards = await Task.WhenAll(tasks).ConfigureAwait(false);

        bool confirmed = forwards.Any(static f => f.Matched);
        bool anyCompleted = forwards.Any(static f => f.Completed);
        DnsCheckStatus status = confirmed
            ? DnsCheckStatus.Pass
            : anyCompleted
                ? DnsCheckStatus.Fail
                : DnsCheckStatus.Unknown;

        string observed = $"{names.Count} PTR; forward-confirmed={(confirmed ? "yes" : "no")}";
        string details = string.Join("; ", forwards.Select(static f =>
            f.Completed ? $"{f.Name}: forward match={f.Matched}" : $"{f.Name}: forward lookup failed"));
        string? evidence = status switch
        {
            DnsCheckStatus.Pass => $"{details}. PTR matches the supplied mail IP.",
            DnsCheckStatus.Fail => $"{details}. The PTR name does not resolve back to {mailIp}.",
            _ => $"{details}. Forward confirmation could not be completed."
        };

        return new PtrAudit(
            [Check(DnsCheckNames.PtrLookup, status, DnsCheckSeverity.Medium, observed,
                $"PTR name resolves back to {mailIp}", evidence)],
            confirmed);
    }

    // ---------------------------------------------------------------- DNSBL

    private static async Task<DnsblAudit> AuditDnsblAsync(
        string? mailIp,
        IReadOnlyList<string> zones,
        DnsQueryBudget budget,
        CancellationToken ct)
    {
        if (mailIp is null)
        {
            return new DnsblAudit(
                [Check(DnsCheckNames.Dnsbl, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "Not evaluated (no mail IP)", "No listing on configured DNSBL zones")],
                false);
        }

        if (zones.Count == 0)
        {
            return new DnsblAudit(
                [Check(DnsCheckNames.Dnsbl, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "No DNSBL zones configured", "At least one DNSBL zone")],
                false);
        }

        IPAddress address = IPAddress.Parse(mailIp);
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return new DnsblAudit(
                [Check(DnsCheckNames.Dnsbl, DnsCheckStatus.Unknown, DnsCheckSeverity.Low,
                    "Not evaluated (IPv6 mail IP)", "No listing on configured IPv4 DNSBL zones")],
                false);
        }

        string reversed = string.Join('.', address.GetAddressBytes().Reverse());
        Task<DnsQueryResult>[] tasks = zones
            .Select(zone => budget.QueryAsync($"{reversed}.{zone}", "A", ct))
            .ToArray();
        DnsQueryResult[] results = await Task.WhenAll(tasks).ConfigureAwait(false);

        int listed = 0;
        int unknown = 0;
        int clean = 0;
        var details = new List<string>();
        foreach (int i in Enumerable.Range(0, zones.Count))
        {
            (DnsblState state, string detail) = ClassifyDnsbl(results[i]);
            switch (state)
            {
                case DnsblState.Listed:
                    listed++;
                    break;
                case DnsblState.Clean:
                    clean++;
                    break;
                default:
                    unknown++;
                    break;
            }

            details.Add($"{zones[i]}: {detail}");
        }

        DnsCheckStatus status = listed > 0
            ? DnsCheckStatus.Fail
            : unknown > 0
                ? DnsCheckStatus.Unknown
                : DnsCheckStatus.Pass;

        string observed = $"{zones.Count} zone(s): {listed} listed, {unknown} unknown/error, {clean} clean";
        return new DnsblAudit(
            [Check(DnsCheckNames.Dnsbl, status, DnsCheckSeverity.High, observed,
                "Not listed on configured DNSBL zones", string.Join("; ", details))],
            status == DnsCheckStatus.Pass);
    }

    private static (DnsblState State, string Detail) ClassifyDnsbl(DnsQueryResult result)
    {
        if (IsTransportFailure(result))
            return (DnsblState.Unknown, $"lookup failed ({DescribeFailure(result)})");

        if (NoAnswers(result))
            return (DnsblState.Clean, "not listed (NXDOMAIN/NODATA)");

        bool listed = false;
        bool error = false;
        bool parsed = false;
        var codes = new List<string>();
        foreach (string data in AnswersOfType(result, "A"))
        {
            if (!IPAddress.TryParse(data.Trim(), out IPAddress? ip) ||
                ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                error = true;
                continue;
            }

            parsed = true;
            byte[] bytes = ip.GetAddressBytes();
            codes.Add(ip.ToString());
            if (IsDnsblErrorCode(bytes))
                error = true;
            else if (bytes[0] == 127)
                listed = true;
            else
                error = true;
        }

        if (!parsed && codes.Count == 0)
            return (DnsblState.Unknown, "unexpected non-address answer");
        if (listed)
            return (DnsblState.Listed, $"listed as {string.Join(",", codes)}");
        if (error)
            return (DnsblState.Unknown, $"zone returned {string.Join(",", codes)} (error/unknown code)");
        return (DnsblState.Clean, "not listed");
    }

    private static bool IsDnsblErrorCode(byte[] address) =>
        address[0] == 127 && address[1] == 255 && address[2] == 255 &&
        address[3] is 252 or 254 or 255;

    // ---------------------------------------------------------------- RDAP

    private async Task<DnsCheckResult> AuditRdapAsync(string domain, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_httpTimeout);

        var current = new Uri($"https://rdap.org/domain/{Uri.EscapeDataString(domain)}");
        try
        {
            for (int hop = 0; hop <= DnsAuditLimits.MaxRdapRedirects; hop++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, current);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/rdap+json"));
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                using HttpResponseMessage response = await _http
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token)
                    .ConfigureAwait(false);

                if (IsRedirect(response.StatusCode))
                {
                    if (hop == DnsAuditLimits.MaxRdapRedirects)
                        return RdapUnknown("Too many RDAP redirects", "Redirect limit is 3.");

                    Uri? target = response.Headers.Location is { } location
                        ? location.IsAbsoluteUri ? location : new Uri(current, location)
                        : null;
                    if (target is null ||
                        !target.IsAbsoluteUri ||
                        target.Scheme != Uri.UriSchemeHttps ||
                        !string.IsNullOrEmpty(target.UserInfo))
                    {
                        return RdapUnknown("RDAP redirect blocked", "Only absolute HTTPS redirects are followed.");
                    }

                    current = target;
                    continue;
                }

                if (!response.IsSuccessStatusCode)
                {
                    return RdapUnknown($"HTTP {(int)response.StatusCode}",
                        "RDAP did not return a usable registration record.");
                }

                byte[] body;
                try
                {
                    body = await ReadCappedAsync(response.Content, DnsAuditLimits.MaxRdapResponseBytes, cts.Token)
                        .ConfigureAwait(false);
                }
                catch (DnsResponseTooLargeException)
                {
                    return RdapUnknown("RDAP response exceeded 1 MiB", "Response size is capped.");
                }

                return ParseRdap(domain, body);
            }

            return RdapUnknown("Too many RDAP redirects", "Redirect limit is 3.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return RdapUnknown("RDAP request timed out", $"No response within {_httpTimeout.TotalSeconds:0} seconds.");
        }
        catch (HttpRequestException ex)
        {
            return RdapUnknown("RDAP request failed", ex.Message);
        }
        catch (IOException)
        {
            return RdapUnknown("RDAP response could not be read", "Registration data was unavailable.");
        }
    }

    private static DnsCheckResult ParseRdap(string domain, byte[] body)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return RdapUnknown("Invalid RDAP response", "Registration data was unavailable.");

            var statuses = new List<string>();
            if (TryGetProperty(root, "status", out JsonElement status) && status.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in status.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } text)
                        statuses.Add(text);
                }
            }

            DateTimeOffset? expiration = null;
            if (TryGetProperty(root, "events", out JsonElement events) && events.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in events.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    string? action = GetString(item, "eventAction");
                    if (!string.Equals(action, "expiration", StringComparison.OrdinalIgnoreCase)) continue;
                    string? date = GetString(item, "eventDate");
                    if (date is not null &&
                        DateTimeOffset.TryParse(date, CultureInfo.InvariantCulture,
                            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out DateTimeOffset parsed))
                    {
                        expiration = parsed;
                        break;
                    }
                }
            }

            string statusEvidence = statuses.Count > 0
                ? $"RDAP status: {string.Join(", ", statuses)}."
                : "RDAP status was not published.";

            if (expiration is null)
            {
                return new DnsCheckResult(DnsCheckNames.Rdap, DnsCheckStatus.Unknown, DnsCheckSeverity.High,
                    $"{domain}: expiration not published", "Registration expiration published by RDAP",
                    statusEvidence);
            }

            double days = (expiration.Value - DateTimeOffset.UtcNow).TotalDays;
            DnsCheckStatus checkStatus = days < 0
                ? DnsCheckStatus.Fail
                : days < 30
                    ? DnsCheckStatus.Warn
                    : DnsCheckStatus.Pass;
            string observed = $"expires {expiration.Value:yyyy-MM-dd} ({Math.Floor(days)} day(s))";

            return new DnsCheckResult(DnsCheckNames.Rdap, checkStatus, DnsCheckSeverity.High, observed,
                "Registration expiration published and more than 30 days away", statusEvidence);
        }
        catch (JsonException)
        {
            return RdapUnknown("Invalid RDAP JSON", "Registration data was unavailable.");
        }
    }

    private static DnsCheckResult RdapUnknown(string observed, string evidence) =>
        new(DnsCheckNames.Rdap, DnsCheckStatus.Unknown, DnsCheckSeverity.High, observed,
            "Registration expiration published by RDAP", evidence);

    private static string? GetString(JsonElement element, string name)
    {
        if (!TryGetProperty(element, name, out JsonElement value)) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static bool TryGetProperty(JsonElement element, string name, out JsonElement value)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    // ---------------------------------------------------------------- HTTP helpers

    private static async Task<byte[]> ReadCappedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long length && length > maxBytes)
            throw new DnsResponseTooLargeException();

        await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int total = 0;
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes) throw new DnsResponseTooLargeException();
            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static SocketsHttpHandler CreateHttpHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        ConnectTimeout = DnsAuditLimits.HttpTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1)
    };

    private static bool IsRedirect(HttpStatusCode code) =>
        code is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect
            or HttpStatusCode.MultipleChoices;

    // ---------------------------------------------------------------- Shared parsing helpers

    private static Dictionary<string, string> ParseTags(string record, List<string> issues)
    {
        var tags = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string raw in record.Split(';'))
        {
            string part = raw.Trim();
            if (part.Length == 0) continue;

            int equals = part.IndexOf('=');
            if (equals <= 0)
            {
                issues.Add($"Malformed tag '{Truncate(part, 32)}'.");
                continue;
            }

            string key = part[..equals].Trim().ToLowerInvariant();
            string value = part[(equals + 1)..].Trim();
            if (key.Length == 0)
            {
                issues.Add("Tag has an empty name.");
                continue;
            }

            if (!tags.TryAdd(key, value))
                issues.Add($"Duplicate tag '{Truncate(key, 24)}'.");
        }

        return tags;
    }

    private static IReadOnlyList<string> TxtValues(DnsQueryResult result)
    {
        var values = new List<string>();
        foreach (DnsAnswer answer in result.Answers)
        {
            if (!string.Equals(answer.Type, "TXT", StringComparison.OrdinalIgnoreCase)) continue;
            string value = UnquoteTxt(answer.Data);
            if (value.Length > 0) values.Add(value);
        }

        return values;
    }

    private static List<string> AnswersOfType(DnsQueryResult result, string type)
    {
        var values = new List<string>();
        foreach (DnsAnswer answer in result.Answers)
        {
            if (string.Equals(answer.Type, type, StringComparison.OrdinalIgnoreCase))
                values.Add(answer.Data);
        }

        return values;
    }

    private static string UnquoteTxt(string raw)
    {
        string text = raw.Trim();
        if (text.Length == 0 || text[0] != '"') return text;

        var builder = new StringBuilder();
        int index = 0;
        while (index < text.Length)
        {
            if (char.IsWhiteSpace(text[index]))
            {
                index++;
                continue;
            }

            if (text[index] != '"')
            {
                builder.Append(text[index..]);
                break;
            }

            index++;
            while (index < text.Length && text[index] != '"')
            {
                if (text[index] == '\\' && index + 1 < text.Length)
                {
                    char escaped = text[index + 1];
                    if (escaped is '"' or '\\')
                    {
                        builder.Append(escaped);
                        index += 2;
                        continue;
                    }

                    if (index + 3 < text.Length &&
                        char.IsAsciiDigit(text[index + 1]) &&
                        char.IsAsciiDigit(text[index + 2]) &&
                        char.IsAsciiDigit(text[index + 3]) &&
                        int.TryParse(text.AsSpan(index + 1, 3), NumberStyles.None,
                            CultureInfo.InvariantCulture, out int code) &&
                        code is >= 0 and <= 255)
                    {
                        builder.Append((char)code);
                        index += 4;
                        continue;
                    }
                }

                builder.Append(text[index]);
                index++;
            }

            if (index < text.Length) index++;
        }

        return builder.ToString();
    }

    private static bool IsTransportFailure(DnsQueryResult result) =>
        result.Error is not null || result.Status is not (0 or 3);

    private static bool NoAnswers(DnsQueryResult result) =>
        result.Status == 3 || (result.Status == 0 && result.Answers.Count == 0);

    private static string DescribeFailure(DnsQueryResult result) =>
        result.Error ?? $"DNS status {result.Status}";

    private static DnsCheckResult Check(
        string check,
        DnsCheckStatus status,
        DnsCheckSeverity severity,
        string observed,
        string expected,
        string? evidence = null) =>
        new(check, status, severity, observed, expected, evidence);

    private static string JoinLimited(IEnumerable<string> values, int maxLength = 600)
    {
        string joined = string.Join(" ", values.Where(static v => v.Length > 0).Distinct(StringComparer.Ordinal));
        return joined.Length <= maxLength ? joined : joined[..maxLength] + "...";
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength] + "...";

    private static DnsEmailPosture BuildEmailPosture(
        SpfAudit spf,
        DmarcAudit dmarc,
        DkimAudit dkim,
        MtaStsAudit mta,
        TlsRptAudit tls,
        IReadOnlyList<string> selectors)
    {
        var missing = new List<string>();
        if (!spf.Present) missing.Add("SPF");
        if (!dmarc.Present) missing.Add("DMARC");
        if (!dkim.KeyFound) missing.Add("a usable DKIM key");

        string summary;
        if (missing.Count > 0)
        {
            summary = $"Email authentication is incomplete; missing {string.Join(", ", missing)}.";
        }
        else if (dmarc.Policy == "none")
        {
            summary = "SPF, DKIM and DMARC exist, but DMARC only monitors (p=none).";
        }
        else
        {
            string policy = dmarc.Policy ?? "unknown";
            summary = $"SPF, DKIM and DMARC are present; DMARC policy is {policy}.";
        }

        summary += mta.Present ? " MTA-STS TXT is present." : " MTA-STS TXT is missing.";
        summary += tls.Present ? " TLS-RPT is present." : " TLS-RPT is missing.";

        return new DnsEmailPosture(
            spf.Present,
            spf.LookupCount,
            spf.AllPolicy,
            dmarc.Present,
            dmarc.Policy,
            dkim.KeyFound,
            selectors,
            mta.Present,
            tls.Present,
            summary);
    }

    // ---------------------------------------------------------------- Internal types

    private enum SpfLookupKind
    {
        Include,
        A,
        Mx,
        Ptr,
        Exists,
        Redirect
    }

    private sealed record SpfLookup(SpfLookupKind Kind, string? Target);

    private sealed class SpfParse
    {
        public List<string> Issues { get; } = [];

        public List<SpfLookup> Lookups { get; } = [];

        public bool HasAll { get; set; }

        public string? AllQualifier { get; set; }
    }

    private sealed record SpfAudit(
        IReadOnlyList<DnsCheckResult> Checks,
        bool Present,
        int LookupCount,
        string? AllPolicy);

    private sealed record DmarcAudit(
        IReadOnlyList<DnsCheckResult> Checks,
        bool Present,
        string? Policy);

    private sealed record DkimProbe(string Selector, DnsCheckStatus Status, string Detail);

    private sealed record DkimAudit(IReadOnlyList<DnsCheckResult> Checks, bool KeyFound);

    private sealed record MtaStsAudit(IReadOnlyList<DnsCheckResult> Checks, bool Present);

    private sealed record TlsRptAudit(IReadOnlyList<DnsCheckResult> Checks, bool Present);

    private sealed record CaaAudit(IReadOnlyList<DnsCheckResult> Checks, bool Present);

    private sealed record DnssecAudit(IReadOnlyList<DnsCheckResult> Checks, bool Present);

    private sealed record PtrForward(string Name, bool Completed, bool Matched);

    private sealed record PtrAudit(IReadOnlyList<DnsCheckResult> Checks, bool Confirmed);

    private enum DnsblState
    {
        Clean,
        Listed,
        Unknown
    }

    private sealed record DnsblAudit(IReadOnlyList<DnsCheckResult> Checks, bool Passed);

    private sealed class DnsResponseTooLargeException : Exception;

    private sealed class DnsQueryBudget : IDisposable
    {
        private readonly IDnsQueryClient _client;
        private readonly int _maxQueries;
        private readonly SemaphoreSlim _gate;
        private int _used;

        public DnsQueryBudget(IDnsQueryClient client, int maxQueries, int maxConcurrency)
        {
            _client = client;
            _maxQueries = maxQueries;
            _gate = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        }

        public async Task<DnsQueryResult> QueryAsync(string name, string type, CancellationToken ct)
        {
            int slot = Interlocked.Increment(ref _used);
            if (slot > _maxQueries)
            {
                return new DnsQueryResult(name, type, -1, false, false, [], [],
                    "query budget exhausted");
            }

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                return await _client.QueryAsync(name, type, null, ct).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }

        public void Dispose()
        {
            _gate.Dispose();
            GC.SuppressFinalize(this);
        }
    }
}
