namespace OpsDesk.Core.Dns;

/// <summary>Provider-specific connect form, token page and minimum read-only scope.</summary>
public sealed record DnsProviderProfile(
    DnsProviderKind Kind,
    string Label,
    string TokenLabel,
    string TokenPlaceholder,
    bool NeedsSecret,
    string SecretLabel,
    bool NeedsSessionToken,
    bool NeedsRegion,
    string TokenUrl,
    string ScopeHint,
    string AccountHint);

public static class DnsProviderCatalog
{
    public static IReadOnlyList<DnsProviderProfile> All { get; } =
    [
        new(DnsProviderKind.Cloudflare, "Cloudflare", "API token", "paste a scoped API token",
            false, "", false, false,
            "https://dash.cloudflare.com/profile/api-tokens",
            "Zone → Zone → Read; Zone → DNS → Read. No edit permissions.",
            "Account"),
        new(DnsProviderKind.Route53, "AWS Route 53", "Access key ID", "AKIA…",
            true, "Secret access key", true, true,
            "https://console.aws.amazon.com/iam/home#/users",
            "IAM policy: route53:ListHostedZones, route53:ListResourceRecordSets, route53:GetHostedZone. Read-only.",
            "AWS account / region"),
        new(DnsProviderKind.Hetzner, "Hetzner DNS", "API token", "paste a Hetzner DNS token",
            false, "", false, false,
            "https://dns.hetzner.com/settings/api-token",
            "Read-only DNS API token.",
            "Hetzner project"),
        new(DnsProviderKind.DigitalOcean, "DigitalOcean", "Personal access token", "dop_v1_…",
            false, "", false, false,
            "https://cloud.digitalocean.com/account/api/tokens",
            "Read-only scope for domains.",
            "DigitalOcean team"),
        new(DnsProviderKind.Bunny, "Bunny DNS", "API key", "paste a Bunny API key",
            false, "", false, false,
            "https://dash.bunny.net/account/settings",
            "Account API key with read-only DNS access.",
            "Bunny account"),
        new(DnsProviderKind.Desec, "deSEC", "API token", "paste a deSEC token",
            false, "", false, false,
            "https://desec.io/tokens",
            "Read-only token scoped to the zones you want to inspect.",
            "deSEC account"),
        new(DnsProviderKind.Porkbun, "Porkbun", "API key", "pk1_…",
            true, "Secret API key", false, false,
            "https://porkbun.com/account/api",
            "Enable API access; the key only needs DNS read.",
            "Porkbun account")
    ];

    public static DnsProviderProfile For(DnsProviderKind kind) => All.First(p => p.Kind == kind);

    public static string ProviderUrl(DnsProviderKind kind, DnsZoneInfo zone) => kind switch
    {
        DnsProviderKind.Cloudflare => $"https://dash.cloudflare.com/{Uri.EscapeDataString(zone.Id)}/{Uri.EscapeDataString(zone.Name)}/dns/records",
        DnsProviderKind.Route53 => "https://console.aws.amazon.com/route53/v2/hostedzones",
        DnsProviderKind.Hetzner => "https://dns.hetzner.com/",
        DnsProviderKind.DigitalOcean => "https://cloud.digitalocean.com/networking/domains",
        DnsProviderKind.Bunny => "https://dash.bunny.net/dns",
        DnsProviderKind.Desec => $"https://desec.io/domains/{Uri.EscapeDataString(zone.Name)}",
        DnsProviderKind.Porkbun => "https://porkbun.com/account/domainsSpeedy",
        _ => ""
    };

    public static string ScopeFor(DnsProviderKind kind) => For(kind).ScopeHint;
}
