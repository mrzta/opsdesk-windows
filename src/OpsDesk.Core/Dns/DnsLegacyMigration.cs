using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Certificates;

namespace OpsDesk.Core.Dns;

/// <summary>One-time move from the single Cloudflare token in certs.json to the multi-provider store.</summary>
public static class DnsLegacyMigration
{
    public sealed record Outcome(bool Changed, string Message);

    public static Outcome Migrate(
        CertSettings certs,
        CertSettingsStore certStore,
        DnsProviderSettings dns,
        DnsProviderStore dnsStore,
        ISecretProtector protector)
    {
        if (certs.ProtectedCloudflareToken is not { Length: > 0 } protectedToken)
            return new(false, "No legacy Cloudflare token.");

        string? token;
        try { token = protector.Unprotect(protectedToken); }
        catch (Exception ex) when (ex is InvalidDataException or System.Security.Cryptography.CryptographicException)
        {
            return new(false, "The legacy Cloudflare token cannot be decrypted by this Windows user; it was left in place.");
        }

        if (string.IsNullOrWhiteSpace(token))
            return new(false, "The legacy Cloudflare token is empty; it was left in place.");

        DnsProviderCredential? existing = dns.Providers.FirstOrDefault(p => p.Kind == DnsProviderKind.Cloudflare);
        if (existing?.ProtectedToken is not null && string.IsNullOrWhiteSpace(dnsStore.Token(existing)))
        {
            // Do not overwrite a newer multi-provider credential that exists but is unreadable.
            return new(false, "A Cloudflare credential already exists in the multi-provider store but cannot be read; the legacy token was not moved.");
        }

        if (existing?.ProtectedToken is null)
        {
            dnsStore.Upsert(dns, DnsProviderKind.Cloudflare, token);
            dnsStore.Save(dns);
        }

        certs.ProtectedCloudflareToken = null;
        certStore.Save(certs);
        return new(true, existing?.ProtectedToken is null
            ? "Moved the legacy Cloudflare token into the encrypted multi-provider store."
            : "Removed the legacy Cloudflare token; the multi-provider store already has one.");
    }
}
