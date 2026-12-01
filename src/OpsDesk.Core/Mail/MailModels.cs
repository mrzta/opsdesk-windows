using System.Text.RegularExpressions;

namespace OpsDesk.Core.Mail;

public sealed record MailCapabilities(
    bool ListAccounts,
    bool ManageAccounts,
    bool ChangePassword,
    bool ManageQuotas,
    bool SuspendAccounts,
    bool ManageAliases,
    bool GenerateDkim,
    bool ManageQueue,
    bool ViewLogs);

public sealed record DetectedMailBackend(
    string BackendId,
    string DisplayName,
    string? ContainerName,
    string? AccountsFilePath,
    string? AliasFilePath,
    MailCapabilities Capabilities,
    string? ReadOnlyNote);

public sealed record MailAccount(
    string Email,
    string Domain,
    long UsedBytes,
    long? QuotaBytes,
    bool SendRestricted = false,
    bool ReceiveRestricted = false);

public sealed record MailAlias(string Source, string Destination);

public sealed record MailQueueItem(
    string QueueId,
    long SizeBytes,
    DateTimeOffset ArrivalUtc,
    string Sender,
    IReadOnlyList<string> Recipients,
    string Reason,
    bool IsHeld);

public sealed record DkimKeyInfo(string Domain, string Selector, string PublicKeyTxt, string SourcePath);

public sealed record MailServiceStatus(string Name, bool Active, string State);

public sealed record MailServerInventory(
    DetectedMailBackend Detected,
    string? MailHostname,
    IReadOnlyList<string> Domains,
    IReadOnlyList<MailAccount> Accounts,
    IReadOnlyList<MailAlias> Aliases,
    IReadOnlyList<MailQueueItem> Queue,
    IReadOnlyList<DkimKeyInfo> LocalDkimKeys,
    IReadOnlyList<MailServiceStatus> Services,
    bool WebmailDetected);

public sealed record DmarcPolicyConfig(
    string Domain,
    string Policy,
    string? SubdomainPolicy,
    int Percent,
    string Adkim,
    string Aspf,
    string? RuaEmail,
    string? RufEmail);

public sealed record SpfPolicyConfig(
    string Domain,
    bool AllowMx,
    bool AllowA,
    IReadOnlyList<string> Ip4,
    IReadOnlyList<string> Ip6,
    IReadOnlyList<string> Includes,
    string AllQualifier);

public sealed record GeneratedDnsRecord(
    string Host,
    string Type,
    string Value,
    string TerraformSnippet,
    IReadOnlyList<string> Warnings);

public sealed record MailDnsAudit(
    string Domain,
    bool HasMx,
    IReadOnlyList<string> MxRecords,
    string? SpfRecord,
    int SpfLookupCount,
    string? DmarcRecord,
    string? DmarcPolicy,
    bool DkimChecked,
    bool DkimMatchesLocal,
    string? DkimSelector,
    string? DkimDnsRecord,
    string? MtaStsRecord,
    string? PtrRecord,
    IReadOnlyList<string> Passing,
    IReadOnlyList<string> Warnings);

public static partial class MailValidation
{
    [GeneratedRegex("^[A-Za-z0-9._+\\-]{1,64}@[A-Za-z0-9.\\-]{1,253}$")]
    private static partial Regex EmailRx();

    [GeneratedRegex("^[A-Za-z0-9]([A-Za-z0-9.\\-]{0,251}[A-Za-z0-9])?$")]
    private static partial Regex DomainRx();

    [GeneratedRegex("^0$|^[1-9][0-9]{0,5}[KMGTP]?$")]
    private static partial Regex QuotaRx();

    // Postfix short ids are hex, long ids are base-52 alphanumeric; Exim ids are dash-separated. "ALL" is a postsuper keyword, so a minimum length of 6 keeps it out.
    [GeneratedRegex("^[A-Za-z0-9]{6,32}(?:-[A-Za-z0-9]{6,16}(?:-[A-Za-z0-9]{2,4})?)?$")]
    private static partial Regex QueueIdRx();

    [GeneratedRegex("^[A-Za-z0-9]([A-Za-z0-9._\\-]{0,62}[A-Za-z0-9])?$")]
    private static partial Regex DkimSelectorRx();

    private static void RejectDangerous(string value, string name, bool allowSlash = false)
    {
        if (string.IsNullOrEmpty(value)) throw new ArgumentException($"{name} cannot be empty.", nameof(value));
        if (value.Any(c => c == '\0' || char.IsControl(c) || c is '\r' or '\n'))
            throw new ArgumentException($"{name} contains invalid characters.", nameof(value));
        if (value.StartsWith('-')) throw new ArgumentException($"{name} cannot start with '-'.", nameof(value));
        if (!allowSlash && value.Contains('/')) throw new ArgumentException($"{name} cannot contain '/'.", nameof(value));
        if (value.Contains("..", StringComparison.Ordinal)) throw new ArgumentException($"{name} cannot contain '..'.", nameof(value));
    }

    public static string ValidateEmail(string email)
    {
        RejectDangerous(email, "Email", allowSlash: true);
        if (!EmailRx().IsMatch(email)) throw new ArgumentException($"Invalid email address '{email}'.", nameof(email));
        string[] parts = email.Split('@');
        string local = parts[0], domain = parts[1];
        if (local.StartsWith('.') || local.EndsWith('.') || local.Contains("..", StringComparison.Ordinal))
            throw new ArgumentException($"Invalid email address '{email}'.", nameof(email));
        ValidateDomain(domain);
        return email;
    }

    public static string ValidateDomain(string domain)
    {
        RejectDangerous(domain, "Domain");
        if (domain.StartsWith('-') || domain.StartsWith('.') || domain.EndsWith('.')
            || domain.Contains("..", StringComparison.Ordinal) || domain.Contains('_')
            || !DomainRx().IsMatch(domain))
            throw new ArgumentException($"Invalid domain '{domain}'.", nameof(domain));
        return domain;
    }

    public static string ValidateQuota(string quota)
    {
        if (string.IsNullOrEmpty(quota)) throw new ArgumentException("Quota cannot be empty.", nameof(quota));
        if (!QuotaRx().IsMatch(quota.Trim()))
            throw new ArgumentException($"Invalid quota '{quota}'. Use bytes or a K/M/G/T/P suffix.", nameof(quota));
        return quota.Trim();
    }

    public static string ValidateQueueId(string id)
    {
        RejectDangerous(id, "Queue ID");
        if (!QueueIdRx().IsMatch(id)) throw new ArgumentException($"Invalid queue ID '{id}'.", nameof(id));
        return id;
    }

    [GeneratedRegex("^[A-Za-z0-9]{6,}$")]
    private static partial Regex HexQueueIdRx();

    /// <summary>Alphanumeric Postfix queue id (short hex or long base-52 ids) for <c>postsuper -d</c>.</summary>
    public static string ValidatePostfixQueueId(string id)
    {
        ValidateQueueId(id);
        if (!HexQueueIdRx().IsMatch(id)) throw new ArgumentException($"Invalid Postfix queue ID '{id}'.", nameof(id));
        return id;
    }

    public static string ValidateDkimSelector(string selector)
    {
        RejectDangerous(selector, "DKIM selector");
        if (!DkimSelectorRx().IsMatch(selector)) throw new ArgumentException($"Invalid DKIM selector '{selector}'.", nameof(selector));
        return selector;
    }

    public static string ValidatePassword(string password)
    {
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password cannot be empty.", nameof(password));
        if (password.Length < 8) throw new ArgumentException("Password must be at least 8 characters.", nameof(password));
        if (password.Any(c => c is '\0' or '\r' or '\n'))
            throw new ArgumentException("Password cannot contain NUL or line breaks.", nameof(password));
        return password;
    }

    public static string ValidateContainerName(string name) =>
        Connectors.RemoteActionCommands.ValidateStrictIdentifier(name, "Container");

    public static string ValidateUnixFilePath(string path)
    {
        if (string.IsNullOrEmpty(path)) throw new ArgumentException("Path cannot be empty.", nameof(path));
        if (!path.StartsWith('/')) throw new ArgumentException("Path must be absolute.", nameof(path));
        if (path.Any(c => c == '\0' || char.IsControl(c) || c is '\r' or '\n'))
            throw new ArgumentException("Path contains invalid characters.", nameof(path));
        if (path.Split('/').Contains("..")) throw new ArgumentException("Path cannot contain '..'.", nameof(path));
        return path;
    }

    public static string BuildClientConfigText(string email, string mailHostname)
    {
        ValidateEmail(email);
        ValidateDomain(mailHostname);
        return
            $"Email: {email}\n" +
            $"IMAP: {mailHostname}:993, SSL/TLS, username = full email address\n" +
            $"SMTP: {mailHostname}:587, STARTTLS (or :465 with SSL/TLS), username = full email address\n";
    }
}
