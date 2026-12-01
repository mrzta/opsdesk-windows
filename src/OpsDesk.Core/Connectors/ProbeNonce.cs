using System.Security.Cryptography;

namespace OpsDesk.Core.Connectors;

/// <summary>
/// Per-run nonce for remote probe section headers. Headers become <c>===NONCE:NAME===</c> so that
/// remote output (log lines, hostnames, file names) cannot spoof a section it does not control.
/// </summary>
public static class ProbeNonce
{
    public const int DefaultLength = 8;

    public static string Generate(int length = DefaultLength)
    {
        if (length < 8 || length > 64) throw new ArgumentOutOfRangeException(nameof(length));
        return Convert.ToHexStringLower(RandomNumberGenerator.GetBytes((length + 1) / 2))[..length];
    }

    public static bool IsValid(string? nonce)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length is < 8 or > 64) return false;
        foreach (char c in nonce)
            if (!(c is >= '0' and <= '9' || c is >= 'a' and <= 'f')) return false;
        return true;
    }

    public static string Validate(string nonce) =>
        IsValid(nonce) ? nonce : throw new ArgumentException("Nonce must be 8-64 lowercase hex characters.", nameof(nonce));

    public static string Header(string name, string? nonce) =>
        string.IsNullOrEmpty(nonce) ? $"==={name}===" : $"==={Validate(nonce)}:{name}===";

    /// <summary>Rewrites every <c>"===NAME==="</c> header in a script into its nonce form (no-op without a nonce).</summary>
    public static string Apply(string script, string? nonce) =>
        string.IsNullOrEmpty(nonce) ? script : script.Replace("\"===", $"\"==={Validate(nonce)}:", StringComparison.Ordinal);

    /// <summary>Parses a section header. With a nonce only nonce-carrying headers match; without one the legacy form does.</summary>
    public static bool TryParseHeader(string line, string? nonce, out string name)
    {
        name = string.Empty;
        if (line.Length <= 6 || !line.StartsWith("===", StringComparison.Ordinal) || !line.EndsWith("===", StringComparison.Ordinal))
            return false;

        string inner = line[3..^3].Trim();
        if (!string.IsNullOrEmpty(nonce))
        {
            string prefix = nonce + ":";
            if (!inner.StartsWith(prefix, StringComparison.Ordinal)) return false;
            inner = inner[prefix.Length..].Trim();
        }

        if (inner.Length == 0) return false;
        name = inner;
        return true;
    }
}
