using System.Security.Cryptography;
using OpsDesk.Core.NativeInterop;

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
        return !string.IsNullOrEmpty(nonce) && RustCore.IsValidNonce(nonce);
    }

    public static string Validate(string nonce) =>
        IsValid(nonce) ? nonce : throw new ArgumentException("Nonce must be 8-64 lowercase hex characters.", nameof(nonce));

    public static string Header(string name, string? nonce) =>
        RustCore.NonceHeader(name, nonce)
        ?? throw new ArgumentException("Nonce must be 8-64 lowercase hex characters.", nameof(nonce));

    /// <summary>Rewrites every <c>"===NAME==="</c> header in a script into its nonce form (no-op without a nonce).</summary>
    public static string Apply(string script, string? nonce) =>
        string.IsNullOrEmpty(nonce)
            ? script
            : RustCore.NonceApply(script, nonce)
                ?? throw new ArgumentException("Nonce must be 8-64 lowercase hex characters.", nameof(nonce));

    /// <summary>Parses a section header. With a nonce only nonce-carrying headers match; without one the legacy form does.</summary>
    public static bool TryParseHeader(string line, string? nonce, out string name)
    {
        return RustCore.TryParseNonceHeader(line, nonce, out name);
    }
}
