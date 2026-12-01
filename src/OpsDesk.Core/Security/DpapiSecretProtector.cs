using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Security;

/// <summary>
/// Encrypts secrets scoped to the current Windows user via Win32 DPAPI (crypt32.dll).
/// </summary>
public sealed class DpapiSecretProtector : ISecretProtector
{
    private const uint CryptProtectUiForbidden = 0x01;
    private static readonly byte[] LegacyEntropy = "OpsDesk.v1.HostSecrets"u8.ToArray();

    private readonly byte[] _entropy;
    private readonly bool _hasPurpose;

    public DpapiSecretProtector() : this(null) { }

    /// <summary>
    /// <paramref name="purpose"/> binds ciphertext to one store (e.g. "keepass", "ai") so a blob copied from another
    /// file will not decrypt. Values written without a purpose still decrypt through a legacy fallback.
    /// </summary>
    public DpapiSecretProtector(string? purpose)
    {
        _hasPurpose = !string.IsNullOrWhiteSpace(purpose);
        _entropy = _hasPurpose ? Encoding.UTF8.GetBytes("OpsDesk.v1.HostSecrets|" + purpose!.Trim()) : LegacyEntropy;
    }

    public string? Protect(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
            return null;

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Secret protection requires Windows DPAPI.");

        byte[] input = Encoding.UTF8.GetBytes(plaintext);

        DATA_BLOB dataIn = CreateBlob(input);
        DATA_BLOB entropyBlob = CreateBlob(_entropy);
        DATA_BLOB dataOut = default;

        try
        {
            bool ok = CryptProtectData(
                ref dataIn,
                "OpsDeskSecret",
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CryptProtectUiForbidden,
                out dataOut);

            if (!ok)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptProtectData failed.");

            byte[] output = new byte[dataOut.cbData];
            Marshal.Copy(dataOut.pbData, output, 0, output.Length);
            return Convert.ToBase64String(output);
        }
        finally
        {
            FreeHGlobalBlob(dataIn);
            FreeHGlobalBlob(entropyBlob);
            if (dataOut.pbData != IntPtr.Zero)
                LocalFree(dataOut.pbData);
        }
    }

    /// <summary>Returns null for empty, malformed, corrupted or foreign (other user/machine/purpose) ciphertext.</summary>
    public string? Unprotect(string? ciphertext)
    {
        if (string.IsNullOrWhiteSpace(ciphertext))
            return null;

        byte[] input;
        try
        {
            input = Convert.FromBase64String(ciphertext);
        }
        catch (FormatException)
        {
            return null;
        }

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Secret protection requires Windows DPAPI.");

        string? result = TryUnprotect(input, _entropy);
        if (result is null && _hasPurpose)
            result = TryUnprotect(input, LegacyEntropy);
        return result;
    }

    private static string? TryUnprotect(byte[] input, byte[] entropy)
    {
        DATA_BLOB dataIn = CreateBlob(input);
        DATA_BLOB entropyBlob = CreateBlob(entropy);
        DATA_BLOB dataOut = default;

        try
        {
            bool ok = CryptUnprotectData(
                ref dataIn,
                IntPtr.Zero,
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CryptProtectUiForbidden,
                out dataOut);

            if (!ok)
                return null;

            byte[] output = new byte[dataOut.cbData];
            Marshal.Copy(dataOut.pbData, output, 0, output.Length);
            return Encoding.UTF8.GetString(output);
        }
        catch (Exception ex) when (ex is Win32Exception or CryptographicException or ArgumentException)
        {
            return null;
        }
        finally
        {
            FreeHGlobalBlob(dataIn);
            FreeHGlobalBlob(entropyBlob);
            if (dataOut.pbData != IntPtr.Zero)
                LocalFree(dataOut.pbData);
        }
    }

    private static DATA_BLOB CreateBlob(byte[] bytes)
    {
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return new DATA_BLOB { cbData = bytes.Length, pbData = ptr };
    }

    private static void FreeHGlobalBlob(DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero)
            Marshal.FreeHGlobal(blob.pbData);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
