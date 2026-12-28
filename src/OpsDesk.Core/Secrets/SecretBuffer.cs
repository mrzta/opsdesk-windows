using System.Security.Cryptography;
using System.Text;

namespace OpsDesk.Core.Secrets;

/// <summary>
/// Long-lived secret holder: keeps the value as UTF-8 bytes that are zeroed on <see cref="Dispose"/>, so a cached password
/// does not linger as an immortal managed string. <see cref="Reveal"/> creates a short-lived string for the caller.
/// </summary>
public sealed class SecretBuffer : IDisposable
{
    private byte[]? _bytes;

    private SecretBuffer(byte[] bytes) => _bytes = bytes;

    public static SecretBuffer From(string value) => new(Encoding.UTF8.GetBytes(value));

    public string Reveal()
    {
        byte[]? b = _bytes;
        return b is null ? string.Empty : Encoding.UTF8.GetString(b);
    }

    public void Dispose()
    {
        byte[]? b = Interlocked.Exchange(ref _bytes, null);
        if (b is not null) CryptographicOperations.ZeroMemory(b);
    }
}
