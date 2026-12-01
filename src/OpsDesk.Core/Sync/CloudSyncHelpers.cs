using System.Net;
using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Sync;

/// <summary>Shared guards for the cloud backup clients: bounded downloads, safe provider text, response-shape errors.</summary>
internal static class CloudSyncHelpers
{
    /// <summary>Provider-supplied text is shown in the UI, so keep only a short, plain, single-line fragment (no IDs, tokens or markup).</summary>
    public static string SafeText(string? s, int max = 100)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        int trace = s.IndexOf("Trace ID", StringComparison.OrdinalIgnoreCase);
        if (trace >= 0) s = s[..trace];
        var sb = new StringBuilder();
        foreach (char c in s.Split('\r', '\n')[0])
        {
            if (sb.Length >= max) break;
            if (char.IsAsciiLetterOrDigit(c) || c is ' ' or '.' or ',' or '_' or '-' or ':' or '\'' or '(' or ')') sb.Append(c);
        }
        return sb.ToString().Trim();
    }

    /// <summary>Reads a response body, rejecting it by Content-Length first and by streamed byte count otherwise.</summary>
    public static async Task<byte[]> ReadCappedAsync(HttpResponseMessage res, long max, string provider, CancellationToken ct)
    {
        if (res.Content.Headers.ContentLength is { } len && len > max)
            throw new CloudSyncException($"The copy in {provider} is larger than {max / (1024 * 1024)} MB and was not downloaded.", HttpStatusCode.RequestEntityTooLarge);
        await using Stream stream = await res.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        byte[] buf = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buf, ct)) > 0)
        {
            if (ms.Length + n > max)
                throw new CloudSyncException($"The copy in {provider} is larger than {max / (1024 * 1024)} MB and was not downloaded.", HttpStatusCode.RequestEntityTooLarge);
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    /// <summary>Runs a response parser and turns malformed-shape failures into a <see cref="CloudSyncException"/> with an actionable message.</summary>
    public static T Parse<T>(Func<T> parse, string provider)
    {
        try { return parse(); }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or InvalidCastException or OverflowException)
        {
            throw new CloudSyncException($"{provider} returned an unexpected response. Try again later.");
        }
    }
}
