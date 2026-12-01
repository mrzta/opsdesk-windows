using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Transfers;

public sealed record FileTextPreviewResult(
    string Text,
    string EncodingName,
    long SampledBytes,
    long TotalBytes,
    bool IsBinary,
    bool IsTruncated,
    bool IsEmpty,
    bool IsJsonLike,
    int LineCount);

public sealed record PreviewDisplayLine(
    int LineNumber,
    string Text,
    bool IsContinuation = false)
{
    public string LineLabel => IsContinuation ? "↳" : LineNumber.ToString(CultureInfo.InvariantCulture);
}

/// <summary>
/// Decodes sampled remote/S3 file bytes (UTF-8, UTF-16 BOMs, optional gzip), detects binary vs. text,
/// safely handles multi-byte truncation, pretty-prints JSON, and chunks ultra-long lines for virtualized WinUI display.
/// </summary>
public static class TextPreviewHelper
{
    private static readonly string[] JsonExtensions =
    [
        ".json", ".tfstate", ".tfvars.json", ".geojson", ".arb"
    ];

    public static FileTextPreviewResult Decode(
        byte[] raw,
        long totalBytes,
        int maxBytes,
        string? fileName = null,
        string? contentEncoding = null)
    {
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        string encodingLabelPrefix = string.Empty;
        byte[] payload = raw;

        if (!string.IsNullOrWhiteSpace(contentEncoding)
            && contentEncoding.Contains("gzip", StringComparison.OrdinalIgnoreCase)
            && payload.Length >= 2
            && payload[0] == 0x1F
            && payload[1] == 0x8B)
        {
            if (TryGunzipPrefix(payload, maxBytes + 1, out byte[] decompressed))
            {
                payload = decompressed;
                encodingLabelPrefix = "gzip · ";
            }
        }

        if (payload.Length == 0)
        {
            return new FileTextPreviewResult(
                Text: string.Empty,
                EncodingName: encodingLabelPrefix + "Empty",
                SampledBytes: 0,
                TotalBytes: Math.Max(0, totalBytes),
                IsBinary: false,
                IsTruncated: false,
                IsEmpty: true,
                IsJsonLike: HasJsonFileName(fileName),
                LineCount: 0);
        }

        bool truncated = payload.Length > maxBytes || (totalBytes > maxBytes && payload.Length >= maxBytes);
        byte[] slice = payload.Length > maxBytes ? payload[..maxBytes] : payload;

        // Detect BOM before binary NUL check because UTF-16 legitimately contains 0x00 bytes.
        if (slice.Length >= 2 && slice[0] == 0xFF && slice[1] == 0xFE)
        {
            int bodyLen = slice.Length - 2;
            if ((bodyLen & 1) == 1) bodyLen--;
            string utf16Le = NormalizeText(Encoding.Unicode.GetString(slice, 2, bodyLen));
            return BuildTextResult(utf16Le, encodingLabelPrefix + "UTF-16 LE", slice.Length, totalBytes, truncated, fileName);
        }

        if (slice.Length >= 2 && slice[0] == 0xFE && slice[1] == 0xFF)
        {
            int bodyLen = slice.Length - 2;
            if ((bodyLen & 1) == 1) bodyLen--;
            string utf16Be = NormalizeText(Encoding.BigEndianUnicode.GetString(slice, 2, bodyLen));
            return BuildTextResult(utf16Be, encodingLabelPrefix + "UTF-16 BE", slice.Length, totalBytes, truncated, fileName);
        }

        string encName = "UTF-8";
        int startOffset = 0;
        if (slice.Length >= 3 && slice[0] == 0xEF && slice[1] == 0xBB && slice[2] == 0xBF)
        {
            startOffset = 3;
            encName = "UTF-8 (BOM)";
        }

        int endLength = slice.Length;
        if (truncated && endLength > startOffset)
            endLength = TrimIncompleteUtf8Tail(slice, startOffset, endLength);

        ReadOnlySpan<byte> body = slice.AsSpan(startOffset, Math.Max(0, endLength - startOffset));
        if (LooksBinary(body))
        {
            long displayTotal = totalBytes > 0 ? totalBytes : slice.Length;
            string notice = $"[Binary file ({DiskMetric.FormatBytes(displayTotal)}) — cannot preview as text. Click Download to save locally.]";
            return new FileTextPreviewResult(
                Text: notice,
                EncodingName: encodingLabelPrefix + "Binary",
                SampledBytes: slice.Length,
                TotalBytes: displayTotal,
                IsBinary: true,
                IsTruncated: truncated,
                IsEmpty: false,
                IsJsonLike: false,
                LineCount: 1);
        }

        string decoded = NormalizeText(Encoding.UTF8.GetString(body));
        return BuildTextResult(decoded, encodingLabelPrefix + encName, slice.Length, totalBytes, truncated, fileName);
    }

    public static bool TryFormatJson(string text, out string formatted)
    {
        formatted = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return false;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(text, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });

            using MemoryStream ms = new();
            using (Utf8JsonWriter writer = new(ms, new JsonWriterOptions { Indented = true }))
            {
                doc.RootElement.WriteTo(writer);
            }

            formatted = Encoding.UTF8.GetString(ms.ToArray());
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static IReadOnlyList<PreviewDisplayLine> SplitForVirtualDisplay(string text, int maxSegmentChars = 2000)
    {
        if (string.IsNullOrEmpty(text)) return [];
        if (maxSegmentChars < 64) maxSegmentChars = 64;

        string normalized = NormalizeText(text);
        string[] rawLines = normalized.Split('\n');
        var result = new List<PreviewDisplayLine>(rawLines.Length);

        for (int i = 0; i < rawLines.Length; i++)
        {
            int lineNum = i + 1;
            string line = rawLines[i];
            if (line.Length <= maxSegmentChars)
            {
                result.Add(new PreviewDisplayLine(lineNum, line, IsContinuation: false));
                continue;
            }

            int offset = 0;
            bool first = true;
            while (offset < line.Length)
            {
                int take = Math.Min(maxSegmentChars, line.Length - offset);
                result.Add(new PreviewDisplayLine(lineNum, line.Substring(offset, take), IsContinuation: !first));
                offset += take;
                first = false;
            }
        }

        return result;
    }

    public static long ParseTotalLengthFromContentRange(string? contentRange)
    {
        if (string.IsNullOrWhiteSpace(contentRange)) return -1;
        int slash = contentRange.LastIndexOf('/');
        if (slash < 0 || slash == contentRange.Length - 1) return -1;
        string tail = contentRange[(slash + 1)..].Trim();
        return long.TryParse(tail, NumberStyles.Integer, CultureInfo.InvariantCulture, out long total) && total >= 0
            ? total
            : -1;
    }

    private static FileTextPreviewResult BuildTextResult(
        string text,
        string encodingName,
        long sampledBytes,
        long totalBytes,
        bool isTruncated,
        string? fileName)
    {
        bool isJson = HasJsonFileName(fileName) || LooksLikeJson(text);
        int lines = CountLines(text);
        return new FileTextPreviewResult(
            Text: text,
            EncodingName: encodingName,
            SampledBytes: sampledBytes,
            TotalBytes: totalBytes > 0 ? totalBytes : sampledBytes,
            IsBinary: false,
            IsTruncated: isTruncated,
            IsEmpty: text.Length == 0,
            IsJsonLike: isJson,
            LineCount: lines);
    }

    private static bool TryGunzipPrefix(byte[] compressed, int maxOutputBytes, out byte[] result)
    {
        result = [];
        try
        {
            using MemoryStream inMs = new(compressed);
            using GZipStream gz = new(inMs, CompressionMode.Decompress);
            using MemoryStream outMs = new();
            byte[] buf = new byte[16384];

            while (outMs.Length < maxOutputBytes)
            {
                int toRead = (int)Math.Min(buf.Length, maxOutputBytes - outMs.Length);
                int read;
                try
                {
                    read = gz.Read(buf, 0, toRead);
                }
                catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
                {
                    // Truncated range-read gzip still leaves valid decoded prefix bytes in outMs.
                    break;
                }

                if (read <= 0) break;
                outMs.Write(buf, 0, read);
            }

            if (outMs.Length == 0) return false;
            result = outMs.ToArray();
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static int TrimIncompleteUtf8Tail(byte[] buffer, int start, int end)
    {
        int i = end - 1;
        int contCount = 0;
        while (i >= start && contCount < 3 && (buffer[i] & 0b1100_0000) == 0b1000_0000)
        {
            contCount++;
            i--;
        }

        if (i < start) return end;

        byte lead = buffer[i];
        int expectedLen =
            (lead & 0b1000_0000) == 0 ? 1 :
            (lead & 0b1110_0000) == 0b1100_0000 ? 2 :
            (lead & 0b1111_0000) == 0b1110_0000 ? 3 :
            (lead & 0b1111_1000) == 0b1111_0000 ? 4 : 1;

        int actualLen = end - i;
        return actualLen < expectedLen ? i : end;
    }

    private static bool LooksBinary(ReadOnlySpan<byte> bytes)
    {
        int inspectLen = Math.Min(bytes.Length, 8192);
        if (inspectLen == 0) return false;

        int suspicious = 0;
        for (int i = 0; i < inspectLen; i++)
        {
            byte b = bytes[i];
            if (b == 0) return true;
            if (b < 0x20 && b != (byte)'\t' && b != (byte)'\n' && b != (byte)'\r' && b != (byte)'\f' && b != (byte)'\b')
                suspicious++;
        }

        return suspicious * 10 > inspectLen;
    }

    private static string NormalizeText(string text) =>
        text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\0", string.Empty);

    private static int CountLines(string text)
    {
        if (text.Length == 0) return 0;
        int count = 1;
        foreach (char c in text)
            if (c == '\n') count++;
        return count;
    }

    private static bool HasJsonFileName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName)) return false;
        string lower = fileName.Trim().ToLowerInvariant();
        if (lower.Contains(".tfstate", StringComparison.Ordinal)) return true;
        return JsonExtensions.Any(ext => lower.EndsWith(ext, StringComparison.Ordinal));
    }

    private static bool LooksLikeJson(string text)
    {
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c)) continue;
            return c is '{' or '[';
        }
        return false;
    }
}
