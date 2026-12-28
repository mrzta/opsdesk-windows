using System.Text.RegularExpressions;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Terminal;

/// <summary>Clickable-URL support and transcript export for the embedded terminal.</summary>
public static partial class TerminalLinks
{
    private const int MaxScanChars = 1_000_000;
    private const int MaxUrlLength = 2048;

    [GeneratedRegex("""\bhttps?://[^\s<>"'`\]]{1,2048}""", RegexOptions.IgnoreCase, 500)]
    private static partial Regex HttpUrl();

    [GeneratedRegex("""\bwww\.[^\s<>"'`\]]{1,2048}""", RegexOptions.IgnoreCase, 500)]
    private static partial Regex WwwUrl();

    /// <summary>Distinct http(s) URLs on screen text, in order, capped for menu display.</summary>
    public static IReadOnlyList<string> ExtractUrls(string? text, int max = 20)
    {
        if (string.IsNullOrEmpty(text) || max <= 0) return [];
        if (text.Length > MaxScanChars) text = text[^MaxScanChars..];
        try
        {
            IReadOnlyList<string> native = RustCore.TerminalExtractUrls(text, max);
            if (native.Count > 0 || text.Length > 0)
                return native;
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        try
        {
            foreach (Match m in HttpUrl().Matches(text))
            {
                Add(m.Value);
                if (result.Count >= max) break;
            }
            if (result.Count < max)
                foreach (Match m in WwwUrl().Matches(text))
                {
                    Add("https://" + m.Value);
                    if (result.Count >= max) break;
                }
        }
        catch (RegexMatchTimeoutException) { }
        return result;

        void Add(string url)
        {
            url = url.TrimEnd('.', ',', ';', ':', '!', '?', ')');
            if (url.Length < 9 || url.Length > MaxUrlLength) return;
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host)) return;
            if (!seen.Add(url)) return;
            if (result.Count < max) result.Add(url);
        }
    }

    /// <summary>Transcript file path for a host session.</summary>
    public static string TranscriptPath(string hostName, DateTimeOffset when)
    {
        string safe = string.Concat(hostName.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_'));
        if (safe.Length == 0) safe = "session";
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "OpsDesk", "transcripts", $"{safe}-{when:yyyyMMdd-HHmmss}.log");
    }
}
