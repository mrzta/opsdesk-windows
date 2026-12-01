using System.Text.Json;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Mail.Backends;

/// <summary>
/// Shared tolerant parsers for mail inventory probes. All parsers skip lines they
/// do not understand instead of failing the whole inventory.
/// </summary>
internal static class MailParsing
{
    internal static string Lf(string s) => s.Replace("\r\n", "\n");

    internal static IEnumerable<string> Lines(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("@@", StringComparison.Ordinal));

    private static readonly Regex SizeRx = new(@"^\s*(\d+(?:\.\d+)?)\s*([KMGTPE]?)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Parses docker-mailserver style human sizes (12M, 1G, 0, ~). Null means unlimited/unknown.</summary>
    internal static long? HumanSizeToBytes(string? s)
    {
        if (string.IsNullOrWhiteSpace(s) || s.Trim() == "~") return null;
        Match m = SizeRx.Match(s.Trim());
        if (!m.Success || !double.TryParse(m.Groups[1].Value,
                System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out double n))
            return null;
        long mult = m.Groups[2].Value.ToUpperInvariant() switch
        {
            "K" => 1024L,
            "M" => 1024L * 1024,
            "G" => 1024L * 1024 * 1024,
            "T" => 1024L * 1024 * 1024 * 1024,
            "P" => 1024L * 1024 * 1024 * 1024 * 1024,
            "E" => 1024L * 1024 * 1024 * 1024 * 1024 * 1024,
            _ => 1L
        };
        double bytes = n * mult;
        return bytes >= long.MaxValue ? long.MaxValue : (long)bytes;
    }

    internal static string DomainOf(string email, string? fallbackHost)
    {
        int at = email.LastIndexOf('@');
        if (at > 0 && at < email.Length - 1) return email[(at + 1)..];
        return fallbackHost ?? "";
    }

    internal static string EmailOrQualified(string user, string? fallbackHost)
    {
        if (user.Contains('@')) return user;
        return string.IsNullOrEmpty(fallbackHost) ? user : user + "@" + fallbackHost;
    }

    /// <summary>Parses one postqueue -j NDJSON line. Returns null for bad lines (caller skips).</summary>
    internal static MailQueueItem? ParsePostqueueJson(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return null;
            string qid = r.TryGetProperty("queue_id", out JsonElement q) && q.ValueKind == JsonValueKind.String
                ? q.GetString() ?? "" : "";
            if (string.IsNullOrEmpty(qid)) return null;
            string qname = r.TryGetProperty("queue_name", out JsonElement qn) && qn.ValueKind == JsonValueKind.String
                ? qn.GetString() ?? "" : "";
            long size = 0;
            if (r.TryGetProperty("message_size", out JsonElement ms) && ms.ValueKind == JsonValueKind.Number)
                size = ms.TryGetInt64(out long v) ? v : 0;
            DateTimeOffset arrival = DateTimeOffset.UtcNow;
            if (r.TryGetProperty("arrival_time", out JsonElement at) && at.ValueKind == JsonValueKind.Number
                && at.TryGetInt64(out long secs))
            {
                try { arrival = DateTimeOffset.FromUnixTimeSeconds(secs); } catch { }
            }
            string sender = r.TryGetProperty("sender", out JsonElement se) && se.ValueKind == JsonValueKind.String
                ? se.GetString() ?? "" : "";
            var recipients = new List<string>();
            string reason = "";
            if (r.TryGetProperty("recipients", out JsonElement rc) && rc.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement e in rc.EnumerateArray())
                {
                    if (e.ValueKind == JsonValueKind.String)
                    {
                        string? a = e.GetString();
                        if (!string.IsNullOrEmpty(a)) recipients.Add(a);
                    }
                    else if (e.ValueKind == JsonValueKind.Object)
                    {
                        if (e.TryGetProperty("address", out JsonElement a) && a.ValueKind == JsonValueKind.String)
                        {
                            string? addr = a.GetString();
                            if (!string.IsNullOrEmpty(addr)) recipients.Add(addr);
                        }
                        if (string.IsNullOrEmpty(reason) && e.TryGetProperty("delay_reason", out JsonElement dr)
                            && dr.ValueKind == JsonValueKind.String)
                            reason = dr.GetString() ?? "";
                    }
                }
            }
            return new MailQueueItem(qid, size, arrival, sender, recipients, reason,
                qname.Equals("hold", StringComparison.OrdinalIgnoreCase));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static readonly Regex EximHeaderRx = new(
        @"^\s*\S+\s+\S+\s+(\S+?)(?:\s|$)", RegexOptions.Compiled);

    /// <summary>
    /// Tolerant exim -bp parser: header lines (age size id) start items, indented
    /// non-header lines are recipients. Caps at 200 items.
    /// </summary>
    internal static IReadOnlyList<MailQueueItem> ParseEximBp(IEnumerable<string> rawLines)
    {
        var items = new List<MailQueueItem>();
        string? id = null;
        var rcpts = new List<string>();
        void Flush()
        {
            if (id is null || items.Count >= 200) return;
            items.Add(new MailQueueItem(id, 0, DateTimeOffset.UtcNow, "", rcpts.ToList(), "", false));
        }
        foreach (string line in rawLines)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            Match m = EximHeaderRx.Match(line);
            bool indented = line.Length > 0 && char.IsWhiteSpace(line[0]);
            if (!indented && m.Success && line.Contains('-'))
            {
                Flush();
                if (items.Count >= 200) return items;
                id = m.Groups[1].Value;
                rcpts = new List<string>();
            }
            else if (id is not null && items.Count < 200)
            {
                string t = line.Trim();
                if (t.Length > 0 && !t.StartsWith('<') && !t.StartsWith("***", StringComparison.Ordinal))
                    rcpts.Add(t.Split(' ')[0]);
            }
        }
        Flush();
        return items;
    }

    /// <summary>Decodes a base64 DKIM payload (whitespace-tolerant). Null when undecodable.</summary>
    internal static string? TryDecodeBase64(string b64)
    {
        try
        {
            string clean = new(b64.Where(c => !char.IsWhiteSpace(c)).ToArray());
            if (clean.Length == 0) return null;
            return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(clean));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Derives (domain, selector) from a keys layout path like .../keys/example.com/mail.txt.</summary>
    internal static (string Domain, string Selector) DkimNames(string path)
    {
        string[] parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        string file = parts.Length > 0 ? parts[^1] : path;
        string selector = file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)
            ? file[..^4] : file;
        string domain = parts.Length > 1 ? parts[^2] : "";
        return (domain, selector);
    }

    internal static bool IsWebmailImage(string name, string image) =>
        name.Contains("roundcube", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("snappymail", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("webmail", StringComparison.OrdinalIgnoreCase) ||
        image.Contains("roundcube", StringComparison.OrdinalIgnoreCase) ||
        image.Contains("snappymail", StringComparison.OrdinalIgnoreCase) ||
        image.Contains("webmail", StringComparison.OrdinalIgnoreCase);

    internal static bool SvcActive(string state) =>
        state.Equals("active", StringComparison.OrdinalIgnoreCase) ||
        state.Equals("running", StringComparison.OrdinalIgnoreCase);
}
