using System.Globalization;
using System.Text.Json;

namespace OpsDesk.Core.Kubernetes;

/// <summary>Shared, bounded helpers for transient kubectl JSON. No cluster output is persisted.</summary>
internal static class K8sJson
{
    /// <summary>Finds the first valid JSON object/array, tolerating warnings before and diagnostics after it.</summary>
    internal static string? TrimJson(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string t = text.Trim();
        string? best = null;
        for (int start = 0; start < t.Length; start++)
        {
            if (t[start] is not ('{' or '[')) continue;
            int end = MatchingEnd(t, start);
            if (end <= start) continue;
            string candidate = t.Substring(start, end - start + 1);
            try
            {
                using JsonDocument doc = JsonDocument.Parse(candidate);
                if (doc.RootElement.ValueKind is JsonValueKind.Object or JsonValueKind.Array
                    && (best is null || candidate.Length > best.Length))
                    best = candidate;
            }
            catch (JsonException)
            {
                // A warning may contain braces/brackets; keep looking for the real payload.
            }
        }
        return best;
    }

    private static int MatchingEnd(string text, int start)
    {
        char open = text[start];
        char close = open == '{' ? '}' : ']';
        int depth = 0;
        bool inString = false;
        bool escaped = false;
        for (int i = start; i < text.Length; i++)
        {
            char c = text[i];
            if (inString)
            {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"') { inString = true; continue; }
            if (c == open) depth++;
            else if (c == close)
            {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    internal static IEnumerable<JsonElement> Items(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray();
        if (root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("items", out JsonElement items)
            && items.ValueKind == JsonValueKind.Array)
            return items.EnumerateArray();
        return [];
    }

    internal static JsonElement Obj(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Object ? v : default;

    internal static JsonElement Value(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) ? v : default;

    internal static string Str(JsonElement e, string name)
    {
        JsonElement v = Value(e, name);
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString()?.Trim() ?? "",
            JsonValueKind.Number => v.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => ""
        };
    }

    internal static int Int(JsonElement e, string name) =>
        Value(e, name).ValueKind == JsonValueKind.Number && Value(e, name).TryGetInt32(out int n) ? n : 0;

    internal static long Long(JsonElement e, string name) =>
        Value(e, name).ValueKind == JsonValueKind.Number && Value(e, name).TryGetInt64(out long n) ? n : 0;

    internal static bool Bool(JsonElement e, string name)
    {
        JsonElement v = Value(e, name);
        return v.ValueKind == JsonValueKind.True
            || (v.ValueKind == JsonValueKind.String && bool.TryParse(v.GetString(), out bool b) && b);
    }

    internal static double Double(JsonElement e, string name) =>
        Value(e, name).ValueKind == JsonValueKind.Number && Value(e, name).TryGetDouble(out double n) ? n : 0;

    internal static IReadOnlyList<string> Strings(JsonElement e, string name)
    {
        JsonElement v = Value(e, name);
        if (v.ValueKind != JsonValueKind.Array) return [];
        return v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList();
    }

    internal static DateTimeOffset? TryTime(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset dt)
            ? dt
            : null;
}
