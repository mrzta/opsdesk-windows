using System.Globalization;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Snippets;

/// <summary>
/// Extracts and renders <c>{{variable}}</c> placeholders in command snippets while ignoring Go-template
/// syntax such as <c>{{.Names}}</c>.
/// </summary>
public static partial class SnippetTemplate
{
    private static readonly HashSet<string> BuiltInVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        "host",
        "hostname",
        "user",
        "port"
    };

    [GeneratedRegex(@"\{\{([a-zA-Z][a-zA-Z0-9_-]*)\}\}")]
    private static partial Regex PlaceholderRegex();

    public static IReadOnlyList<string> ExtractVariables(string? template)
    {
        if (string.IsNullOrEmpty(template)) return [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();
        foreach (Match m in PlaceholderRegex().Matches(template))
        {
            string name = m.Groups[1].Value;
            if (seen.Add(name))
                ordered.Add(name);
        }
        return ordered;
    }

    public static IReadOnlyList<string> GetPromptVariables(string? template) =>
        ExtractVariables(template).Where(v => !BuiltInVariables.Contains(v)).ToArray();

    // Conservative heuristic: commands matching any of these are treated as mutating even when the snippet says read-only
    // (edited/imported snippets can lie). False positives only cost an extra confirmation.
    private static readonly Regex DestructivePattern = new(
        @"(?<![\w-])(?:rm\s+(?:-\S*[rRfF]\S*|--recursive|--force|--no-preserve-root)"
        + @"|mkfs(?:\.\w+)?|wipefs|sfdisk|parted|shred|truncate|dd\s[^|;&\n]*\bof="
        + @"|shutdown|reboot|poweroff|halt|init\s+[06]|kill|pkill|killall|userdel|chmod\s+-\S*R|chown\s+-\S*R"
        + @"|systemctl\s+(?:--?\S+\s+)*(?:stop|disable|mask|kill|isolate)"
        + @"|docker(?:\s+compose)?\s[^;&|\n]*?\b(?:rm|rmi|prune|kill|stop|down)"
        + @"|kubectl\s[^;&|\n]*?\bdelete"
        + @"|(?:apt|apt-get|yum|dnf|apk)\s[^;&|\n]*?\b(?:remove|purge|autoremove|erase|del)"
        + @"|drop\s+(?:database|table|schema|user)|delete\s+from)"
        + @"|>\s*/dev/(?:sd|nvme|vd|hd|xvd|mmcblk)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>True when the command text contains an obviously destructive operation (rm -rf, mkfs, dd of=, shutdown, systemctl stop, docker rm/prune, DROP DATABASE, writes to block devices...).</summary>
    public static bool LooksDestructive(string? commandTemplate)
    {
        if (string.IsNullOrWhiteSpace(commandTemplate)) return false;
        try { return DestructivePattern.IsMatch(commandTemplate); }
        catch (RegexMatchTimeoutException) { return true; }
    }

    /// <summary>Declared mutating flag OR destructive-looking command: consumers must confirm when this is true.</summary>
    public static bool IsEffectivelyMutating(CommandSnippet snippet)
    {
        ArgumentNullException.ThrowIfNull(snippet);
        return snippet.IsMutating || LooksDestructive(snippet.CommandTemplate);
    }

    public static string Render(
        string template,
        HostConfig? host = null,
        IReadOnlyDictionary<string, string>? values = null,
        bool shellQuoteUserValues = true,
        bool requireAll = true)
    {
        if (string.IsNullOrEmpty(template)) return string.Empty;

        Dictionary<string, string> lookup = new(StringComparer.OrdinalIgnoreCase);
        if (values is not null)
        {
            foreach (KeyValuePair<string, string> kv in values)
                lookup[kv.Key] = kv.Value;
        }

        return PlaceholderRegex().Replace(template, match =>
        {
            string key = match.Groups[1].Value;
            string? raw = null;
            if (TryResolveBuiltIn(key, host, out string builtIn))
                raw = builtIn;
            else if (lookup.TryGetValue(key, out string? rawVal))
            {
                if (requireAll && string.IsNullOrEmpty(rawVal))
                    throw new ArgumentException($"Snippet parameter '{{{{{key}}}}}' cannot be empty.");
                raw = rawVal;
            }
            else if (requireAll)
                throw new ArgumentException($"Missing value for snippet parameter '{{{{{key}}}}}'.");

            if (raw is null) return match.Value;
            if (raw.Contains('\0'))
                throw new ArgumentException($"Snippet parameter '{{{{{key}}}}}' contains an invalid character.");
            if (!shellQuoteUserValues) return raw;

            string before = template[..match.Index];
            if (IsInsideShellQuotes(before))
                throw new ArgumentException($"Snippet parameter '{{{{{key}}}}}' sits inside quotes; place it unquoted so it can be quoted safely.");
            if (IsUnsafeContext(before))
                throw new ArgumentException($"Snippet parameter '{{{{{key}}}}}' sits in an escaped, backtick or $'...' context; place it unquoted so it can be quoted safely.");
            if (raw.StartsWith('-') && !HasDoubleDashToken(before))
                throw new ArgumentException($"Snippet parameter '{{{{{key}}}}}' cannot start with '-' (it would be read as an option). Put '--' before it in the command.");
            return RemoteActionCommands.ShellQuote(raw);
        });
    }

    private static bool HasDoubleDashToken(string before)
    {
        int end = before.Length;
        if (end == 0 || before[end - 1] is not (' ' or '\t')) return false;
        string trimmed = before.TrimEnd(' ', '\t');
        if (!trimmed.EndsWith("--", StringComparison.Ordinal)) return false;
        return trimmed.Length == 2 || char.IsWhiteSpace(trimmed[^3]);
    }

    private static bool IsUnsafeContext(string prefix)
    {
        if (prefix.Length > 0 && prefix[^1] == '\\')
        {
            int slashes = 0;
            for (int i = prefix.Length - 1; i >= 0 && prefix[i] == '\\'; i--) slashes++;
            if (slashes % 2 == 1) return true;
        }

        bool inSingle = false, inDouble = false, inAnsiC = false;
        int backticks = 0;
        for (int i = 0; i < prefix.Length; i++)
        {
            char c = prefix[i];
            if (inAnsiC)
            {
                if (c == '\\') i++;
                else if (c == '\'') inAnsiC = false;
            }
            else if (inSingle)
            {
                if (c == '\'') inSingle = false;
            }
            else if (c == '\\') i++;
            else if (c == '`') backticks++;
            else if (inDouble)
            {
                if (c == '"') inDouble = false;
            }
            else if (c == '"') inDouble = true;
            else if (c == '\'')
            {
                if (i > 0 && prefix[i - 1] == '$') inAnsiC = true;
                else inSingle = true;
            }
        }

        return inAnsiC || backticks % 2 == 1;
    }

    private static bool IsInsideShellQuotes(string prefix)
    {
        char quote = '\0';
        bool ansiC = false;
        for (int i = 0; i < prefix.Length; i++)
        {
            char c = prefix[i];
            if (quote == '\'')
            {
                if (ansiC && c == '\\') i++;
                else if (c == '\'') { quote = '\0'; ansiC = false; }
            }
            else if (c == '\\') i++;
            else if (quote == '"')
            {
                if (c == '"') quote = '\0';
            }
            else if (c is '\'' or '"')
            {
                quote = c;
                ansiC = c == '\'' && i > 0 && prefix[i - 1] == '$';
            }
        }

        return quote != '\0';
    }

    private static bool TryResolveBuiltIn(string key, HostConfig? host, out string value)
    {
        value = string.Empty;
        if (host is null) return false;
        switch (key.ToLowerInvariant())
        {
            case "host":
                value = string.IsNullOrWhiteSpace(host.Name) ? host.Hostname : host.Name;
                return true;
            case "hostname":
                value = host.Hostname;
                return true;
            case "user":
                value = host.Username;
                return true;
            case "port":
                value = (host.Port > 0 ? host.Port : 22).ToString(CultureInfo.InvariantCulture);
                return true;
            default:
                return false;
        }
    }
}
