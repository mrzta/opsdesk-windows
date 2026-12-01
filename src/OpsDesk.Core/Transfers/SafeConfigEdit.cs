using System.Text;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Transfers;

/// <summary>Builds the scripts and diffs behind the "safe save" flow for root-owned config files.</summary>
public static class SafeConfigEdit
{
    private static readonly string[] ProtectedPrefixes = ["/etc/", "/usr/local/etc/", "/opt/", "/root/", "/var/lib/", "/srv/"];

    /// <summary>Files that should go through backup + elevated install instead of a plain SFTP overwrite.</summary>
    public static bool IsProtectedPath(string path) =>
        ProtectedPrefixes.Any(p => NormalizeRemotePath(path).StartsWith(p, StringComparison.Ordinal));

    /// <summary>Lexically normalizes a remote POSIX path (collapses //, /./ and /../) for safe prefix checks.</summary>
    public static string NormalizeRemotePath(string path)
    {
        if (string.IsNullOrEmpty(path)) return "/";
        string p = path.Replace('\\', '/');
        if (!p.StartsWith('/')) p = "/" + p;
        var parts = new List<string>();
        foreach (string seg in p.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == ".") continue;
            if (seg == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); continue; }
            parts.Add(seg);
        }
        return "/" + string.Join("/", parts);
    }

    public static string NewStagePath() => $"/tmp/opsdesk-edit-{Guid.NewGuid():N}.tmp";

    /// <summary>Syntax check run against the staged copy before anything is installed. Null when no checker is known.</summary>
    public static string? ValidatorFor(string targetPath, string stagedPathQuoted) => NormalizeRemotePath(targetPath) switch
    {
        "/etc/sudoers" => $"visudo -cf {stagedPathQuoted}",
        _ when NormalizeRemotePath(targetPath).StartsWith("/etc/sudoers.d/", StringComparison.Ordinal) => $"visudo -cf {stagedPathQuoted}",
        "/etc/ssh/sshd_config" => $"sshd -t -f {stagedPathQuoted}",
        _ => null
    };

    /// <summary>
    /// Installs the staged file over the target keeping its mode/owner, leaving a <c>.bak</c> of the previous version.
    /// Contains only paths, never file content, so nothing sensitive reaches sudo's command line.
    /// </summary>
    public static string BuildInstallScript(string stagedPath, string targetPath)
    {
        string src = RemoteActionCommands.ShellQuote(stagedPath);
        string dst = RemoteActionCommands.ShellQuote(NormalizeRemotePath(targetPath));
        string? validator = ValidatorFor(targetPath, src);
        StringBuilder sb = new();
        sb.Append("set -e\n");
        sb.Append($"stage={src}\n");
        sb.Append("trap 'rm -f -- \"$stage\"' EXIT\n");
        if (validator is not null)
            sb.Append($"{validator} >&2 || {{ echo 'Validation failed - nothing was changed.' >&2; exit 3; }}\n");
        sb.Append($"if [ -L {dst} ]; then printf '%s\\n' 'Refusing to replace a symlink - edit its target instead.' >&2; exit 4; fi\n");
        sb.Append($"if [ -e {dst} ]; then mode=$(stat -L -c %a {dst} 2>/dev/null || stat -c %a {dst}); own=$(stat -L -c %u:%g {dst} 2>/dev/null || stat -c %u:%g {dst}); else mode=644; own=0:0; fi\n");
        sb.Append("if command -v install >/dev/null 2>&1; then\n");
        sb.Append($"  [ ! -L {dst} ] || {{ echo 'Refusing to replace a symlink.' >&2; exit 4; }}\n");
        sb.Append($"  install -b -S .bak -m \"$mode\" -o \"${{own%%:*}}\" -g \"${{own##*:}}\" -- {src} {dst}\n");
        sb.Append("else\n");
        sb.Append($"  [ ! -L {dst} ] || {{ echo 'Refusing to replace a symlink.' >&2; exit 4; }}\n");
        sb.Append($"  [ -e {dst} ] && cp -p {dst} {dst}.bak\n");
        sb.Append($"  cp -p -- {src} {dst} && chmod \"$mode\" -- {dst} && chown \"${{own%%:*}}:${{own##*:}}\" -- {dst}\n");
        sb.Append("fi\n");
        sb.Append($"printf 'Installed %s (previous version kept as %s.bak)\\n' {dst} {dst}\n");
        return sb.ToString();
    }

    public static string BuildCleanupCommand(string stagedPath) => $"rm -f -- {RemoteActionCommands.ShellQuote(stagedPath)}";

    /// <summary>Unified diff with 3 lines of context. Empty when the texts are equal.</summary>
    public static string UnifiedDiff(string oldText, string newText, string label = "file", int context = 3)
    {
        string[] a = SplitLines(oldText), b = SplitLines(newText);
        int start = 0;
        while (start < a.Length && start < b.Length && a[start] == b[start]) start++;
        int endA = a.Length, endB = b.Length;
        while (endA > start && endB > start && a[endA - 1] == b[endB - 1]) { endA--; endB--; }
        if (start == endA && start == endB) return string.Empty;

        List<(char Op, string Line)> ops = [];
        for (int i = 0; i < start; i++) ops.Add((' ', a[i]));
        ops.AddRange(DiffMiddle(a[start..endA], b[start..endB]));
        for (int i = endA; i < a.Length; i++) ops.Add((' ', a[i]));

        StringBuilder sb = new();
        sb.Append($"--- {label}.bak\n+++ {label}\n");
        int idx = 0;
        while (idx < ops.Count)
        {
            while (idx < ops.Count && ops[idx].Op == ' ') idx++;
            if (idx >= ops.Count) break;

            int hunkStart = Math.Max(0, idx - context);
            int last = idx, scan = idx;
            while (scan < ops.Count)
            {
                if (ops[scan].Op != ' ') last = scan;
                else if (scan - last > context * 2) break;
                scan++;
            }
            int hunkEnd = Math.Min(ops.Count, last + context + 1);

            int oldStart = 1, newStart = 1;
            for (int i = 0; i < hunkStart; i++)
            {
                if (ops[i].Op != '+') oldStart++;
                if (ops[i].Op != '-') newStart++;
            }
            int oldCount = 0, newCount = 0;
            StringBuilder body = new();
            for (int i = hunkStart; i < hunkEnd; i++)
            {
                if (ops[i].Op != '+') oldCount++;
                if (ops[i].Op != '-') newCount++;
                body.Append(ops[i].Op).Append(ops[i].Line).Append('\n');
            }
            sb.Append($"@@ -{oldStart},{oldCount} +{newStart},{newCount} @@\n").Append(body);
            idx = hunkEnd;
        }
        return sb.ToString();
    }

    private static string[] SplitLines(string text)
    {
        string t = text.Replace("\r\n", "\n");
        if (t.Length == 0) return [];
        if (t.EndsWith('\n')) t = t[..^1];
        return t.Split('\n');
    }

    private static List<(char Op, string Line)> DiffMiddle(string[] a, string[] b)
    {
        List<(char, string)> result = [];
        // Very large rewrites: skip the O(n*m) table and show a plain replace.
        if ((long)a.Length * b.Length > 4_000_000)
        {
            result.AddRange(a.Select(l => ('-', l)));
            result.AddRange(b.Select(l => ('+', l)));
            return result;
        }

        int[,] lcs = new int[a.Length + 1, b.Length + 1];
        for (int i = a.Length - 1; i >= 0; i--)
            for (int j = b.Length - 1; j >= 0; j--)
                lcs[i, j] = a[i] == b[j] ? lcs[i + 1, j + 1] + 1 : Math.Max(lcs[i + 1, j], lcs[i, j + 1]);

        int x = 0, y = 0;
        while (x < a.Length && y < b.Length)
        {
            if (a[x] == b[y]) { result.Add((' ', a[x])); x++; y++; }
            else if (lcs[x + 1, y] >= lcs[x, y + 1]) result.Add(('-', a[x++]));
            else result.Add(('+', b[y++]));
        }
        while (x < a.Length) result.Add(('-', a[x++]));
        while (y < b.Length) result.Add(('+', b[y++]));
        return result;
    }
}
