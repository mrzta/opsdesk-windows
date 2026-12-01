using System.Text;

namespace OpsDesk.Core.Docker;

/// <summary>Guards for the compose/.env editor: size limit and private-file installation.</summary>
public static class ComposeEditSafety
{
    /// <summary>Largest file the editor loads; bigger files are refused instead of being silently truncated.</summary>
    public const int MaxEditBytes = 262144;

    public static bool ExceedsEditLimit(string text) => Encoding.UTF8.GetByteCount(text ?? string.Empty) > MaxEditBytes;

    /// <summary>Moves a private (0600) staged file into place, keeping its restrictive mode; the staged file never lingers on failure.</summary>
    public static string InstallPrivateFile(string stagedPath, string destPath) =>
        $"[ ! -L {Q(destPath)} ] && mv -f -- {Q(stagedPath)} {Q(destPath)} && chmod 600 -- {Q(destPath)} || {{ rm -f -- {Q(stagedPath)}; exit 1; }}";

    public const string MaskText = "••••••••";

    /// <summary>Hides the value of every KEY=value line so secrets are not shown on screen; comments, blanks and keys stay visible.</summary>
    public static string MaskEnv(string? env)
    {
        if (string.IsNullOrEmpty(env)) return string.Empty;
        string[] lines = env.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.TrimStart();
            if (trimmed.Length == 0 || trimmed[0] == '#') continue;
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            lines[i] = line[..(eq + 1)] + MaskText;
        }

        return string.Join('\n', lines);
    }

    /// <summary>Swaps each existing file with its .bak (so a rollback can itself be undone); fails if neither backup exists.</summary>
    public static string RollbackScript(string composeFile, string envFile)
    {
        string swap(string f) =>
            $"f={Q(f)}; b=\"$f.bak\"; if [ -f \"$b\" ]; then t=\"$f.swap.$$\"; if [ -e \"$f\" ]; then mv -f -- \"$f\" \"$t\" || exit 1; fi; mv -f -- \"$b\" \"$f\" || exit 1; if [ -e \"$t\" ]; then mv -f -- \"$t\" \"$b\" || exit 1; fi; echo \"Rolled back $f\"; n=$((n+1)); fi";
        return $"n=0; {swap(composeFile)}; {swap(envFile)}; if [ \"$n\" -eq 0 ]; then echo 'No .bak backups found.' >&2; exit 1; fi";
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
