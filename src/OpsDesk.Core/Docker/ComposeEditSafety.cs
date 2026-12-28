using System.Text;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Docker;

/// <summary>Guards for the compose/.env editor: size limit and private-file installation.</summary>
public static class ComposeEditSafety
{
    /// <summary>Largest file the editor loads; bigger files are refused instead of being silently truncated.</summary>
    public const int MaxEditBytes = 262144;

    public static bool ExceedsEditLimit(string text) => RustCore.DockerComposeExceedsLimit(text);

    /// <summary>Moves a private (0600) staged file into place, keeping its restrictive mode; the staged file never lingers on failure.</summary>
    public static string InstallPrivateFile(string stagedPath, string destPath) =>
        RustCore.DockerComposeInstallPrivate(stagedPath, destPath) ?? "";

    public const string MaskText = "••••••••";

    /// <summary>Hides the value of every KEY=value line so secrets are not shown on screen; comments, blanks and keys stay visible.</summary>
    public static string MaskEnv(string? env)
    {
        return RustCore.DockerComposeMaskEnv(env);
    }

    /// <summary>Swaps each existing file with its .bak (so a rollback can itself be undone); fails if neither backup exists.</summary>
    public static string RollbackScript(string composeFile, string envFile)
    {
        return RustCore.DockerComposeRollback(composeFile, envFile) ?? "";
    }

    private static string Q(string s) => "'" + s.Replace("'", "'\\''") + "'";
}
