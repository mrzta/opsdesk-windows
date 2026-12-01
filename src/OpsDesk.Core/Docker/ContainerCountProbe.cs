using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Docker;

/// <summary>Counts of containers on one host, from a cheap read-only probe (no deep audit needed).</summary>
public sealed record ContainerCounts(bool EngineFound, int Running, int Stopped, string? Error = null)
{
    public int Total => Running + Stopped;

    /// <summary>The engine is installed but this login may not talk to it (docker group / sudo missing).</summary>
    public bool NeedsElevation => Error is not null
        && (Error.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
            || Error.Contains("got permission", StringComparison.OrdinalIgnoreCase)
            || Error.Contains("a password is required", StringComparison.OrdinalIgnoreCase));
}

public static class ContainerCountProbe
{
    private const string Script =
        "probe() { out=$(\"$1\" ps -a --format '{{.State}}' </dev/null 2>&1); rc=$?; " +
        "if [ \"$rc\" -eq 0 ]; then printf '%s\\n' \"$out\"; else printf '@@error %s\\n' \"$(printf '%s' \"$out\" | tr '\\n' ' ' | cut -c1-160)\"; fi; }; " +
        "if command -v docker >/dev/null 2>&1; then printf '@@engine docker\\n'; probe docker; " +
        "elif command -v podman >/dev/null 2>&1; then printf '@@engine podman\\n'; probe podman; " +
        "else printf '@@engine none\\n'; fi";

    /// <summary>A background probe must never prompt for a password, so sudo-with-password hosts run it as the login user.</summary>
    public static string Command(PrivilegeEscalationMode elevation) =>
        PrivilegeElevation.Wrap(Script, elevation == PrivilegeEscalationMode.SudoPrompt ? PrivilegeEscalationMode.None : elevation);

    /// <summary>Returns null when the output does not contain the probe marker (command failed or timed out).</summary>
    public static ContainerCounts? Parse(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        bool sawMarker = false, engine = false;
        int running = 0, stopped = 0;
        string? error = null;
        foreach (string raw in output.Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("@@engine ", StringComparison.Ordinal))
            {
                sawMarker = true;
                engine = !line.EndsWith("none", StringComparison.Ordinal);
                continue;
            }
            if (!sawMarker) continue;
            if (line.StartsWith("@@error", StringComparison.Ordinal))
            {
                error = line.Length > 8 ? line[8..] : "engine query failed";
                continue;
            }
            if (string.Equals(line, "running", StringComparison.OrdinalIgnoreCase)) running++;
            else stopped++;
        }
        return sawMarker ? new ContainerCounts(engine, running, stopped, error) : null;
    }
}
