using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;
using System.Text.Json;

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
        PrivilegeElevation.Wrap(RustCore.ContainerCountScript((int)elevation),
            elevation == PrivilegeEscalationMode.SudoPrompt ? PrivilegeEscalationMode.None : elevation);

    /// <summary>Returns null when the output does not contain the probe marker (command failed or timed out).</summary>
    public static ContainerCounts? Parse(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        string? native = RustCore.ContainerCountParse(output);
        if (native is null) return null;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(native);
            JsonElement r = doc.RootElement;
            return new ContainerCounts(
                r.GetProperty("engine_found").GetBoolean(),
                r.GetProperty("running").GetInt32(),
                r.GetProperty("stopped").GetInt32(),
                r.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null);
        }
        catch (JsonException) { return null; }
    }
}
