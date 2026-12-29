using System.Text.Json;
using System.Text.Json.Nodes;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Security;

/// <param name="Blocked">Null when the host could not tell.</param>
public sealed record LookupResult(bool? Blocked, string Text);

/// <summary>Commands for the Security page, and what their output means.</summary>
public static class SecurityActions
{
    /// <summary>Reads CrowdSec, fail2ban, SSH settings, keys and sudo rights in one go.</summary>
    public static string ReadCommand(PrivilegeEscalationMode elevation) => SecurityCore.Command("deepCommand", elevation);

    /// <summary>The state of a host. Only the core looks inside.</summary>
    public static JsonElement Read(string? output, DateTimeOffset now) =>
        SecurityCore.Call("deep", new() { ["output"] = output, ["now"] = SecurityCore.Time(now) }, SecurityCoreJson.Default.JsonElement);

    public static string Unban(string address, PrivilegeEscalationMode elevation) => WithValue("unban", address, elevation);

    public static string Lookup(string address, PrivilegeEscalationMode elevation) => WithValue("lookup", address, elevation);

    public static LookupResult ReadLookup(string address, string output, bool ok) =>
        SecurityCore.Get("lookupResult", new() { ["value"] = address, ["output"] = output, ["ok"] = ok }, SecurityCoreJson.Default.LookupResult);

    public static string SearchLogs(string address, PrivilegeEscalationMode elevation) => WithValue("searchLogs", address, elevation);

    public static string SetSharing(bool on, PrivilegeEscalationMode elevation) => SecurityCore.Command("sharing", elevation, new() { ["on"] = on });

    /// <summary>Stops blocking for 1 minute to 4 hours. The host itself starts it again.</summary>
    public static string Pause(TimeSpan duration, PrivilegeEscalationMode elevation) =>
        SecurityCore.Command("pause", elevation, new() { ["seconds"] = (long)duration.TotalSeconds });

    public static string Resume(PrivilegeEscalationMode elevation) => SecurityCore.Command("resume", elevation);

    public static string RemoveKey(string user, string fingerprint, PrivilegeEscalationMode elevation) =>
        SecurityCore.Command("removeKey", elevation, new() { ["user"] = user, ["fingerprint"] = fingerprint });

    /// <summary>True when a fix ends password sign-in for <paramref name="user"/>.</summary>
    public static bool TurnsOffPasswords(string script, string user) =>
        script.Contains("echo \"PasswordAuthentication no\"", StringComparison.Ordinal)
        || script.Contains("echo \"KbdInteractiveAuthentication no\"", StringComparison.Ordinal)
        || (user.Trim() == "root" && script.Contains("echo \"PermitRootLogin ", StringComparison.Ordinal));

    /// <summary>The steps to replace a key on these hosts, as numbered lines.</summary>
    public static string RotationSteps(IEnumerable<string> hosts) =>
        SecurityCore.Text("rotation", new() { ["hosts"] = new JsonArray(hosts.Select(host => (JsonNode?)host).ToArray()) });

    private static string WithValue(string operation, string value, PrivilegeEscalationMode elevation) =>
        SecurityCore.Command(operation, elevation, new() { ["value"] = value });
}
