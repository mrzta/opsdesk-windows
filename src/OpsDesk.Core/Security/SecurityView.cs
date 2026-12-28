using System.Text.Json;
using System.Text.Json.Nodes;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

public enum SecuritySection { Findings, Hosts, Ports, Attacks }

/// <summary>Everything OpsDesk knows about the security of one host.</summary>
/// <param name="Reading">From <see cref="SecurityActions.Read"/>, or null when it was not read.</param>
/// <param name="Accepted">Ids of the findings whose risk the user accepted.</param>
public sealed record SecurityHost(
    string Name, string User, int SshPort, SecurityReport? Report, SecuritySummary? Summary, JsonElement? Reading, IEnumerable<string> Accepted,
    string ScanError = "", string ReadError = "")
{
    internal JsonObject ToJson() => new()
    {
        ["name"] = Name,
        ["user"] = User,
        ["sshPort"] = SshPort,
        ["report"] = Report is null ? null : CoreReply.Node(Report, SecurityCoreJson.Default.SecurityReport),
        ["summary"] = Summary is null ? null : CoreReply.Node(Summary, SecurityCoreJson.Default.SecuritySummary),
        ["deep"] = Reading is { ValueKind: JsonValueKind.Object } reading ? JsonObject.Create(reading) : null,
        ["accepted"] = new JsonArray(Accepted.Select(id => (JsonNode?)id).ToArray()),
        ["scanError"] = ScanError,
        ["readError"] = ReadError
    };
}

public sealed record SecurityTile(SecuritySection Id, string Label, string Value, Tone Tone);

public sealed record SecurityWarning(int Host, string Text, bool Paused);

public sealed record SecurityCheck(string Name, string Detail, Tone Tone);

public sealed record SecurityHostRow(int Host, string Status, Tone Tone, string Details, IReadOnlyList<SecurityCheck> Checks);

/// <param name="Finding">Position in the host's report, or -1 when only the title is known.</param>
public sealed record SecurityFindingRow(
    int Host, int Finding, string Id, FindingSeverity Severity, string Title, string Detail, Tone Tone, bool Accepted, bool Open);

public sealed record SecurityPortRow(int Host, string Title, string Status, string Details, Tone Tone, bool Risky);

public sealed record SecurityBan(string Ip, string Details);

/// <param name="Sharing">Null when the host is not connected to the community list.</param>
/// <param name="Hours">Attack events per hour, oldest first.</param>
public sealed record CrowdSecCard(
    string Status, Tone Tone, string Details, bool CanPause, bool CanResume, bool? Sharing, string Attacks, IReadOnlyList<long> Hours,
    IReadOnlyList<string> Top, IReadOnlyList<SecurityBan> Bans, IReadOnlyList<string> Community);

public sealed record Fail2banCard(string Status, Tone Tone, string Details);

public sealed record SecurityProtection(int Host, string Note, CrowdSecCard? Crowdsec, Fail2banCard? Fail2ban);

public sealed record SecurityLine(int Host, string Status, Tone Tone, string Details);

/// <param name="OwnAccount">The key belongs to the account OpsDesk signs in with.</param>
public sealed record SecurityKeyRow(
    int Host, string User, string Fingerprint, string Title, string Status, Tone Tone, string Details, bool OwnAccount);

/// <summary>Everything the Security page shows, in display order. Host numbers are positions in the list it was made from.</summary>
public sealed record SecurityView(
    string Headline, IReadOnlyList<SecurityTile> Tiles, IReadOnlyList<SecurityWarning> Warnings, IReadOnlyList<SecurityHostRow> Hosts,
    IReadOnlyList<SecurityFindingRow> Findings, IReadOnlyList<SecurityPortRow> Ports, IReadOnlyList<SecurityProtection> Protection,
    IReadOnlyList<SecurityLine> Ssh, IReadOnlyList<SecurityKeyRow> Keys, IReadOnlyList<SecurityLine> Sudo)
{
    /// <param name="keyQuery">Limits the keys to a pasted public key, a fingerprint or part of a name.</param>
    public static SecurityView Create(IEnumerable<SecurityHost> hosts, string keyQuery, DateTimeOffset now) =>
        SecurityCore.Get("view", new()
        {
            ["hosts"] = new JsonArray(hosts.Select(host => (JsonNode?)host.ToJson()).ToArray()),
            ["keyQuery"] = keyQuery,
            ["now"] = SecurityCore.Time(now)
        }, SecurityCoreJson.Default.SecurityView);
}

public enum SecSeverity { Info, Warning, Critical }

/// <summary>Something the notifications should mention. Titles carry no addresses or user names.</summary>
public sealed record SecurityIssue(string Tag, SecSeverity Severity, string Title)
{
    public static IReadOnlyList<SecurityIssue> Find(SecurityHost host, DateTimeOffset now) =>
        SecurityCore.Get("issues", new() { ["host"] = host.ToJson(), ["now"] = SecurityCore.Time(now) }, SecurityCoreJson.Default.IReadOnlyListSecurityIssue);
}
