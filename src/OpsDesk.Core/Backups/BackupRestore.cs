using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

/// <summary>3-2-1 posture badge computed from purely local facts (no IO).</summary>
public sealed record PostureBadge(string Label, int Score);
