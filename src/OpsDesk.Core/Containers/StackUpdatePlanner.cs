using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.NativeInterop;
using System.Text.Json;

namespace OpsDesk.Core.Containers;

public enum StackUpdateState { Pending, Skipped, Updated, Failed, NotRun }

public enum StackUpdateOutcome { Success, Partial, Failed }

public sealed record StackUpdateResult(string Stack, StackUpdateState State, string Error, IReadOnlyList<(string Image, string OldId)> OldImages);

public sealed record StackUpdateSummary(IReadOnlyList<StackUpdateResult> Stacks)
{
    public StackUpdateOutcome Outcome =>
        Stacks.All(s => s.State != StackUpdateState.Failed) ? StackUpdateOutcome.Success
        : Stacks.Any(s => s.State == StackUpdateState.Updated) ? StackUpdateOutcome.Partial
        : StackUpdateOutcome.Failed;

    public IReadOnlyList<string> FailedStacks => Stacks.Where(s => s.State == StackUpdateState.Failed).Select(s => s.Stack).ToList();
}

/// <summary>
/// Sequential, per-stack update script with structured markers. Fixes the old all-or-nothing update that aborted a stack
/// when `pull` failed on build-only images and gave no per-stack result.
/// </summary>
public static class StackUpdatePlanner
{
    public sealed record StackTarget(string Name, string WorkingDir, string ConfigFiles);

    public static string CommandFor(StackTarget t) =>
        $"cd {RemoteActionCommands.ShellQuote(t.WorkingDir)} && docker compose pull --ignore-buildable && docker compose up -d --remove-orphans";

    public static string Script(IEnumerable<StackTarget> stacks, bool stopOnFirstFailure = true)
    {
        string json = JsonSerializer.Serialize(stacks.Select(s => new { name = s.Name, working_dir = s.WorkingDir }).ToArray());
        return RustCore.ContainerStackScript(json, stopOnFirstFailure ? 1 : 0)
            ?? throw new ArgumentException("Stack names and folders cannot be empty or contain control characters.", nameof(stacks));
    }

    /// <summary>Stacks named in the plan but never started (after stop-on-first-failure) are NotRun.</summary>
    public static StackUpdateSummary Parse(string output, IEnumerable<string> planned)
    {
        string native = RustCore.ContainerStackParse(output, JsonSerializer.Serialize(planned.ToArray()));
        using JsonDocument doc = JsonDocument.Parse(native);
        var stacks = doc.RootElement.GetProperty("stacks").EnumerateArray().Select(i =>
        {
            StackUpdateState state = i.GetProperty("state").GetString() switch
            {
                "updated" => StackUpdateState.Updated,
                "failed" => StackUpdateState.Failed,
                "pending" => StackUpdateState.Pending,
                _ => StackUpdateState.NotRun
            };
            var old = i.GetProperty("old_images").EnumerateArray().Select(o =>
                (o.GetProperty("image").GetString() ?? "", o.GetProperty("old_id").GetString() ?? "")).ToList();
            return new StackUpdateResult(i.GetProperty("stack").GetString() ?? "", state,
                i.GetProperty("error").GetString() ?? "", old);
        }).ToList();
        return new StackUpdateSummary(stacks);
    }

    /// <summary>Retry plan: failed and never-run stacks only.</summary>
    public static IReadOnlyList<string> RetrySet(StackUpdateSummary s) =>
        s.Stacks.Where(r => r.State is StackUpdateState.Failed or StackUpdateState.NotRun).Select(r => r.Stack).ToList();

    /// <summary>Re-tags each image to the ID it had before the update, then recreates. Only possible while the old image layers still exist.</summary>
    public static string RollbackScript(StackTarget t, StackUpdateResult r)
    {
        string old = JsonSerializer.Serialize(r.OldImages.Select(o => new { image = o.Image, old_id = o.OldId }).ToArray());
        return RustCore.ContainerStackRollback(t.WorkingDir, old) ?? "";
    }
}

public enum UpdateStatus { Unknown, UpToDate, Available }

/// <summary>Registry-vs-local digest comparison, cached 6 h per image reference.</summary>
public sealed class ImageUpdateChecker
{
    public static readonly TimeSpan CacheTtl = TimeSpan.FromHours(6);
    public const int MaxImagesPerRun = 40;

    private readonly Dictionary<string, (DateTimeOffset At, UpdateStatus Status)> _cache = new();
    private readonly object _gate = new();

    /// <summary>Script printing "@@U|image|remoteDigest" per distinct image; sleeps briefly between lookups to respect registry rate limits.</summary>
    public static string Script(IEnumerable<string> images)
    {
        return RustCore.ContainerUpdateScript(JsonSerializer.Serialize(images.Distinct().Take(MaxImagesPerRun).ToArray())) ?? "";
    }

    /// <summary>Available when the registry digest is known and is not among the image's local repo digests.</summary>
    public static UpdateStatus Compare(string? remoteDigest, IEnumerable<string> localDigests)
    {
        string state = RustCore.ContainerUpdateCompare(remoteDigest, JsonSerializer.Serialize(localDigests.ToArray()));
        return state switch
        {
            "up_to_date" => UpdateStatus.UpToDate,
            "available" => UpdateStatus.Available,
            _ => UpdateStatus.Unknown
        };
    }

    public IReadOnlyDictionary<string, string> ParseRemote(string output)
    {
        using JsonDocument doc = JsonDocument.Parse(RustCore.ContainerUpdateRemoteParse(output));
        return doc.RootElement.EnumerateArray()
            .GroupBy(i => i.GetProperty("image").GetString() ?? "")
            .ToDictionary(g => g.Key, g => g.First().GetProperty("digest").GetString() ?? "");
    }

    public void Store(string image, UpdateStatus status, DateTimeOffset now)
    {
        lock (_gate) _cache[image] = (now, status);
    }

    public UpdateStatus Cached(string image, DateTimeOffset now)
    {
        lock (_gate) return _cache.TryGetValue(image, out var e) && now - e.At < CacheTtl ? e.Status : UpdateStatus.Unknown;
    }

    public bool IsFresh(string image, DateTimeOffset now)
    {
        lock (_gate) return _cache.TryGetValue(image, out var e) && now - e.At < CacheTtl;
    }
}
