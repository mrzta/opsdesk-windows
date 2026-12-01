using System.Text;
using OpsDesk.Core.Connectors;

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
        var sb = new StringBuilder();
        sb.Append("E=docker; command -v docker >/dev/null 2>&1 || E=podman\n");
        sb.Append("stop=0; failed=''\n");
        foreach (StackTarget t in stacks)
        {
            string name = RemoteActionCommands.ShellQuote(RemoteActionCommands.ValidateToken(t.Name, "Stack"));
            string dir = RemoteActionCommands.ShellQuote(RemoteActionCommands.ValidateToken(t.WorkingDir, "Working directory"));
            sb.Append($"if [ $stop -eq 0 ]; then\n");
            sb.Append($"  echo \"@@STACK|\"{name}\"|start\"\n");
            sb.Append($"  $E ps -a --filter label=com.docker.compose.project={name} --format '@@OLD|'{name}'|{{{{.Image}}}}|{{{{.ID}}}}' </dev/null 2>/dev/null\n");
            sb.Append($"  if (cd {dir} && $E compose pull --ignore-buildable 2>&1 && $E compose up -d --remove-orphans 2>&1) </dev/null; then\n");
            sb.Append($"    echo \"@@STACK|\"{name}\"|ok\"\n");
            sb.Append("  else\n");
            sb.Append($"    rc=$?; echo \"@@STACK|\"{name}\"|fail|$rc\"; failed=\"$failed {name}\"\n");
            if (stopOnFirstFailure) sb.Append("    stop=1\n");
            sb.Append("  fi\nfi\n");
        }

        sb.Append("if [ -n \"$failed\" ]; then echo \"FAILED stacks:$failed\"; exit 1; fi\necho \"All stacks updated\"\n");
        return sb.ToString();
    }

    /// <summary>Stacks named in the plan but never started (after stop-on-first-failure) are NotRun.</summary>
    public static StackUpdateSummary Parse(string output, IEnumerable<string> planned)
    {
        var state = new Dictionary<string, StackUpdateState>();
        var error = new Dictionary<string, List<string>>();
        var old = new Dictionary<string, List<(string, string)>>();
        string? current = null;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            string[] f = line.Split('|');
            if (f[0] == "@@STACK" && f.Length >= 3)
            {
                current = f[1];
                state[current] = f[2] switch { "ok" => StackUpdateState.Updated, "fail" => StackUpdateState.Failed, _ => StackUpdateState.Pending };
            }
            else if (f[0] == "@@OLD" && f.Length >= 4)
            {
                if (!old.TryGetValue(f[1], out var l)) old[f[1]] = l = [];
                l.Add((f[2], f[3]));
            }
            else if (current is not null && line.Trim().Length > 0 && !line.StartsWith("FAILED stacks", StringComparison.Ordinal) && state[current] != StackUpdateState.Updated)
            {
                if (!error.TryGetValue(current, out var l)) error[current] = l = [];
                l.Add(line.Trim());
                if (l.Count > 6) l.RemoveAt(0);
            }
        }

        var results = planned.Select(n =>
        {
            StackUpdateState s = state.TryGetValue(n, out var st) ? st : StackUpdateState.NotRun;
            string err = s == StackUpdateState.Failed && error.TryGetValue(n, out var e) ? string.Join('\n', e.TakeLast(3)) : "";
            return new StackUpdateResult(n, s, err, old.TryGetValue(n, out var o) ? o : []);
        }).ToList();
        return new StackUpdateSummary(results);
    }

    /// <summary>Retry plan: failed and never-run stacks only.</summary>
    public static IReadOnlyList<string> RetrySet(StackUpdateSummary s) =>
        s.Stacks.Where(r => r.State is StackUpdateState.Failed or StackUpdateState.NotRun).Select(r => r.Stack).ToList();

    /// <summary>Re-tags each image to the ID it had before the update, then recreates. Only possible while the old image layers still exist.</summary>
    public static string RollbackScript(StackTarget t, StackUpdateResult r)
    {
        var sb = new StringBuilder("E=docker; command -v docker >/dev/null 2>&1 || E=podman\n");
        foreach ((string image, string oldId) in r.OldImages.Distinct())
        {
            if (image.Length == 0 || oldId.Length == 0 || image.Any(char.IsControl)) continue;
            sb.Append($"$E image inspect {RemoteActionCommands.ShellQuote(oldId)} >/dev/null 2>&1 && ");
            sb.Append($"$E tag {RemoteActionCommands.ShellQuote(oldId)} {RemoteActionCommands.ShellQuote(image)}\n");
        }

        sb.Append($"cd {RemoteActionCommands.ShellQuote(t.WorkingDir)} && $E compose up -d --force-recreate\n");
        return sb.ToString();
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
        var sb = new StringBuilder("E=docker; command -v docker >/dev/null 2>&1 || E=podman\n");
        foreach (string image in images.Distinct().Take(MaxImagesPerRun))
        {
            if (image.Length == 0 || image.Any(char.IsControl) || image.StartsWith('-')) continue;
            string q = RemoteActionCommands.ShellQuote(image);
            sb.Append($"d=$(timeout 20 $E buildx imagetools inspect {q} 2>/dev/null </dev/null | awk '/^Digest:/{{print $2; exit}}')\n");
            sb.Append($"[ -z \"$d\" ] && command -v skopeo >/dev/null 2>&1 && d=$(timeout 20 skopeo inspect --format '{{{{.Digest}}}}' docker://{q} 2>/dev/null </dev/null)\n");
            sb.Append($"printf '@@U|%s|%s\\n' {q} \"$d\"\nsleep 0.3\n");
        }

        return sb.ToString();
    }

    /// <summary>Available when the registry digest is known and is not among the image's local repo digests.</summary>
    public static UpdateStatus Compare(string? remoteDigest, IEnumerable<string> localDigests)
    {
        if (string.IsNullOrWhiteSpace(remoteDigest)) return UpdateStatus.Unknown;
        string remote = remoteDigest.Trim();
        List<string> local = localDigests.Select(d => d.Contains('@') ? d[(d.IndexOf('@') + 1)..] : d).ToList();
        if (local.Count == 0) return UpdateStatus.Unknown;
        return local.Any(d => d.Equals(remote, StringComparison.OrdinalIgnoreCase)) ? UpdateStatus.UpToDate : UpdateStatus.Available;
    }

    public IReadOnlyDictionary<string, string> ParseRemote(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r').Split('|')).Where(f => f[0] == "@@U" && f.Length >= 3)
            .GroupBy(f => f[1]).ToDictionary(g => g.Key, g => g.First()[2]);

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
