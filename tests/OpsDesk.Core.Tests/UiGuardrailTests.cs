using System.Text.RegularExpressions;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>Source-level guardrails for the WinUI layer: keep the UI thread free of blocking calls.</summary>
public class UiGuardrailTests
{
    // Lower this number as handlers get a try/catch; never raise it.
    private const int UnguardedAsyncVoidBaseline = 127;

    private static readonly string[] BlockingAllowlist =
    [
        "StartupRegistration.cs", // WinRT startup task; only ever called through Task.Run
        "BackupsPage.xaml.cs"     // reads Result of an already-completed task
    ];

    private static string AppSourceDir()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "OpsDesk.slnx"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        return Path.Combine(dir!, "src", "OpsDesk.App");
    }

    private static IEnumerable<string> AppFiles() =>
        Directory.EnumerateFiles(AppSourceDir(), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                        && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar));

    [Fact]
    public void UiLayerHasNoNewBlockingTaskCalls()
    {
        var blocking = new Regex(@"\.Result\b|\.Wait\(|GetAwaiter\(\)\s*\.GetResult\(\)");
        List<string> offenders = [];
        foreach (string file in AppFiles())
        {
            if (BlockingAllowlist.Contains(Path.GetFileName(file))) continue;
            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
                if (blocking.IsMatch(lines[i]) && !lines[i].TrimStart().StartsWith("//"))
                    offenders.Add($"{Path.GetFileName(file)}:{i + 1}");
        }
        Assert.True(offenders.Count == 0, "Blocking Task calls on the UI layer: " + string.Join(", ", offenders));
    }

    [Fact]
    public void UnguardedAsyncVoidHandlersDoNotGrow()
    {
        int unguarded = 0;
        foreach (string file in AppFiles())
        {
            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                if (!lines[i].Contains("async void")) continue;
                string window = string.Join(' ', lines.Skip(i).Take(7));
                if (!Regex.IsMatch(window, @"\btry\b")) unguarded++;
            }
        }
        Assert.True(unguarded <= UnguardedAsyncVoidBaseline,
            $"{unguarded} async void handlers lack a try/catch (baseline {UnguardedAsyncVoidBaseline}). Wrap new handlers in try/catch + AppLog.");
    }
}
