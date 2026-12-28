using OpsDesk.Core.Connectors;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using OpsDesk.Core.NativeInterop;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>P/Invoke is only checked when a function is first called, so these tests compare the bridge with the Rust core up front.</summary>
public sealed partial class RustBridgeTests
{
    /// <summary>Declared in C# but not written in Rust yet, and not called by any feature. Remove entries as they are ported; never add one.</summary>
    private static readonly string[] NotPortedYet =
    [
        "opsdesk_ai_detect_environment_api_key", "opsdesk_ai_is_configured", "opsdesk_ai_normalize_base_url", "opsdesk_ai_provider_catalog",
        "opsdesk_nav_catalog", "opsdesk_nav_description", "opsdesk_nav_group_tag",
        "opsdesk_notification_catalog", "opsdesk_notification_clean_text", "opsdesk_notification_tag",
        "opsdesk_onboarding_catalog", "opsdesk_onboarding_check", "opsdesk_onboarding_status",
        "opsdesk_redact_text",
        "opsdesk_snippet_defaults", "opsdesk_snippet_destructive", "opsdesk_snippet_render", "opsdesk_snippet_variables"
    ];

    private static IEnumerable<(string EntryPoint, MethodInfo Method)> Imports() =>
        typeof(RustCore).GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
            .Select(m => (m.GetCustomAttribute<DllImportAttribute>()?.EntryPoint, m))
            .Where(x => x.EntryPoint is not null)
            .Select(x => (x.EntryPoint!, x.m));

    [Fact]
    public void EveryImportExistsInTheRustLibrary()
    {
        nint library = NativeLibrary.Load("opsdesk_core", typeof(RustCore).Assembly, null);
        string[] missing = [.. Imports().Select(i => i.EntryPoint).Where(e => !NativeLibrary.TryGetExport(library, e, out _)).Order(StringComparer.Ordinal)];
        Assert.Equal(NotPortedYet.Order(StringComparer.Ordinal), missing);
    }

    /// <summary>A wrong parameter count makes Rust read stray memory and crash the process.</summary>
    [Fact]
    public void EveryImportPassesAsManyArgumentsAsRustExpects()
    {
        var rust = new Dictionary<string, int>();
        foreach (string file in Directory.EnumerateFiles(RustSource(), "*.rs"))
            foreach (Match m in RustExport().Matches(File.ReadAllText(file)))
                rust[m.Groups[1].Value] = m.Groups[2].Value.Split(',').Count(p => !string.IsNullOrWhiteSpace(p));

        string[] wrong = [.. Imports()
            .Where(i => rust.TryGetValue(i.EntryPoint, out int expected) && expected != i.Method.GetParameters().Length)
            .Select(i => $"{i.EntryPoint}: Rust {rust[i.EntryPoint]}, C# {i.Method.GetParameters().Length}")];
        Assert.Empty(wrong);
        Assert.True(rust.Count > 150, "The Rust sources were not found or not parsed.");
    }

    private static string RustSource([CallerFilePath] string file = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(file)!, "..", "..", "rust", "opsdesk-core", "src"));

    [GeneratedRegex(@"extern ""C"" fn (opsdesk_\w+)\s*\(([^)]*)\)")]
    private static partial Regex RustExport();

    [Fact]
    public void TheTerminalCursorShowsPastTheLastCharacter()
    {
        using var terminal = new OpsDesk.Core.Terminal.AnsiTerminalBuffer(20, 4);
        terminal.Feed("$ ");
        Assert.True(terminal.GetVisibleRowSpans(showCursor: true)[0][^1].Inverse);
        Assert.DoesNotContain(terminal.GetVisibleRowSpans(showCursor: false)[0], span => span.Inverse);
    }

    [Fact]
    public void AHiddenNulIsRejectedInsteadOfCuttingANameShort()
    {
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.DockerRestart("web\0other"));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ValidateToken("/srv/data\0/child", "Path"));
        Assert.EndsWith("/child'", RemoteActionCommands.ShellQuote("/srv/data\0/child"));
    }
}
