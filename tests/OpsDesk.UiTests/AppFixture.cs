using System.Diagnostics;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.UIA3;

namespace OpsDesk.UiTests;

/// <summary>
/// Launches the published OpsDesk.exe once per test class with an isolated OPSDESK_DATA_DIR
/// so tests never touch real hosts, keys or logs. Set OPSDESK_EXE to the exe under test.
/// </summary>
public sealed class AppFixture : IDisposable
{
    readonly UIA3Automation _automation = new();
    readonly string _dataRoot = Path.Combine(Path.GetTempPath(), "opsdesk-ui-" + Guid.NewGuid().ToString("N")[..8]);

    public Application App { get; }
    public Window Window { get; }
    public string LogDirectory => Path.Combine(_dataRoot, "OpsDesk", "logs");

    public AppFixture()
    {
        var exe = Environment.GetEnvironmentVariable("OPSDESK_EXE");
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
            throw new InvalidOperationException("Set OPSDESK_EXE to the path of the OpsDesk.exe under test.");

        Directory.CreateDirectory(_dataRoot);
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false };
        psi.Environment["LOCALAPPDATA"] = _dataRoot;
        psi.Environment["OPSDESK_DATA_DIR"] = Path.Combine(_dataRoot, "OpsDesk");
        App = Application.Launch(psi);
        Window = App.GetMainWindow(_automation, TimeSpan.FromSeconds(60))
                 ?? throw new InvalidOperationException("OpsDesk main window did not appear.");
    }

    public AutomationElement? FindByName(string name) =>
        Window.FindFirstDescendant(cf => cf.ByName(name));

    public bool IsResponding
    {
        get
        {
            if (App.HasExited) return false;
            using var p = Process.GetProcessById(App.ProcessId);
            return p.Responding;
        }
    }

    public string[] ErrorLogLines() =>
        !Directory.Exists(LogDirectory)
            ? []
            : Directory.GetFiles(LogDirectory, "opsdesk-*.log")
                .SelectMany(f =>
                {
                    using var s = new StreamReader(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                    return s.ReadToEnd().Split('\n');
                })
                .Where(l => l.Contains("ERROR", StringComparison.Ordinal))
                .ToArray();

    public void Dispose()
    {
        try
        {
            if (!App.HasExited)
            {
                App.Close();
                for (int i = 0; i < 10 && !App.HasExited; i++) Thread.Sleep(150);
            }
        }
        catch { }
        try { if (!App.HasExited) App.Kill(); } catch { }
        _automation.Dispose();
        try { Directory.Delete(_dataRoot, true); } catch { }
    }
}
