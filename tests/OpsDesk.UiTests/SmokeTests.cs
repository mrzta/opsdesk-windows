using System.Runtime.InteropServices;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;

namespace OpsDesk.UiTests;

public class SmokeTests(AppFixture app) : IClassFixture<AppFixture>
{
    public static TheoryData<string> NavPages =>
    [
        "Fleet", "Alerts", "Monitors", "Activity", "Add & Discover Hosts",
    ];

    public static TheoryData<string> AllPages =>
    [
        "Fleet", "AI Ops", "Files", "Terminal", "Tunnels", "S3 Storage", "Monitors", "Run on hosts",
        "Security", "Proxmox", "Backups", "Databases", "Containers", "Docker / Podman", "Kubernetes",
        "Email", "Certificates & DNS", "Alerts", "Activity", "Discover & Import", "KeePass",
        "Add & Discover Hosts", "Settings",
    ];

    [Fact]
    public void MainWindow_opens_and_responds()
    {
        Assert.Equal("OpsDesk", app.Window.Title);
        Assert.True(app.IsResponding);
    }

    [Theory]
    [MemberData(nameof(NavPages))]
    public void Navigation_page_opens_without_crashing(string page)
    {
        RestoreDefaultSize();
        var item = WaitForName(page);
        Assert.NotNull(item);
        Activate(item!);
        Thread.Sleep(1000);

        Assert.True(app.IsResponding, $"App stopped responding on '{page}'.");
        Assert.False(app.App.HasExited, $"App exited on '{page}'.");
    }

    [Theory]
    [MemberData(nameof(AllPages))]
    public void Command_palette_reaches_every_page(string page)
    {
        OpenViaPalette(page);
        Assert.True(app.IsResponding, $"App stopped responding after opening '{page}'.");
        Assert.False(app.App.HasExited, $"App exited after opening '{page}'.");
    }

    [Fact]
    public void Command_palette_opens_with_ctrl_k_and_closes_with_escape()
    {
        FocusApp();
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_K);
        Thread.Sleep(800);
        Assert.True(app.IsResponding);
        Keyboard.Type(VirtualKeyShort.ESCAPE);
        Thread.Sleep(300);
        Assert.True(app.IsResponding);
    }

    [Fact]
    public void Window_survives_minimum_size()
    {
        var pattern = app.Window.Patterns.Transform.PatternOrDefault;
        if (pattern is { CanResize.Value: true })
            pattern.Resize(900, 600);
        Thread.Sleep(500);
        Assert.True(app.IsResponding);
    }

    [Fact]
    public void Kubernetes_tabs_are_usable_at_minimum_size()
    {
        var pattern = app.Window.Patterns.Transform.PatternOrDefault;
        if (pattern is { CanResize.Value: true })
            pattern.Resize(900, 600);
        OpenViaPalette("Kubernetes");

        foreach (string tab in new[] { "Overview", "Workloads", "Networking", "Storage & Helm", "Config & GitOps" })
        {
            var item = WaitForTab(tab);
            Assert.True(item is not null, $"Kubernetes tab '{tab}' not found at 900x600. On screen: {_lastTree}");
            Activate(item!);
            Thread.Sleep(400);
            Assert.True(app.IsResponding, $"App stopped responding on Kubernetes tab '{tab}'.");
            Assert.False(app.App.HasExited, $"App exited on Kubernetes tab '{tab}'.");
        }
    }

    [Fact]
    public void Certificates_tabs_are_usable_at_minimum_size()
    {
        var pattern = app.Window.Patterns.Transform.PatternOrDefault;
        if (pattern is { CanResize.Value: true })
            pattern.Resize(900, 600);
        OpenViaPalette("Certificates & DNS");

        foreach (string tab in new[] { "Certificates", "DNS zones", "Posture & audit", "Propagation", "Resolvers & ACME" })
        {
            var item = WaitForTab(tab);
            Assert.NotNull(item);
            Activate(item);
            Thread.Sleep(300);
            Assert.True(app.IsResponding, $"App stopped responding on Certificates tab '{tab}'.");
            Assert.False(app.App.HasExited, $"App exited on Certificates tab '{tab}'.");
        }
    }

    private string _lastTree = "";

    private void RestoreDefaultSize()
    {
        var pattern = app.Window.Patterns.Transform.PatternOrDefault;
        if (pattern is { CanResize.Value: true })
        {
            pattern.Resize(1280, 800);
            Thread.Sleep(400);
        }
    }

    private AutomationElement? WaitForName(string name)
    {
        for (int i = 0; i < 15; i++)
        {
            var item = app.FindByName(name);
            if (item is not null) return item;
            Thread.Sleep(300);
        }
        return null;
    }

    private AutomationElement? WaitForTab(string name)
    {
        for (int i = 0; i < 20; i++)
        {
            var item = app.Window.FindFirstDescendant(cf => cf.ByControlType(ControlType.TabItem).And(cf.ByName(name)));
            if (item is not null) return item;
            Thread.Sleep(500);
        }
        _lastTree = string.Join(", ", app.Window.FindAllDescendants()
            .Select(e => { try { return e.Name; } catch { return ""; } })
            .Where(n => !string.IsNullOrEmpty(n)).Distinct().Take(40));
        return null;
    }

    private void OpenViaPalette(string title)
    {
        FocusApp();
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_K);
        Thread.Sleep(700);
        Keyboard.Type(title);
        Thread.Sleep(300);
        Keyboard.Type(VirtualKeyShort.ENTER);
        Thread.Sleep(1200);
        // A stale/missing palette entry leaves the palette open and poisons later tests; dismiss it.
        Keyboard.Type(VirtualKeyShort.ESCAPE);
        Thread.Sleep(250);
    }

    private void FocusApp()
    {
        app.Window.Focus();
        try
        {
            IntPtr handle = app.Window.Properties.NativeWindowHandle.Value;
            ShowWindow(handle, 9); // SW_RESTORE
            SwitchToThisWindow(handle, true);
            SetForegroundWindow(handle);
            Thread.Sleep(300);
        }
        catch { }
    }

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern void SwitchToThisWindow(IntPtr hWnd, bool fAltTab);

    private static void Activate(AutomationElement element)
    {
        var selection = element.Patterns.SelectionItem.PatternOrDefault;
        if (selection is not null)
        {
            if (!selection.IsSelected.Value) selection.Select();
            return;
        }
        var invoke = element.Patterns.Invoke.PatternOrDefault;
        if (invoke is not null)
        {
            invoke.Invoke();
            return;
        }
        element.Click();
    }

    [Theory]
    [InlineData("Backups")]
    [InlineData("Databases")]
    [InlineData("Certificates & DNS")]
    public void Week8_pages_are_usable_at_minimum_size(string page)
    {
        var pattern = app.Window.Patterns.Transform.PatternOrDefault;
        if (pattern is { CanResize.Value: true })
            pattern.Resize(900, 600);
        OpenViaPalette(page);

        Assert.NotNull(app.FindByName("Refresh"));
        Assert.True(app.IsResponding, $"App stopped responding on '{page}' at 900x600.");
        Assert.False(app.App.HasExited, $"App exited on '{page}' at 900x600.");
    }

    [Fact]
    public void Session_writes_no_error_log_entries()
    {
        Assert.Empty(app.ErrorLogLines());
    }
}
