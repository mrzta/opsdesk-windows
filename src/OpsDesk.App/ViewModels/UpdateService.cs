using Microsoft.UI.Xaml;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Updates;

namespace OpsDesk.App.ViewModels;

/// <summary>Looks for a newer version, on request and once a day. The Store updates its own version, so that one never looks.</summary>
public sealed class UpdateService
{
    private readonly UpdateSettingsStore _store = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(20) };

    public InstallKind Kind { get; } = UpdateChecker.DetectInstallKind(Environment.ProcessPath, PackagedPaths.IsPackaged);

    /// <summary>The newer version that was found, or null.</summary>
    public ReleaseInfo? Available { get; private set; }

    /// <summary>The newer version to tell about: found, and its message was not closed before.</summary>
    public ReleaseInfo? News => Available is { } release && release.Tag != _store.Settings.Dismissed ? release : null;

    public event Action? Changed;

    public bool Daily
    {
        get => _store.Settings.Daily;
        set
        {
            _store.Settings.Daily = value;
            _store.Save();
        }
    }

    public void Start()
    {
        // A build without a version of its own would always find a newer one.
        if (Kind == InstallKind.Store || App.CurrentVersion is { Major: 1, Minor: 0, Build: <= 0 }) return;
        _timer.Tick += (_, _) =>
        {
            _timer.Interval = TimeSpan.FromHours(1);
            if (_store.Settings.IsDue(DateTimeOffset.UtcNow)) UiSafe.Fire(CheckQuietlyAsync(), "DailyUpdateCheck");
        };
        _timer.Start();
    }

    public void Stop() => _timer.Stop();

    public void Dismiss()
    {
        _store.Settings.Dismissed = Available?.Tag ?? "";
        _store.Save();
        Changed?.Invoke();
    }

    /// <summary>Asks GitHub for the newest release. Returns it when it is newer than this version.</summary>
    public async Task<ReleaseInfo?> CheckAsync()
    {
        using HttpClient http = OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(15));
        ReleaseInfo? newest = await UpdateChecker.FetchLatestAsync(http, ProjectInfo.LatestReleaseApi);
        Available = newest is not null && UpdateChecker.IsNewer(App.CurrentVersion, newest.Version) ? newest : null;
        _store.Settings.LastCheck = DateTimeOffset.UtcNow;
        _store.Save();
        Changed?.Invoke();
        return Available;
    }

    private async Task CheckQuietlyAsync()
    {
        try { await CheckAsync(); }
        catch (Exception ex) { AppLog.Info("Lifecycle", LogEvents.ActionFailed, "The daily check for updates did not work: " + ex.Message); }
    }

    /// <summary>How this copy is updated when OpsDesk cannot do it itself, or null.</summary>
    public string? OutsideCommand => Kind switch
    {
        InstallKind.Scoop => $"scoop update {ProjectInfo.ScoopPackageName}",
        InstallKind.WinGetPortable => $"winget upgrade {ProjectInfo.WinGetPackageId}",
        InstallKind.Chocolatey => $"choco upgrade {ProjectInfo.ChocolateyPackageId}",
        _ => null
    };

    /// <summary>The file this copy needs from a release, and whether OpsDesk can check and install it.</summary>
    public (string Url, string Name)? FileFor(ReleaseInfo release)
    {
        if (OutsideCommand is not null || string.IsNullOrWhiteSpace(release.ChecksumsUrl)) return null;
        // A single exe is replaced by a single exe, never by the setup program.
        (string? url, string? name) = Kind == InstallKind.Installer ? (release.InstallerUrl, release.InstallerName) : (release.ExeUrl, release.ExeName);
        return string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(name) ? null : (url, name);
    }
}
