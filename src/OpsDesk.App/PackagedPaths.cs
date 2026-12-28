namespace OpsDesk.App;

/// <summary>
/// Inside an MSIX package, writes to %LOCALAPPDATA% are redirected into the package's private store. The app sees its
/// own files at the normal path, but Explorer does not, so "open folder" actions must translate to the real location.
/// </summary>
public static class PackagedPaths
{
    public static bool IsPackaged
    {
        get
        {
            try { _ = Windows.ApplicationModel.Package.Current.Id; return true; }
            catch (InvalidOperationException) { return false; }
        }
    }

    public static string ForExplorer(string path)
    {
        try
        {
            if (!IsPackaged) return path;
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!path.StartsWith(local, StringComparison.OrdinalIgnoreCase)) return path;
            string redirected = Path.Combine(Windows.Storage.ApplicationData.Current.LocalCacheFolder.Path, "Local") + path[local.Length..];
            Directory.CreateDirectory(redirected);
            return redirected;
        }
        catch (Exception)
        {
            return path;
        }
    }
}
