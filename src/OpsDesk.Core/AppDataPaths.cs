namespace OpsDesk.Core;

/// <summary>Single source of truth for where OpsDesk keeps per-user data: <c>%LOCALAPPDATA%\OpsDesk</c>.</summary>
public static class AppDataPaths
{
    /// <summary>OPSDESK_DATA_DIR overrides the root for isolated tests and portable runs.</summary>
    public static string Root { get; } = ResolveRoot(
        Environment.GetEnvironmentVariable("OPSDESK_DATA_DIR"),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

    public static string Combine(params string[] parts) => Path.Combine([Root, .. parts]);

    internal static string ResolveRoot(string? customRoot, string localAppData)
    {
        if (!string.IsNullOrWhiteSpace(customRoot))
        {
            try { return Path.GetFullPath(customRoot.Trim()); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { }
        }
        return Path.Combine(localAppData, "OpsDesk");
    }
}
