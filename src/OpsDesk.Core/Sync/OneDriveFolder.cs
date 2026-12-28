namespace OpsDesk.Core.Sync;

/// <summary>Finds the signed-in OneDrive sync folder on this PC so profiles can be saved there without any extra login.</summary>
public static class OneDriveFolder
{
    public const string SubFolder = "OpsDesk";

    /// <summary>The user's OneDrive root (personal preferred), or null when the OneDrive app is not set up.</summary>
    public static string? Locate(Func<string, string?>? env = null)
    {
        env ??= Environment.GetEnvironmentVariable;
        foreach (string name in new[] { "OneDriveConsumer", "OneDrive", "OneDriveCommercial" })
        {
            string? p = env(name);
            if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) return p;
        }

        return null;
    }

    public static string BackupPath(string oneDriveRoot) =>
        Path.Combine(oneDriveRoot, SubFolder, OneDriveClient.BackupFileName);
}
