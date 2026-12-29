using System.Diagnostics;
using OpsDesk.Core.Logging;

namespace OpsDesk.Core.Security;

/// <summary>
/// Centralizes external browser URL and Explorer directory launches with explicit allowlists
/// so non-HTTP schemes, control characters, and malformed paths are rejected and logged.
/// </summary>
public static class SafeLauncher
{
    /// <summary>scheme://host[:port] without any userinfo, query or path, for logging.</summary>
    public static string SafeOrigin(Uri uri) =>
        uri.IsDefaultPort ? $"{uri.Scheme}://{uri.Host}" : $"{uri.Scheme}://{uri.Host}:{uri.Port}";

    public static bool TryValidateBrowserUri(string? url, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url))
            return false;

        string trimmed = url.Trim();
        if (trimmed.Any(char.IsControl) || !Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed))
        {
            AppLog.Warn("Security", LogEvents.ActionFailed, "Blocked malformed external URL launch.");
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            AppLog.Warn("Security", LogEvents.ActionFailed, $"Blocked external URL with disallowed scheme '{parsed.Scheme}'.");
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            AppLog.Warn("Security", LogEvents.ActionFailed, $"Blocked external URL containing credentials/userinfo for {SafeOrigin(parsed)}.");
            return false;
        }

        uri = parsed;
        return true;
    }

    public static bool TryOpenBrowser(string? url, out string? error)
    {
        if (!TryValidateBrowserUri(url, out Uri? uri) || uri is null)
        {
            error = "Only http:// and https:// URLs may be opened in a browser.";
            return false;
        }

#if DEBUG
        // For a test that presses every button.
        if (Environment.GetEnvironmentVariable("OPSDESK_NO_BROWSER") == "1")
        {
            AppLog.Info("Launcher", LogEvents.ActionOk, $"Not opened, this is a test: {SafeOrigin(uri)}");
            error = null;
            return true;
        }
#endif
        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Launcher", LogEvents.ActionFailed, $"Failed opening browser URL '{SafeOrigin(uri)}': {ex.Message}");
            error = ex.Message;
            return false;
        }
    }

    public static bool TryOpenDirectory(string? directoryPath, out string? error)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            error = "Directory path is empty.";
            return false;
        }

        try
        {
            if (directoryPath.Any(char.IsControl) || directoryPath.TrimStart().StartsWith(@"\\", StringComparison.Ordinal)
                || directoryPath.TrimStart().StartsWith("//", StringComparison.Ordinal))
            {
                AppLog.Warn("Security", LogEvents.ActionFailed, "Blocked folder launch for a UNC or malformed path.");
                error = "Network (UNC) and malformed paths cannot be opened.";
                return false;
            }

            string fullPath = Path.GetFullPath(directoryPath.Trim());
            if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
            {
                AppLog.Warn("Security", LogEvents.ActionFailed, "Blocked folder launch for a UNC path.");
                error = "Network (UNC) paths cannot be opened.";
                return false;
            }

            if (!Directory.Exists(fullPath))
            {
                error = "Directory does not exist.";
                return false;
            }

            string windir = Environment.GetEnvironmentVariable("WINDIR") ?? string.Empty;
            string explorer = string.IsNullOrEmpty(windir) ? "explorer.exe" : Path.Combine(windir, "explorer.exe");
            var psi = new ProcessStartInfo(explorer)
            {
                UseShellExecute = false
            };
            psi.ArgumentList.Add(fullPath);
            Process.Start(psi);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Launcher", LogEvents.ActionFailed, $"Failed opening folder in Explorer: {ex.Message}");
            error = ex.Message;
            return false;
        }
    }
}
