using System.ComponentModel;
using System.Diagnostics;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Terminal;

/// <summary>
/// Builds safe argument lists and launches Windows Terminal (<c>wt.exe</c>) or <c>ssh.exe</c>
/// for a saved host without concatenating a shell command line.
/// </summary>
public static class ExternalTerminalLauncher
{
    public static IReadOnlyList<string> BuildSshArguments(HostConfig host)
    {
        ArgumentNullException.ThrowIfNull(host);

        string hostname = ValidateSshToken(host.Hostname, "Hostname");
        string username = ValidateSshToken(host.Username, "Username");
        int port = host.Port > 0 ? host.Port : 22;

        List<string> args = [];
        if (port != 22)
        {
            args.Add("-p");
            args.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        if (host.AuthMethod == HostAuthMethod.PrivateKey
            && !string.IsNullOrWhiteSpace(host.PrivateKeyPath)
            && !host.PrivateKeyPath.Trim().Equals("auto", StringComparison.OrdinalIgnoreCase)
            && !host.PrivateKeyPath.Contains(';')
            && !host.PrivateKeyPath.Any(char.IsControl))
        {
            string keyPath = SshHostConnector.ExpandUserPath(host.PrivateKeyPath);
            if (!string.IsNullOrWhiteSpace(keyPath))
            {
                args.Add("-i");
                args.Add(keyPath);
            }
        }

        if (!string.IsNullOrWhiteSpace(host.ProxyJump))
        {
            string jump = host.ProxyJump.Trim();
            if (jump.StartsWith('-') || jump.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == ';'))
                throw new ArgumentException("ProxyJump contains invalid characters.", nameof(host));
            args.Add("-J");
            args.Add(jump);
        }

        args.Add($"{username}@{hostname}");
        return args;
    }

    public static IReadOnlyList<string> BuildWindowsTerminalArguments(HostConfig host)
    {
        IReadOnlyList<string> sshArgs = BuildSshArguments(host);
        string title = SanitizeTitle(string.IsNullOrWhiteSpace(host.Name) ? host.Hostname : host.Name);
        List<string> wtArgs =
        [
            "-w", "0",
            "new-tab",
            "--title", $"OpsDesk · {title}",
            "--",
            "ssh.exe"
        ];
        wtArgs.AddRange(sshArgs);
        return wtArgs;
    }

    /// <summary>True when a <c>wt.exe</c> app-execution alias or PATH entry is present.</summary>
    public static bool IsWindowsTerminalAvailable()
    {
        try
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrEmpty(local) && File.Exists(Path.Combine(local, "Microsoft", "WindowsApps", "wt.exe")))
                return true;
            string? path = Environment.GetEnvironmentVariable("PATH");
            if (path is null) return false;
            foreach (string dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    if (File.Exists(Path.Combine(dir.Trim(), "wt.exe"))) return true;
                }
                catch { }
            }
        }
        catch { }
        return false;
    }

    public static (bool Launched, string CommandLine, string? Error) Launch(HostConfig host)
    {
        IReadOnlyList<string> wtArgs;
        IReadOnlyList<string> sshArgs;
        try
        {
            sshArgs = BuildSshArguments(host);
            wtArgs = BuildWindowsTerminalArguments(host);
        }
        catch (Exception ex)
        {
            return (false, string.Empty, ex.Message);
        }

        string display = $"wt.exe {FormatArgsForDisplay(wtArgs)}";
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "wt.exe",
                UseShellExecute = false
            };
            foreach (string arg in wtArgs) psi.ArgumentList.Add(arg);
            Process.Start(psi);
            AppLog.Info("Terminal", LogEvents.ActionOk, $"Launched Windows Terminal for '{host.Name}'.");
            return (true, display, null);
        }
        catch (Win32Exception)
        {
            // Windows Terminal not present: open ssh.exe via conhost.exe so ArgumentList remains safe.
            try
            {
                var fallback = new ProcessStartInfo
                {
                    FileName = "conhost.exe",
                    UseShellExecute = false
                };
                fallback.ArgumentList.Add("ssh.exe");
                foreach (string arg in sshArgs) fallback.ArgumentList.Add(arg);
                Process.Start(fallback);
                string sshDisplay = $"ssh.exe {FormatArgsForDisplay(sshArgs)}";
                AppLog.Info("Terminal", LogEvents.ActionOk, $"Launched ssh.exe fallback for '{host.Name}'.");
                return (true, sshDisplay, null);
            }
            catch (Exception fallbackEx)
            {
                AppLog.Warn("Terminal", LogEvents.ActionFailed, $"Failed launching external terminal for '{host.Name}': {fallbackEx.Message}");
                return (false, display, fallbackEx.Message);
            }
        }
        catch (Exception ex)
        {
            AppLog.Warn("Terminal", LogEvents.ActionFailed, $"Failed launching wt.exe for '{host.Name}': {ex.Message}");
            return (false, display, ex.Message);
        }
    }

    private static string ValidateSshToken(string? raw, string label)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new ArgumentException($"{label} cannot be empty.");
        string trimmed = raw.Trim();
        if (trimmed.StartsWith('-') || trimmed.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c == ';'))
            throw new ArgumentException($"{label} contains unsafe whitespace, ';' or flag prefix.");
        return trimmed;
    }

    // wt.exe treats ';' as a subcommand separator, so it must never reach its command line.
    private static string SanitizeTitle(string? raw)
    {
        var sb = new System.Text.StringBuilder();
        foreach (char c in raw ?? string.Empty)
            sb.Append(c == ';' || char.IsControl(c) ? ' ' : c);
        return sb.ToString().Trim();
    }

    private static string FormatArgsForDisplay(IReadOnlyList<string> args) =>
        string.Join(' ', args.Select(a => a.Contains(' ') ? $"\"{a}\"" : a));
}
