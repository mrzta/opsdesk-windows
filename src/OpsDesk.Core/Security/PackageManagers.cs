using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

/// <summary>Linux package managers for agentless installs (fail2ban, restic, bouncers, ...).</summary>
public enum PackageManager
{
    Unknown = 0,
    Apt = 1,
    Dnf = 2,
    Yum = 3,
    Pacman = 4,
    Apk = 5
}

/// <summary>Distro-aware install/update commands. All values are fixed literals (no host input).</summary>
public static class PackageManagers
{
    public static PackageManager Detect(string? probeValue)
    {
        int mode = RustCore.DetectPackageManager(probeValue);
        if (mode == 0)
        {
            mode = probeValue?.Trim() switch
            {
                "apt" => 1,
                "dnf" => 2,
                "yum" => 3,
                "pacman" => 4,
                "apk" => 5,
                _ => 0
            };
        }
        return mode switch
        {
            1 => PackageManager.Apt,
            2 => PackageManager.Dnf,
            3 => PackageManager.Yum,
            4 => PackageManager.Pacman,
            5 => PackageManager.Apk,
            _ => PackageManager.Unknown
        };
    }

    public static string ProbeCommand =>
        "pm=\"unknown\"; if command -v apt-get >/dev/null 2>&1; then pm=apt; elif command -v dnf >/dev/null 2>&1; then pm=dnf; elif command -v yum >/dev/null 2>&1; then pm=yum; elif command -v pacman >/dev/null 2>&1; then pm=pacman; elif command -v apk >/dev/null 2>&1; then pm=apk; fi; kv pkgmgr \"$pm\"";

    /// <summary>Refreshes the package index. Empty when the manager needs none.</summary>
    public static string UpdateIndex(PackageManager pm)
    {
        int mode = pm switch
        {
            PackageManager.Apt => 1,
            PackageManager.Dnf => 2,
            PackageManager.Yum => 3,
            PackageManager.Pacman => 4,
            PackageManager.Apk => 5,
            _ => 0
        };
        string native = RustCore.PackageManagerUpdateIndex(mode);
        if (!string.IsNullOrEmpty(native) && !native.StartsWith(": no supported", StringComparison.Ordinal))
            return native;
        return pm switch
        {
            PackageManager.Apt => "$SUDO apt-get update -qq",
            PackageManager.Dnf => "$SUDO dnf makecache -q",
            PackageManager.Yum => "$SUDO yum makecache -q",
            PackageManager.Pacman => "$SUDO pacman -Sy --noconfirm",
            PackageManager.Apk => "$SUDO apk update",
            _ => ": no supported package manager"
        };
    }

    /// <summary>Installs packages. Package names must be fixed literals from OpsDesk code, never host input.</summary>
    public static string Install(PackageManager pm, string packages)
    {
        int mode = pm switch
        {
            PackageManager.Apt => 1,
            PackageManager.Dnf => 2,
            PackageManager.Yum => 3,
            PackageManager.Pacman => 4,
            PackageManager.Apk => 5,
            _ => 0
        };
        string native = RustCore.PackageManagerInstall(mode, packages);
        if (!string.IsNullOrEmpty(native) && !native.StartsWith("echo 'No supported", StringComparison.Ordinal))
            return native;
        return pm switch
        {
            PackageManager.Apt => $"$SUDO apt-get install -y {packages}",
            PackageManager.Dnf => $"$SUDO dnf install -y {packages}",
            PackageManager.Yum => $"$SUDO yum install -y {packages}",
            PackageManager.Pacman => $"$SUDO pacman -S --noconfirm --needed {packages}",
            PackageManager.Apk => $"$SUDO apk add {packages}",
            _ => $"echo 'No supported package manager for: {packages}' >&2; exit 1"
        };
    }

    /// <summary>Best-effort install used by one-shot setup scripts that must run on any distro.</summary>
    public static string InstallAny(params string[] packages)
    {
        string pkgs = string.Join(' ', packages);
        string native = RustCore.PackageManagerInstallAny(pkgs);
        if (!string.IsNullOrEmpty(native)) return native;
        return "{ " +
            $"if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO apt-get install -y {pkgs}; " +
            $"elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y {pkgs}; " +
            $"elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y {pkgs}; " +
            $"elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -S --noconfirm --needed {pkgs}; " +
            $"elif command -v apk >/dev/null 2>&1; then $SUDO apk add {pkgs}; " +
            $"else echo 'No supported package manager found' >&2; exit 1; fi; }}";
    }
}
