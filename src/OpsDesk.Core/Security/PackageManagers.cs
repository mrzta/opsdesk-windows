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
    public static PackageManager Detect(string? probeValue) => probeValue?.Trim() switch
    {
        "apt" => PackageManager.Apt,
        "dnf" => PackageManager.Dnf,
        "yum" => PackageManager.Yum,
        "pacman" => PackageManager.Pacman,
        "apk" => PackageManager.Apk,
        _ => PackageManager.Unknown
    };

    public static string ProbeCommand =>
        "pm=\"unknown\"; if command -v apt-get >/dev/null 2>&1; then pm=apt; elif command -v dnf >/dev/null 2>&1; then pm=dnf; elif command -v yum >/dev/null 2>&1; then pm=yum; elif command -v pacman >/dev/null 2>&1; then pm=pacman; elif command -v apk >/dev/null 2>&1; then pm=apk; fi; kv pkgmgr \"$pm\"";

    /// <summary>Refreshes the package index. Empty when the manager needs none.</summary>
    public static string UpdateIndex(PackageManager pm) => pm switch
    {
        PackageManager.Apt => "$SUDO apt-get update -qq",
        PackageManager.Dnf => "$SUDO dnf makecache -q",
        PackageManager.Yum => "$SUDO yum makecache -q",
        PackageManager.Pacman => "$SUDO pacman -Sy --noconfirm",
        PackageManager.Apk => "$SUDO apk update",
        _ => ": no supported package manager"
    };

    /// <summary>Installs packages. Package names must be fixed literals from OpsDesk code, never host input.</summary>
    public static string Install(PackageManager pm, string packages) => pm switch
    {
        PackageManager.Apt => $"$SUDO apt-get install -y {packages}",
        PackageManager.Dnf => $"$SUDO dnf install -y {packages}",
        PackageManager.Yum => $"$SUDO yum install -y {packages}",
        PackageManager.Pacman => $"$SUDO pacman -S --noconfirm --needed {packages}",
        PackageManager.Apk => $"$SUDO apk add {packages}",
        _ => $"echo 'No supported package manager for: {packages}' >&2; exit 1"
    };

    /// <summary>Best-effort install used by one-shot setup scripts that must run on any distro.</summary>
    public static string InstallAny(params string[] packages)
    {
        string pkgs = string.Join(' ', packages);
        return "{ " +
            $"if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO apt-get install -y {pkgs}; " +
            $"elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y {pkgs}; " +
            $"elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y {pkgs}; " +
            $"elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -S --noconfirm --needed {pkgs}; " +
            $"elif command -v apk >/dev/null 2>&1; then $SUDO apk add {pkgs}; " +
            $"else echo 'No supported package manager found' >&2; exit 1; fi; }}";
    }
}
