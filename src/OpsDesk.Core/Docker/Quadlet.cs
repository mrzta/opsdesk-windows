using System.Text;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Docker;

public enum QuadletRestart { No, OnFailure, Always }

public sealed record QuadletSpec(
    string Name,
    string Image,
    bool Rootless,
    IReadOnlyList<string> Ports,
    IReadOnlyList<string> Volumes,
    IReadOnlyList<(string Key, string Value)> Env,
    QuadletRestart Restart = QuadletRestart.Always,
    bool AutoUpdate = true);

public static partial class QuadletBuilder
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9_.-]{0,62}$")] private static partial Regex NameRx();
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,254}$")] private static partial Regex ImageRx();
    [GeneratedRegex(@"^(\d{1,3}(\.\d{1,3}){3}:)?\d{1,5}:\d{1,5}(/(tcp|udp))?$")] private static partial Regex PortRx();
    [GeneratedRegex(@"^(/[A-Za-z0-9._\-/]*|[A-Za-z0-9][A-Za-z0-9_.-]*):/[A-Za-z0-9._\-/]*(:[a-zA-Z,]+)?$")] private static partial Regex VolumeRx();
    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,127}$")] private static partial Regex EnvKeyRx();

    public static string SystemDir => "/etc/containers/systemd";
    public const string UserDir = "$HOME/.config/containers/systemd";

    public static string Validate(QuadletSpec s)
    {
        ArgumentNullException.ThrowIfNull(s);
        if (!NameRx().IsMatch(s.Name)) throw new ArgumentException("Name must be lowercase letters, digits, '_', '.', '-' (max 63).");
        if (!ImageRx().IsMatch(s.Image)) throw new ArgumentException("Image reference has invalid characters.");
        foreach (string p in s.Ports)
            if (!PortRx().IsMatch(p)) throw new ArgumentException($"Invalid port mapping '{p}' (use [ip:]host:container[/proto]).");
        foreach (string v in s.Volumes)
            if (!VolumeRx().IsMatch(v) || v.Contains("..", StringComparison.Ordinal)) throw new ArgumentException($"Invalid volume '{v}' (use /host/path:/ctr/path[:opts] or name:/ctr/path).");
        foreach ((string k, string val) in s.Env)
        {
            if (!EnvKeyRx().IsMatch(k)) throw new ArgumentException($"Invalid environment name '{k}'.");
            if (val.Any(c => c is '\n' or '\r' or '\0')) throw new ArgumentException($"Environment value for {k} contains a line break.");
                        // systemd expands % specifiers and $ variables; refuse rather than guess the escaping.
                        if (val.Contains('%') || val.Contains('$')) throw new ArgumentException($"Environment value for {k} contains '%' or '$', which systemd would expand. Set it in the image or an EnvironmentFile instead.");
        }
        return s.Name;
    }

    public static string Render(QuadletSpec s)
    {
        Validate(s);
        var sb = new StringBuilder();
        sb.Append("[Unit]\nDescription=").Append(s.Name).Append(" (managed by OpsDesk)\nAfter=network-online.target\nWants=network-online.target\n\n");
        sb.Append("[Container]\nImage=").Append(s.Image).Append('\n');
        sb.Append("ContainerName=").Append(s.Name).Append('\n');
        foreach (string p in s.Ports) sb.Append("PublishPort=").Append(p).Append('\n');
        foreach (string v in s.Volumes) sb.Append("Volume=").Append(v).Append('\n');
        foreach ((string k, string val) in s.Env)
            sb.Append("Environment=\"").Append(k).Append('=').Append(val.Replace("\\", "\\\\").Replace("\"", "\\\"")).Append("\"\n");
        if (s.AutoUpdate) sb.Append("AutoUpdate=registry\n");
        string restart = s.Restart switch { QuadletRestart.No => "no", QuadletRestart.OnFailure => "on-failure", _ => "always" };
        sb.Append("\n[Service]\nRestart=").Append(restart).Append("\nTimeoutStartSec=300\n\n");
        sb.Append("[Install]\nWantedBy=").Append(s.Rootless ? "default.target" : "multi-user.target").Append('\n');
        return sb.ToString();
    }

    public static string TargetDir(bool rootless) => rootless ? UserDir : SystemDir;

    public static string FilePath(QuadletSpec s) => $"{TargetDir(s.Rootless)}/{s.Name}.container";

    public static string UnitName(string name) => name + ".service";
}

public static class QuadletCommands
{
    private static string Q(string s) => RemoteActionCommands.ShellQuote(s);

    private const string UserEnv = "export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; ";

    private static string Ctl(bool user) => user ? UserEnv + "systemctl --user" : "systemctl";

    public const string FindGenerator =
        "g=''; for c in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet /usr/lib/systemd/system-generators/podman-system-generator; do [ -x \"$c\" ] && { g=$c; break; }; done; ";

    /// <summary>Dry-runs the Quadlet generator against a staged copy; nothing is installed.</summary>
    public static string Validate(string stagedFile, string name, bool rootless)
    {
        QuadletBuilder.Validate(new QuadletSpec(name, "x", rootless, [], [], []));
        return FindGenerator +
            "[ -n \"$g\" ] || { echo 'Quadlet generator not found - Podman 4.4+ is required.'; exit 3; }; " +
            "d=$(mktemp -d) && trap 'rm -rf \"$d\"' EXIT && " +
            $"cp -- {Q(stagedFile)} \"$d/{name}.container\" && " +
            $"QUADLET_UNIT_DIRS=\"$d\" \"$g\" -dryrun{(rootless ? " -user" : "")} 2>&1";
    }

    /// <summary>Installs the staged unit (refuses to overwrite), reloads systemd and optionally starts it.</summary>
    public static string Install(string stagedFile, QuadletSpec spec, bool start)
    {
        QuadletBuilder.Validate(spec);
        string dir = spec.Rootless ? "\"" + QuadletBuilder.UserDir + "\"" : Q(QuadletBuilder.SystemDir);
        string dest = dir.TrimEnd('"') + $"/{spec.Name}.container" + (spec.Rootless ? "\"" : "");
        string unit = Q(QuadletBuilder.UnitName(spec.Name));
        string ctl = Ctl(spec.Rootless);
        return $"set -e; mkdir -p {dir}; " +
            $"if [ -e {dest} ]; then echo 'A unit named {spec.Name} already exists - refusing to overwrite.'; rm -f -- {Q(stagedFile)}; exit 4; fi; " +
            $"install -m 0600 -- {Q(stagedFile)} {dest}; rm -f -- {Q(stagedFile)}; " +
            $"{ctl} daemon-reload; " +
            (start ? $"{ctl} start {unit}; {ctl} --no-pager status {unit} 2>&1 | head -n 12" : $"echo 'Installed {spec.Name}.container'");
    }

    public static string Action(string unit, string verb, bool user)
    {
        if (verb is not ("start" or "stop" or "restart" or "status")) throw new ArgumentException("Unsupported action.");
        string u = Q(RemoteActionCommands.ValidateStrictIdentifier(unit, "Unit"));
        return verb == "status" ? $"{Ctl(user)} --no-pager status {u} 2>&1 | head -n 40" : $"{Ctl(user)} {verb} {u} 2>&1 && {Ctl(user)} is-active {u} 2>&1";
    }

    public static string Logs(string unit, bool user) =>
        (user ? UserEnv + "journalctl --user" : "journalctl") + $" -u {Q(RemoteActionCommands.ValidateStrictIdentifier(unit, "Unit"))} -n 200 --no-pager 2>&1";

    public static string EnableLinger(string userName) =>
        $"loginctl enable-linger {Q(RemoteActionCommands.ValidateStrictIdentifier(userName, "User"))}";
}
