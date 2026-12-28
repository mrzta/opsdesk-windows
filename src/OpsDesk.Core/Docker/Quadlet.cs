using OpsDesk.Core.Connectors;
using OpsDesk.Core.NativeInterop;
using System.Text.Json;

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

public static class QuadletBuilder
{
    public static string SystemDir => "/etc/containers/systemd";
    public const string UserDir = "$HOME/.config/containers/systemd";

    public static string Validate(QuadletSpec s)
    {
        ArgumentNullException.ThrowIfNull(s);
        return RustCore.DockerQuadletProblem(QuadletJson(s)) is { } problem
            ? throw new ArgumentException(problem)
            : s.Name;
    }

    public static string Render(QuadletSpec s)
    {
        Validate(s);
        return RustCore.DockerQuadletRender(QuadletJson(s))
            ?? throw new ArgumentException("Quadlet specification is invalid.");
    }

    internal static string QuadletJson(QuadletSpec s) => JsonSerializer.Serialize(new
    {
        name = s.Name,
        image = s.Image,
        rootless = s.Rootless,
        ports = s.Ports,
        volumes = s.Volumes,
        env = s.Env.Select(v => new { key = v.Key, value = v.Value }).ToArray(),
        restart = s.Restart == QuadletRestart.No ? "no" : s.Restart == QuadletRestart.OnFailure ? "on-failure" : "always",
        auto_update = s.AutoUpdate
    });

    public static string TargetDir(bool rootless) => rootless ? UserDir : SystemDir;

    public static string FilePath(QuadletSpec s) => $"{TargetDir(s.Rootless)}/{s.Name}.container";

    public static string UnitName(string name) => name + ".service";
}

public static class QuadletCommands
{
    private static string Q(string s) => RemoteActionCommands.ShellQuote(s);

    public const string FindGenerator =
        "g=''; for c in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet /usr/lib/systemd/system-generators/podman-system-generator; do [ -x \"$c\" ] && { g=$c; break; }; done; ";

    /// <summary>Dry-runs the Quadlet generator against a staged copy; nothing is installed.</summary>
    public static string Validate(string stagedFile, string name, bool rootless)
    {
        QuadletBuilder.Validate(new QuadletSpec(name, "x", rootless, [], [], []));
        return RustCore.DockerQuadletValidate(stagedFile, name, rootless)
            ?? throw new ArgumentException("Quadlet unit name is invalid.");
    }

    /// <summary>Installs the staged unit (refuses to overwrite), reloads systemd and optionally starts it.</summary>
    public static string Install(string stagedFile, QuadletSpec spec, bool start)
    {
        QuadletBuilder.Validate(spec);
        return RustCore.DockerQuadletInstall(stagedFile, QuadletBuilder.QuadletJson(spec), start)
            ?? throw new ArgumentException("Quadlet specification is invalid.");
    }

    public static string Action(string unit, string verb, bool user)
    {
        return RustCore.DockerQuadletAction(unit, verb, user)
            ?? throw new ArgumentException("Unsupported action or unit.");
    }

    public static string Logs(string unit, bool user) =>
        RustCore.DockerQuadletLogs(unit, user)
        ?? throw new ArgumentException("Unit name is invalid.");

    public static string EnableLinger(string userName) =>
        $"loginctl enable-linger {Q(RemoteActionCommands.ValidateStrictIdentifier(userName, "User"))}";
}
