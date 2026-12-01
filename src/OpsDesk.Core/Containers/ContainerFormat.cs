using System.Globalization;

namespace OpsDesk.Core.Containers;

/// <summary>Unit parsing and display shared by the whole Containers page. Output is always decimal (kB, MB, GB, TB), one decimal place.</summary>
public static class ContainerFormat
{
    private static readonly (string Suffix, double Factor)[] Units =
    [
        ("tib", 1024d * 1024 * 1024 * 1024), ("gib", 1024d * 1024 * 1024), ("mib", 1024d * 1024), ("kib", 1024d),
        ("tb", 1e12), ("gb", 1e9), ("mb", 1e6), ("kb", 1e3), ("b", 1)
    ];

    /// <summary>Parses "236.9MiB", "1.2GB", "12kB", "0B". Docker reports stats in binary units and df in decimal; the suffix decides.</summary>
    public static long ParseBytes(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return 0;
        string s = text.Trim().ToLowerInvariant();
        foreach ((string suffix, double factor) in Units)
        {
            if (!s.EndsWith(suffix, StringComparison.Ordinal)) continue;
            string num = s[..^suffix.Length].Trim();
            return double.TryParse(num, NumberStyles.Float, CultureInfo.InvariantCulture, out double v) && v >= 0 ? (long)Math.Round(v * factor) : 0;
        }

        return double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out double plain) && plain >= 0 ? (long)plain : 0;
    }

    /// <summary>"236.9 MB", "31.0 GB", "512 B". Never mixes GiB/MiB with GB.</summary>
    public static string Bytes(double bytes)
    {
        if (!double.IsFinite(bytes) || bytes < 0) bytes = 0;
        if (bytes < 1000) return $"{bytes:0} B";
        string[] names = ["kB", "MB", "GB", "TB", "PB"];
        double v = bytes;
        int i = -1;
        while (v >= 1000 && i < names.Length - 1) { v /= 1000; i++; }
        return $"{v.ToString("0.0", CultureInfo.InvariantCulture)} {names[i]}";
    }

    public static string Percent(double p) => p >= 10 ? $"{p:0}%" : $"{p:0.0}%";

    /// <summary>"3h 12m", "2d 4h", "45s".</summary>
    public static string Span(TimeSpan t)
    {
        if (t < TimeSpan.Zero) t = TimeSpan.Zero;
        if (t.TotalDays >= 1) return $"{(int)t.TotalDays}d {t.Hours}h";
        if (t.TotalHours >= 1) return $"{(int)t.TotalHours}h {t.Minutes}m";
        if (t.TotalMinutes >= 1) return $"{(int)t.TotalMinutes}m";
        return $"{(int)t.TotalSeconds}s";
    }

    /// <summary>Relative time for display; the absolute time goes in a tooltip.</summary>
    public static string Ago(DateTimeOffset? at, DateTimeOffset now) =>
        at is null ? "never" : now - at.Value < TimeSpan.FromSeconds(5) ? "just now" : Span(now - at.Value) + " ago";

    /// <summary>Image reference without the registry digest, with an explicit tag.</summary>
    public static string ImageTag(string image)
    {
        if (string.IsNullOrWhiteSpace(image)) return "";
        string s = image;
        int at = s.IndexOf('@');
        if (at >= 0) s = s[..at];
        int slash = s.LastIndexOf('/');
        string last = slash >= 0 ? s[(slash + 1)..] : s;
        return last.Contains(':') ? s : s + ":latest";
    }

    public static string ShortId(string id)
    {
        string s = id.StartsWith("sha256:", StringComparison.Ordinal) ? id[7..] : id;
        return s.Length > 12 ? s[..12] : s;
    }

    public static string StripSha(string id) => id.StartsWith("sha256:", StringComparison.Ordinal) ? id[7..] : id;

    /// <summary>Go's template placeholder for a missing value; must never reach the screen.</summary>
    public const string GoNoValue = "<no value>";

    /// <summary>Trims and removes Go's "&lt;no value&gt;" placeholder, so a missing value is an empty string.</summary>
    public static string Clean(string? s) =>
        string.IsNullOrEmpty(s) ? "" : s.Replace(GoNoValue, "", StringComparison.Ordinal).Trim();

    /// <summary>Shortens in the middle so both the registry and the tag stay visible: "registry.example.com/…/app:site".</summary>
    public static string MiddleTruncate(string s, int max)
    {
        if (string.IsNullOrEmpty(s) || max < 5 || s.Length <= max) return s ?? "";
        int slash = s.IndexOf('/');
        int last = s.LastIndexOf('/');
        if (slash > 0 && last > slash)
        {
            string head = s[..slash], tail = s[(last + 1)..];
            string candidate = head + "/…/" + tail;
            if (candidate.Length <= max) return candidate;
        }

        int keepEnd = (max - 1) / 2 + (max - 1) % 2, keepStart = max - 1 - keepEnd;
        return s[..keepStart] + "…" + s[^keepEnd..];
    }
}

/// <summary>Display text for one container row. Kept in Core so tests can assert nothing placeholder-like reaches the screen.</summary>
public static class ContainerDisplay
{
    /// <summary>Primary line: always the container name.</summary>
    public static string Primary(ContainerInfo c) => ContainerFormat.Clean(c.Name);

    /// <summary>"service: redis · stack: immich", only the parts that are known; empty for standalone containers.</summary>
    public static string Secondary(ContainerInfo c)
    {
        var parts = new List<string>(2);
        if (ContainerFormat.Clean(c.Service) is { Length: > 0 } svc) parts.Add("service: " + svc);
        if (ContainerFormat.Clean(c.Project) is { Length: > 0 } stack) parts.Add("stack: " + stack);
        return string.Join(" · ", parts);
    }

    /// <summary>"Running", "Running · healthy", "Exited (137) · OOM". Health only when the container has a healthcheck.</summary>
    public static string Status(ContainerInfo c)
    {
        string s = c.State switch
        {
            ContainerRunState.Running => "Running",
            ContainerRunState.Exited => c.ExitCode == 0 ? "Exited" : $"Exited ({c.ExitCode})",
            ContainerRunState.Restarting => "Restarting",
            ContainerRunState.Paused => "Paused",
            ContainerRunState.Created => "Created",
            ContainerRunState.Dead => "Dead",
            _ => "Unknown"
        };
        if (c.OomKilled) s += " · OOM";
        return c.Health switch
        {
            ContainerHealth.Unhealthy => s + " · unhealthy",
            ContainerHealth.Healthy => s + " · healthy",
            ContainerHealth.Starting => s + " · starting",
            _ => s
        };
    }

    public static string Image(ContainerInfo c, int max = 40) => ContainerFormat.MiddleTruncate(ContainerFormat.Clean(c.ImageTag), max);

    /// <summary>Address a published port is reached at: a specific bind IP, otherwise the host's own name.</summary>
    public static string PortHost(PortMapping m, string hostName) =>
        m.HostIp is "" or "0.0.0.0" or "::" ? hostName : m.HostIp.Contains(':') ? $"[{m.HostIp}]" : m.HostIp;

    /// <summary>"host:8080" link text; "udp" suffix for non-TCP. Container side goes in the tooltip.</summary>
    public static string PortText(PortMapping m, string hostName) =>
        $"{PortHost(m, hostName)}:{m.HostPort}" + (m.Proto == "tcp" ? "" : "/" + m.Proto);

    public static string PortTooltip(PortMapping m) =>
        $"Host port {m.HostPort} → container port {m.ContainerPort}/{m.Proto}" + (m.IsLoopbackOnly ? " (loopback only)" : "");

    /// <summary>Ports column text: published ports, or "—" when there are genuinely none.</summary>
    public static IReadOnlyList<string> Ports(ContainerInfo c, string hostName) =>
        c.Ports.Count == 0 ? ["—"] : c.Ports.Select(p => PortText(p, hostName)).ToList();

    /// <summary>Stack row: "immich · 4 services · 4/4 running · CPU 3.1% · 2.4 GB" (the ✓ is drawn as an icon).</summary>
    public static string StackLine(ContainerStack s, double cpuOfHost, long memBytes) =>
        $"{(s.IsUngrouped ? "Ungrouped" : ContainerFormat.Clean(s.Name))} · {s.Members.Count} {(s.IsUngrouped ? "container" : "service")}{(s.Members.Count == 1 ? "" : "s")} · {s.Running}/{s.Members.Count} running · CPU {ContainerFormat.Percent(cpuOfHost)} · {ContainerFormat.Bytes(memBytes)}";

    /// <summary>Every text field the Containers list renders for a container, for placeholder tests.</summary>
    public static IEnumerable<string> RenderedFields(ContainerInfo c, string hostName)
    {
        yield return Primary(c);
        yield return Secondary(c);
        yield return Status(c);
        yield return Image(c);
        yield return c.Image;
        foreach (string p in Ports(c, hostName)) yield return p;
        foreach (PortMapping p in c.Ports) yield return PortTooltip(p);
    }
}

/// <summary>CPU basis and thresholds. Docker reports 100% per core; the page shows share of the whole host so rows are comparable.</summary>
public static class ContainerMath
{
    public const double CpuAmber = 50, CpuRed = 85, MemAmber = 80, MemRed = 95;

    public enum Level { Normal, Amber, Red }

    public static double CpuOfHost(double dockerPercent, int cores) =>
        cores <= 0 ? dockerPercent : Math.Max(0, dockerPercent) / cores;

    public static string CpuTooltip(double dockerPercent, int cores)
    {
        int c = Math.Max(1, cores);
        double used = Math.Max(0, dockerPercent) / 100;
        return $"{CpuOfHost(dockerPercent, c):0}% of {c} core{(c == 1 ? "" : "s")} ≈ {used:0.0} core{(Math.Abs(used - 1) < 0.05 ? "" : "s")}";
    }

    public static Level CpuLevel(double hostPercent, double amber = CpuAmber, double red = CpuRed) =>
        hostPercent > red ? Level.Red : hostPercent > amber ? Level.Amber : Level.Normal;

    /// <summary>Memory is only judged against an explicit limit; without one there is nothing to be close to.</summary>
    public static double? MemPercentOfLimit(long used, long limit) => limit > 0 ? used * 100d / limit : null;

    public static Level MemLevel(long used, long limit, double amber = MemAmber, double red = MemRed) =>
        MemPercentOfLimit(used, limit) is not { } p ? Level.Normal : p > red ? Level.Red : p > amber ? Level.Amber : Level.Normal;

    /// <summary>"236.9 MB" without a limit; "236.9 MB / 512.0 MB (46%)" with one.</summary>
    public static string MemText(long used, long limit) =>
        limit > 0 ? $"{ContainerFormat.Bytes(used)} / {ContainerFormat.Bytes(limit)} ({used * 100d / limit:0}%)" : ContainerFormat.Bytes(used);
}
