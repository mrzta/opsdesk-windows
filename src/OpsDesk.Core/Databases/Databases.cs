using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Database engines OpsDesk can probe without agents.</summary>
public enum DbKind
{
    Postgres,
    MariaDb,
    Redis,
    Sqlite,
    Mongo
}

/// <summary>
/// Agentless database discovery, read-only health probes and logical-dump builders.
/// Every probe emits <c>@@DB|kind|name|k=v;k=v</c> lines parsed by <see cref="DbParser"/>.
/// </summary>
/// <remarks>
/// Commands take no passwords and embed none: Postgres relies on peer auth (or a
/// <c>PGPASSWORD</c> env file prepared separately), MariaDB on <c>.my.cnf</c>,
/// Redis/Mongo on local sockets. Health statements are read-only.
/// </remarks>
public static class DbProbe
{
    private static readonly Regex DbNameRx = new("^[A-Za-z0-9_][A-Za-z0-9_.-]*\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string Detect = Lf("""
        command -v psql >/dev/null 2>&1 && echo "@@DBKIND|postgres|client|psql" || true
        command -v mariadb >/dev/null 2>&1 && echo "@@DBKIND|mariadb|client|mariadb" || { command -v mysql >/dev/null 2>&1 && echo "@@DBKIND|mariadb|client|mysql"; } || true
        command -v redis-cli >/dev/null 2>&1 && echo "@@DBKIND|redis|client|redis-cli" || true
        command -v mongosh >/dev/null 2>&1 && echo "@@DBKIND|mongo|client|mongosh" || { command -v mongo >/dev/null 2>&1 && echo "@@DBKIND|mongo|client|mongo"; } || true
        command -v sqlite3 >/dev/null 2>&1 && echo "@@DBKIND|sqlite|client|sqlite3" || true
        if command -v docker >/dev/null 2>&1; then docker ps --format '{{.Names}}|{{.Image}}' 2>/dev/null </dev/null | grep -Ei 'postgres|mariadb|mysql|redis|valkey|mongo' | while IFS='|' read -r n i; do printf '%s|%s|%s|%s\n' "@@DBKIND" "docker" "$n" "$i"; done; fi
        """);

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    private static string Elevate(string command, PrivilegeEscalationMode mode) => PrivilegeElevation.Wrap(command, mode);

    /// <summary>Validates a database/instance name (never interpolated raw into shell or SQL).</summary>
    public static string ValidateDbName(string value, string label = "Database name")
    {
        string name = (value ?? "").Trim();
        if (name.Length == 0 || name.Length > 63 || !DbNameRx.IsMatch(name))
            throw new ArgumentException($"{label} may have letters, digits, dots, dashes and underscores (1-63 characters).", nameof(value));
        return name;
    }


    // Peer authentication: when running as root, talk to Postgres as the postgres OS user.
}

/// <summary>Tolerant parser for <c>@@DB</c> / <c>@@DBKIND</c> lines and Redis INFO blocks. Never throws on host output.</summary>
public static class DbParser
{

    /// <summary>Splits a <c>k=v;k=v</c> payload on first '=' per segment; last duplicate wins.</summary>
    public static IReadOnlyDictionary<string, string> ParsePairs(string? payload)
    {
        try{if(RustCore.TryParseDatabasePairs(payload,out IReadOnlyDictionary<string,string> native))return native;}catch{}
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(payload)) return d;
        foreach (string seg in payload.Split(';'))
        {
            int eq = seg.IndexOf('=');
            if (eq <= 0) continue;
            string key = seg[..eq].Trim().ToLowerInvariant();
            if (key.Length == 0 || key.Any(char.IsWhiteSpace)) continue;
            d[key] = seg[(eq + 1)..].Trim();
        }

        return d;
    }

    // Best-effort: dig version/connections out of the raw serverStatus blob. Never throws.

    private static string? Match(Regex rx, string text)
    {
        System.Text.RegularExpressions.Match m = rx.Match(text);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static bool TryKind(string value, out DbKind kind)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "postgres":
            case "postgresql": kind = DbKind.Postgres; return true;
            case "mariadb":
            case "mysql": kind = DbKind.MariaDb; return true;
            case "redis":
            case "valkey": kind = DbKind.Redis; return true;
            case "sqlite": kind = DbKind.Sqlite; return true;
            case "mongo":
            case "mongodb": kind = DbKind.Mongo; return true;
            default: kind = default; return false;
        }
    }
}
