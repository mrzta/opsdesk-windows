using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Logging;

public enum AppLogLevel
{
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3
}

/// <summary>What reaches the Windows Event Log. Everything always reaches the log file.</summary>
public enum EventLogMode
{
    Off,
    ErrorsOnly,
    WarningsAndErrors,
    Everything
}

public static class LogEvents
{
    public const int AppStarted = 1000;
    public const int AppStopped = 1001;
    public const int ActionOk = 1100;
    public const int ActionFailed = 1101;
    public const int AlertFired = 1200;
    public const int AlertResolved = 1201;
    public const int MonitorDown = 1300;
    public const int MonitorUp = 1301;
    public const int Unhandled = 1900;
    public const int UnobservedTask = 1901;
}

public sealed class LogSettings
{
    public EventLogMode EventLog { get; set; } = EventLogMode.WarningsAndErrors;
    public bool FileLogging { get; set; } = true;
    public int RetentionDays { get; set; } = 30;
    /// <summary>Per-file size cap; once a day's file is full, further segments are started (max 10 per day).</summary>
    public int MaxFileMegabytes { get; set; } = 10;
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(LogSettings))]
internal sealed partial class LogJsonContext : JsonSerializerContext;

/// <summary>Masks anything that looks like a credential before it is written to a log or the Event Log.</summary>
public static partial class LogRedactor
{
    [GeneratedRegex(@"(?i)([A-Za-z0-9_-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|application[_-]?key|app[_-]?key|b2[_-]?key|sas[_-]?token)[A-Za-z0-9_-]*)(\s*[:=]\s*)(""[^""]*""|'[^']*'|\S+)")]
    private static partial Regex KeyValue();

    // "password hunter2" (no separator); skip ordinary prose such as "password is required".
    [GeneratedRegex(@"(?i)\b(pass(?:word|wd|phrase)|secret|token)\s+(?!(?:is|was|for|and|or|of|to|in|on|must|should|required|prompt|incorrect|invalid|expired|file|not|too|has|did|failed|mismatch|cache|cached|protected|policy|auth|authentication|store|set|reset)\b)(""[^""]*""|'[^']*'|[^\s,;]+)")]
    private static partial Regex SpaceSeparated();

    [GeneratedRegex(@"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}|\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|\bxox[abposr]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/[A-Za-z0-9/_-]+|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+|\bbot\d{6,}:[A-Za-z0-9_-]{30,}|\bAAAAB3NzaC1[A-Za-z0-9+/=]{20,}|\bAAAAC3NzaC1[A-Za-z0-9+/=]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")]
    private static partial Regex Tokens();

    [GeneratedRegex(@"(?i)(""[A-Za-z0-9_-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential)[A-Za-z0-9_-]*""\s*:\s*)(""(?:[^""\\]|\\.)*""|[^\s,}\]]+)")]
    private static partial Regex JsonKeyValue();

    [GeneratedRegex(@"(?i)(\bAuthorization\s*[:=]\s*)(?:(?:Bearer|Basic|Token|Digest|Negotiate)\s+)?[^\s,;""']+")]
    private static partial Regex AuthHeader();

    [GeneratedRegex(@"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")]
    private static partial Regex BearerToken();

    [GeneratedRegex(@"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")]
    private static partial Regex UrlUserInfo();

    [GeneratedRegex(@"[A-Za-z0-9+/_-]{40,}={0,2}")]
    private static partial Regex LongBlob();

    // Long runs are only masked when they look like random key material (mixed case and digits), so hex digests and plain words survive.
    private static string MaskBlob(Match m)
    {
        string v = m.Value;
        if (v.Length >= 200) return "***";
        bool upper = false, lower = false, digit = false;
        foreach (char c in v) { upper |= char.IsAsciiLetterUpper(c); lower |= char.IsAsciiLetterLower(c); digit |= char.IsAsciiDigit(c); }
        return upper && lower && digit ? "***" : v;
    }

    public static string Redact(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        text = UrlUserInfo().Replace(text, "$1***@");
        text = Tokens().Replace(text, "***");
        text = JsonKeyValue().Replace(text, m => m.Groups[1].Value + "\"***\"");
        text = AuthHeader().Replace(text, m => m.Groups[1].Value + "***");
        text = BearerToken().Replace(text, "Bearer ***");
        text = KeyValue().Replace(text, m => m.Groups[1].Value + m.Groups[2].Value + "***");
        text = SpaceSeparated().Replace(text, m => m.Groups[1].Value + " ***");
        return LongBlob().Replace(text, MaskBlob);
    }
}

public interface ILogSink
{
    void Write(DateTimeOffset time, AppLogLevel level, string category, int eventId, string message);
}

/// <summary>One file per day under the log directory; files older than the retention period are removed.</summary>
public sealed class FileLogSink : ILogSink
{
    private readonly string _dir;
    private readonly int _retentionDays;
    private readonly long _maxFileBytes;
    private readonly Lock _gate = new();
    private DateOnly _lastCleanup;

    public const int MaxSegmentsPerDay = 10;

    public FileLogSink(string dir, int retentionDays = 14, int maxFileMegabytes = 10)
    {
        _dir = dir;
        _retentionDays = Math.Max(1, retentionDays);
        _maxFileBytes = Math.Max(1, maxFileMegabytes) * 1024L * 1024L;
    }

    public void Write(DateTimeOffset time, AppLogLevel level, string category, int eventId, string message)
    {
        try
        {
            lock (_gate)
            {
                Directory.CreateDirectory(_dir);
                string text = message.Replace("\r", "").Replace("\n", "\n    ");
                string line = $"{time.LocalDateTime:yyyy-MM-dd HH:mm:ss.fff} [{level.ToString().ToUpperInvariant(),-7}] {category} #{eventId.ToString(CultureInfo.InvariantCulture)} {text}{Environment.NewLine}";
                string? file = PickFile(time.LocalDateTime, Encoding.UTF8.GetByteCount(line));
                if (file is null) return;
                File.AppendAllText(file, line, Encoding.UTF8);
                DateOnly day = DateOnly.FromDateTime(time.LocalDateTime);
                if (_lastCleanup != day)
                {
                    _lastCleanup = day;
                    _ = Task.Run(Cleanup);
                }
            }
        }
        catch (Exception) { }
    }

    private string? PickFile(DateTime day, int lineBytes)
    {
        for (int segment = 1; segment <= MaxSegmentsPerDay; segment++)
        {
            string name = segment == 1 ? $"opsdesk-{day:yyyyMMdd}.log" : $"opsdesk-{day:yyyyMMdd}.{segment}.log";
            string path = Path.Combine(_dir, name);
            long length = File.Exists(path) ? new FileInfo(path).Length : 0;
            if (length == 0 || length + lineBytes <= _maxFileBytes) return path;
        }
        return null;
    }

    private void Cleanup()
    {
        try
        {
            DateTime cutoff = DateTime.Now.AddDays(-_retentionDays);
            foreach (string f in Directory.EnumerateFiles(_dir, "opsdesk-*.log"))
            {
                try { if (File.GetLastWriteTime(f) < cutoff) File.Delete(f); }
                catch (Exception) { }
            }
        }
        catch (Exception) { }
    }
}

/// <summary>Writes to the Windows Application log under the "OpsDesk" source. The source must be registered once with admin rights.</summary>
public sealed class WindowsEventLogSink : ILogSink
{
    public const string Source = "OpsDesk";
    private const int MaxChars = 30000;
    private static volatile bool _disabled;

    /// <summary>True once a write failed because the source is missing or access was denied; avoids retrying on every log call.</summary>
    public static bool IsDisabled => _disabled;

    /// <summary>Clears the circuit breaker, e.g. after the source was registered.</summary>
    public static void ResetCircuitBreaker() => _disabled = false;

    /// <summary>PowerShell that registers the source; run it elevated.</summary>
    public const string RegisterCommand = "if (-not [System.Diagnostics.EventLog]::SourceExists('OpsDesk')) { New-EventLog -LogName Application -Source OpsDesk }";

    public static bool IsRegistered()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try { return EventLog.SourceExists(Source); }
        catch (Exception) { return false; }
    }

    public void Write(DateTimeOffset time, AppLogLevel level, string category, int eventId, string message)
    {
        if (!OperatingSystem.IsWindows() || _disabled) return;
        try
        {
            string text = $"{category}\n\n{message}";
            if (text.Length > MaxChars) text = text[..MaxChars] + "…";
            EventLogEntryType type = level switch
            {
                AppLogLevel.Error => EventLogEntryType.Error,
                AppLogLevel.Warning => EventLogEntryType.Warning,
                _ => EventLogEntryType.Information
            };
            EventLog.WriteEntry(Source, text, type, eventId);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            _disabled = true;
        }
        catch (Exception) { }
    }
}

/// <summary>Application-wide logger. Safe to call from anywhere; never throws.</summary>
public static class AppLog
{
    private static readonly Lock Gate = new();
    private static ILogSink? _file;
    private static ILogSink? _eventLog;
    private static LogSettings _settings = new();

    public static LogSettings Settings => _settings;

    public static string DefaultDirectory { get; } = AppDataPaths.Combine("logs");

    private static string SettingsPath => AppDataPaths.Combine("logging.json");

    public static void Configure(ILogSink? file, ILogSink? eventLog, LogSettings? settings = null)
    {
        lock (Gate)
        {
            _file = file;
            _eventLog = eventLog;
            if (settings is not null) _settings = settings;
        }
    }

    public static void InitializeDefaults()
    {
        LogSettings s = LoadSettings();
        Configure(new FileLogSink(DefaultDirectory, s.RetentionDays, s.MaxFileMegabytes), new WindowsEventLogSink(), s);
    }

    public static LogSettings LoadSettings()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                LogSettings loaded = JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(SettingsPath), LogJsonContext.Default.LogSettings) ?? new LogSettings();
                if (loaded.RetentionDays == 14) loaded.RetentionDays = 30; // 14 was the old default, not a user choice
                return loaded;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new LogSettings();
    }

    public static void SaveSettings()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(SettingsPath, JsonSerializer.Serialize(_settings, LogJsonContext.Default.LogSettings));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException) { }
    }

    public static void Info(string category, int eventId, string message) => Write(AppLogLevel.Info, category, eventId, message);
    public static void Warn(string category, int eventId, string message) => Write(AppLogLevel.Warning, category, eventId, message);
    public static void Error(string category, int eventId, string message, Exception? ex = null) =>
        Write(AppLogLevel.Error, category, eventId, ex is null ? message : $"{message}\n{Describe(ex)}");

    // Auth-related exceptions only log type + message: their stacks/inner data can carry credential material.
    private static string Describe(Exception ex)
    {
        try
        {
            for (Exception? e = ex; e is not null; e = e.InnerException)
            {
                string n = e.GetType().Name;
                if (n.Contains("Auth", StringComparison.OrdinalIgnoreCase) || n.Contains("Pass", StringComparison.OrdinalIgnoreCase) || n.Contains("Credential", StringComparison.OrdinalIgnoreCase))
                    return $"{ex.GetType().FullName}: {LogRedactor.Redact(ex.Message)}";
            }
            return LogRedactor.Redact(ex.ToString());
        }
        catch (Exception) { return ex.GetType().FullName ?? "Exception"; }
    }

    public static void Write(AppLogLevel level, string category, int eventId, string message)
    {
        try
        {
            string safe = LogRedactor.Redact(message);
            DateTimeOffset now = DateTimeOffset.Now;
            ILogSink? file, ev;
            LogSettings s;
            lock (Gate) { file = _file; ev = _eventLog; s = _settings; }

            if (s.FileLogging) { try { file?.Write(now, level, category, eventId, safe); } catch (Exception) { } }
            if (ev is not null && ShouldReachEventLog(s.EventLog, level)) { try { ev.Write(now, level, category, eventId, safe); } catch (Exception) { } }
        }
        catch (Exception) { }
    }

    public static bool ShouldReachEventLog(EventLogMode mode, AppLogLevel level) => mode switch
    {
        EventLogMode.Off => false,
        EventLogMode.ErrorsOnly => level >= AppLogLevel.Error,
        EventLogMode.WarningsAndErrors => level >= AppLogLevel.Warning,
        _ => level >= AppLogLevel.Info
    };
}
