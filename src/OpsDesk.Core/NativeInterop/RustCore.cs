using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.NativeInterop;

internal static class RustCore
{
    private const string LibraryName = "opsdesk_core";

    /// <summary>
    /// Copies text for Rust, which reads up to the first NUL. An embedded NUL would silently cut the text short, so it becomes
    /// another control character: validation then rejects the value instead of accepting only its beginning.
    /// </summary>
    private static nint ToNative(string value) => Marshal.StringToCoTaskMemUTF8(value.Replace('\0', '\u0001'));

    private static nint AllocateUtf8(string? value)
        => ToNative(value ?? string.Empty);

    /// <summary>Keeps "not given" (null) apart from "given but empty".</summary>
    private static nint AllocateOptional(string? value) => value is null ? nint.Zero : ToNative(value);

    private static string ReadUtf8(nint value, string fallback)
    {
        if (value == nint.Zero)
            return fallback;
        return Marshal.PtrToStringUTF8(value) ?? fallback;
    }

    private static nint Utf8(string? value) => ToNative(value ?? string.Empty);

    private static bool TryParseNativeJsonArray<T>(
        nint native,
        Func<JsonElement, T> create,
        out IReadOnlyList<T> values)
    {
        values = [];
        if (native == nint.Zero)
            return false;

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                Marshal.PtrToStringUTF8(native) ?? "[]");
            if (document.RootElement.ValueKind != JsonValueKind.Array)
                return false;

            List<T> parsed = [];
            foreach (JsonElement item in document.RootElement.EnumerateArray())
                parsed.Add(create(item));

            values = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    [DllImport(LibraryName, EntryPoint = "opsdesk_shell_quote", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ShellQuoteNative(nint value);

    [DllImport(LibraryName, EntryPoint = "opsdesk_validate_token", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateTokenNative(nint value, out nint output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_validate_strict_identifier", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateStrictIdentifierNative(nint value, out nint output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_free_string", CallingConvention = CallingConvention.Cdecl)]
    private static extern void FreeStringNative(nint value);

    [DllImport(LibraryName, EntryPoint = "opsdesk_core_version", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint CoreVersionNative();

    [StructLayout(LayoutKind.Sequential)]
    public struct MemoryNative
    {
        public long Total;
        public long Used;
        public long Available;
        public long SwapTotal;
        public long SwapUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct NetworkNative
    {
        public ulong RxBytes;
        public ulong TxBytes;
        public int Found;
    }

    public sealed class MetricsNative
    {
        public string RemoteHostname { get; init; } = string.Empty;
        public string OsName { get; init; } = "Linux";
        public string KernelVersion { get; init; } = string.Empty;
        public string Architecture { get; init; } = string.Empty;
        public int CpuCores { get; init; }
        public double CpuUsagePercent { get; init; }
        public double LoadAverage1 { get; init; }
        public double LoadAverage5 { get; init; }
        public double LoadAverage15 { get; init; }
        public long MemoryTotalBytes { get; init; }
        public long MemoryUsedBytes { get; init; }
        public long MemoryAvailableBytes { get; init; }
        public long SwapTotalBytes { get; init; }
        public long SwapUsedBytes { get; init; }
        public double NetworkRxBytesPerSec { get; init; }
        public double NetworkTxBytesPerSec { get; init; }
        public double UptimeSeconds { get; init; }
        public bool IsStreaming { get; init; }
        public IReadOnlyList<DiskNative> Disks { get; init; } = [];
        public IReadOnlyList<RunningJobNative> RunningJobs { get; init; } = [];
    }
    public sealed class DiskNative
    {
        public string FileSystem { get; init; } = string.Empty;
        public string MountPoint { get; init; } = "/";
        public long TotalBytes { get; init; }
        public long UsedBytes { get; init; }
        public long AvailableBytes { get; init; }
    }
    public sealed class RunningJobNative
    {
        public string Unit { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public long ElapsedSeconds { get; init; }
    }

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_uptime", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseUptimeNative(nint input, out long output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_load", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseLoadNative(nint input, out double load1, out double load5, out double load15);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_cpu", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseCpuNative(nint cpu1, nint cpu2, out double output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_cores", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseCoresNative(nint input, out int output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_memory", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseMemoryNative(nint input, out MemoryNative output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_os_name", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseOsNameNative(nint input);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_disks", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseDisksNative(nint input);

    [DllImport(LibraryName, EntryPoint = "opsdesk_elevate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ElevateNative(nint command, int mode);

    [DllImport(LibraryName, EntryPoint = "opsdesk_normalize_dns_name", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NormalizeDnsNameNative(nint input, out nint output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_normalize_dns_type", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NormalizeDnsTypeNative(nint input, out nint output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_normalize_dns_ip", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NormalizeDnsIpNative(nint input, out nint output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_k8s_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint K8sCommandNative(nint operation, nint args);

    [DllImport(LibraryName, EntryPoint = "opsdesk_k8s_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint K8sParseNative(nint kind, nint input, nint options);

    [DllImport(LibraryName, EntryPoint = "opsdesk_k8s_trim_json", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint K8sTrimJsonNative(nint input);

    [DllImport(LibraryName, EntryPoint = "opsdesk_k8s_quantity_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern int K8sQuantityParseNative(nint input, out double output);

    [DllImport(LibraryName, EntryPoint = "opsdesk_k8s_format_quantity", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint K8sFormatQuantityNative(nint input, int bytesKind);


    [DllImport(LibraryName, EntryPoint = "opsdesk_database_discovery_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseDiscoveryCommandNative(int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_discovery_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseDiscoveryParseNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_dump_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseDumpCommandNative(nint kind,nint source,nint runtime,nint name,nint database,nint container,nint file,nint format,nint destination,int elevation);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_legacy_dump_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseLegacyDumpCommandNative(nint kind,nint database,nint destination,int elevation);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_dump_result", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseDumpResultNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_pairs", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParsePairsNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_snapshot", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseSnapshotNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_detected", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseDetectedNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_redis_info", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseRedisInfoNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_postgres", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParsePostgresNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_mariadb", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseMariaDbNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_redis", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseRedisNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_sqlite", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseSqliteNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_database_parse_mongo", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DatabaseParseMongoNative(nint input);

    [DllImport(LibraryName, EntryPoint = "opsdesk_needs_sudo_stdin", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NeedsSudoStdinNative(nint command, int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_is_sudo_auth_failure", CallingConvention = CallingConvention.Cdecl)]
    private static extern int IsSudoAuthFailureNative(int exitCode, nint stderr);
    [DllImport(LibraryName, EntryPoint = "opsdesk_wrap_staged", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint WrapStagedNative(nint script);
    [DllImport(LibraryName, EntryPoint = "opsdesk_is_staged", CallingConvention = CallingConvention.Cdecl)]
    private static extern int IsStagedNative(nint command);
    [DllImport(LibraryName, EntryPoint = "opsdesk_staged_body", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint StagedBodyNative(nint command);
    [DllImport(LibraryName, EntryPoint = "opsdesk_stage_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint StageCommandNative(int byteCount);
    [DllImport(LibraryName, EntryPoint = "opsdesk_build_staged_run_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint BuildStagedRunCommandNative(nint remotePath, int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_redact_text", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint RedactNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_ai_provider_catalog", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint AiProviderCatalogNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_ai_normalize_base_url", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint AiNormalizeBaseUrlNative(nint input, int preset);
    [DllImport(LibraryName, EntryPoint = "opsdesk_ai_is_configured", CallingConvention = CallingConvention.Cdecl)]
    private static extern int AiIsConfiguredNative(int preset, nint baseUrl, nint model, nint key, nint host, int savedHostCount);
    [DllImport(LibraryName, EntryPoint = "opsdesk_ai_detect_environment_api_key", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint AiDetectEnvironmentApiKeyNative(int preset, nint envJson);
    [DllImport(LibraryName, EntryPoint = "opsdesk_onboarding_catalog", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint OnboardingCatalogNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_onboarding_check", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint OnboardingCheckNative(nint topic);
    [DllImport(LibraryName, EntryPoint = "opsdesk_onboarding_status", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint OnboardingStatusNative(nint topic, nint explicitStatus, nint facts);
    [DllImport(LibraryName, EntryPoint = "opsdesk_nav_catalog", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NavCatalogNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_nav_description", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NavDescriptionNative(nint tag);
    [DllImport(LibraryName, EntryPoint = "opsdesk_nav_group_tag", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NavGroupTagNative(nint group);
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_catalog", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NotificationCatalogNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_clean_text", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NotificationCleanTextNative(nint input, int max);
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_tag", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NotificationTagNative(nint issue);
    [DllImport(LibraryName, EntryPoint = "opsdesk_snippet_variables", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint SnippetVariablesNative(nint template);
    [DllImport(LibraryName, EntryPoint = "opsdesk_snippet_destructive", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SnippetDestructiveNative(nint template);
    [DllImport(LibraryName, EntryPoint = "opsdesk_snippet_render", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SnippetRenderNative(nint template, nint host, nint values, int shellQuote, int requireAll, out nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_snippet_defaults", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint SnippetDefaultsNative();

    [DllImport(LibraryName, EntryPoint = "opsdesk_nonce_is_valid", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NonceIsValidNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_nonce_header", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NonceHeaderNative(nint name, nint nonce);
    [DllImport(LibraryName, EntryPoint = "opsdesk_nonce_apply", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NonceApplyNative(nint script, nint nonce);
    [DllImport(LibraryName, EntryPoint = "opsdesk_nonce_try_parse_header", CallingConvention = CallingConvention.Cdecl)]
    private static extern int NonceTryParseHeaderNative(nint line, nint nonce, out nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_running_jobs", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseRunningJobsNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_network", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ParseNetworkNative(nint input, out NetworkNative output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_is_virtual_interface", CallingConvention = CallingConvention.Cdecl)]
    private static extern int IsVirtualInterfaceNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_metrics", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseMetricsNative(nint raw, nint nonce);
    [DllImport(LibraryName, EntryPoint = "opsdesk_metrics_stream_create", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MetricsStreamCreateNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_metrics_stream_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void MetricsStreamFreeNative(nint session);
    [DllImport(LibraryName, EntryPoint = "opsdesk_metrics_stream_apply_init", CallingConvention = CallingConvention.Cdecl)]
    private static extern int MetricsStreamApplyInitNative(nint session, nint init, nint nonce);
    [DllImport(LibraryName, EntryPoint = "opsdesk_metrics_stream_parse_frame", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MetricsStreamParseFrameNative(nint session, nint frame, nint nonce, long ticks);

    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_backoff", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TunnelBackoffNative(int attempts);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_should_give_up", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TunnelShouldGiveUpNative(int attempts);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_is_valid_port", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TunnelIsValidPortNative(int port, int allowZero);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_is_valid_host", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TunnelIsValidHostNative(nint input, int wildcard);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_normalize_bind", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelNormalizeBindNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_is_loopback", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TunnelIsLoopbackNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_bind_warning", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelBindWarningNative(int direction, nint bind);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_validate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelValidateNative(nint name, nint host, int direction, nint bind, int localPort, nint remote, int remotePort, nint scheme, nint path);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_build_browser_url", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelBuildBrowserUrlNative(int direction, nint bind, int port, nint scheme, nint path);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_build_socks_url", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelBuildSocksUrlNative(int direction, nint bind, int port);
    [DllImport(LibraryName, EntryPoint = "opsdesk_tunnel_find_conflict", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TunnelFindConflictNative(nint candidate, nint others);

    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_create", CallingConvention = CallingConvention.Cdecl)]
    private static extern TerminalHandle TerminalCreateNative(int cols, int rows);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void TerminalFreeNative(nint handle);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_feed", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalFeedNative(TerminalHandle handle, nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_resize", CallingConvention = CallingConvention.Cdecl)]
    private static extern void TerminalResizeNative(TerminalHandle handle, int cols, int rows);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_clear", CallingConvention = CallingConvention.Cdecl)]
    private static extern void TerminalClearNative(TerminalHandle handle);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_render_visible", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalRenderVisibleNative(TerminalHandle handle);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_render_all", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalRenderAllNative(TerminalHandle handle);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_spans", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalSpansNative(TerminalHandle handle, int show);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_search", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalSearchNative(TerminalHandle handle, nint query);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_lines", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalLinesNative(TerminalHandle handle, nint query, int max);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_bool", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TerminalBoolNative(TerminalHandle handle, int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_encode_key", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalEncodeKeyNative(int key, int application);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_encode_control", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalEncodeControlNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_encode_paste", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalEncodePasteNative(nint input, int bracketed);
    [DllImport(LibraryName, EntryPoint = "opsdesk_terminal_extract_urls", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint TerminalExtractUrlsNative(nint input, int max);

    [DllImport(LibraryName, EntryPoint = "opsdesk_package_manager_detect", CallingConvention = CallingConvention.Cdecl)]
    private static extern int PackageManagerDetectNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_package_manager_update_index", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint PackageManagerUpdateIndexNative(int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_package_manager_install", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint PackageManagerInstallNative(int mode, nint packages);
    [DllImport(LibraryName, EntryPoint = "opsdesk_package_manager_install_any", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint PackageManagerInstallAnyNative(nint packages);
    [DllImport(LibraryName, EntryPoint = "opsdesk_validate_browser_uri", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateBrowserUriNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_validate_directory_path", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateDirectoryPathNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_security_facts", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseSecurityFactsNative(nint output, nint nonce);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_crowdsec_decisions", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseCrowdSecDecisionsNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_crowdsec_bouncers", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseCrowdSecBouncersNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_crowdsec_capi_local", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseCrowdSecCapiLocalNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_validate_ip_or_cidr", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ValidateIpOrCidrNative(nint input, out nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_allowlist_entries", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAllowlistEntriesNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_insert_allowlist_entry", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint InsertAllowlistEntryNative(nint text, nint value);
    [DllImport(LibraryName, EntryPoint = "opsdesk_remove_allowlist_entry", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint RemoveAllowlistEntryNative(nint text, nint value);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_sshd", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseSshdNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_summarize_security", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint SummarizeSecurityNative(nint input);

    public static string DatabaseDiscoveryCommand(int mode) => ReadNative(DatabaseDiscoveryCommandNative(mode));
    public static bool TryParseDatabaseDiscovery(string? output,out string json){nint input=AllocateUtf8(output);try{nint native=DatabaseDiscoveryParseNative(input);if(native==nint.Zero){json="[]";return false;}try{json=Marshal.PtrToStringUTF8(native)??"[]";return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    public static string? BuildDatabaseDump(string kind,string source,string runtime,string name,string? database,string? container,string? file,string format,string destination,int elevation){nint a=Utf8(kind),b=Utf8(source),c=Utf8(runtime),d=Utf8(name),e=Utf8(database),f=Utf8(container),g=Utf8(file),h=Utf8(format),i=Utf8(destination);try{nint native=DatabaseDumpCommandNative(a,b,c,d,e,f,g,h,i,elevation);if(native==nint.Zero)return null;try{return Marshal.PtrToStringUTF8(native);}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(i);Marshal.FreeCoTaskMem(h);Marshal.FreeCoTaskMem(g);Marshal.FreeCoTaskMem(f);Marshal.FreeCoTaskMem(e);Marshal.FreeCoTaskMem(d);Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(b);Marshal.FreeCoTaskMem(a);}}
    public static string? BuildLegacyDatabaseDump(string kind,string database,string destination,int elevation){nint a=Utf8(kind),b=Utf8(database),c=Utf8(destination);try{nint native=DatabaseLegacyDumpCommandNative(a,b,c,elevation);if(native==nint.Zero)return null;try{return Marshal.PtrToStringUTF8(native);}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(b);Marshal.FreeCoTaskMem(a);}}
    public static bool TryParseDatabaseDumpResult(string? output,out string json){nint input=AllocateUtf8(output);try{nint native=DatabaseParseDumpResultNative(input);if(native==nint.Zero){json="{}";return false;}try{json=Marshal.PtrToStringUTF8(native)??"{}";return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    public static bool TryParseDatabasePairs(string? payload,out IReadOnlyDictionary<string,string> pairs){nint input=AllocateUtf8(payload);try{nint native=DatabaseParsePairsNative(input);if(native==nint.Zero){pairs=new Dictionary<string,string>(StringComparer.Ordinal);return false;}try{var parsed=JsonSerializer.Deserialize<Dictionary<string,string>>(Marshal.PtrToStringUTF8(native)??"{}");pairs=parsed is null?new Dictionary<string,string>(StringComparer.Ordinal):new Dictionary<string,string>(parsed,StringComparer.OrdinalIgnoreCase);return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    public static bool TryParseDatabaseSnapshot(string? output,out string json){nint input=AllocateUtf8(output);try{nint native=DatabaseParseSnapshotNative(input);if(native==nint.Zero){json="{\"databases\":[]}";return false;}try{json=Marshal.PtrToStringUTF8(native)??"{\"databases\":[]}";return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    public static bool TryParseDatabaseDetected(string? output,out string json){nint input=AllocateUtf8(output);try{nint native=DatabaseParseDetectedNative(input);if(native==nint.Zero){json="[]";return false;}try{json=Marshal.PtrToStringUTF8(native)??"[]";return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    public static bool TryParseDatabaseRedisInfo(string? output,out IReadOnlyDictionary<string,string> pairs){nint input=AllocateUtf8(output);try{nint native=DatabaseParseRedisInfoNative(input);if(native==nint.Zero){pairs=new Dictionary<string,string>(StringComparer.Ordinal);return false;}try{var parsed=JsonSerializer.Deserialize<Dictionary<string,string>>(Marshal.PtrToStringUTF8(native)??"{}");pairs=parsed is null?new Dictionary<string,string>(StringComparer.Ordinal):new Dictionary<string,string>(parsed,StringComparer.OrdinalIgnoreCase);return true;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}}
    private delegate nint DatabaseProbeParser(nint input);
    public static bool TryParsePostgresProbe(string? output,DatabaseTarget target,out DatabaseProbeResult result)=>TryParseDatabaseProbe(output,target,DatabaseParsePostgresNative,out result);
    public static bool TryParseMariaDbProbe(string? output,DatabaseTarget target,out DatabaseProbeResult result)=>TryParseDatabaseProbe(output,target,DatabaseParseMariaDbNative,out result);
    public static bool TryParseRedisProbe(string? output,DatabaseTarget target,out DatabaseProbeResult result)=>TryParseDatabaseProbe(output,target,DatabaseParseRedisNative,out result);
    public static bool TryParseSqliteProbe(string? output,DatabaseTarget target,out DatabaseProbeResult result)=>TryParseDatabaseProbe(output,target,DatabaseParseSqliteNative,out result);
    public static bool TryParseMongoProbe(string? output,DatabaseTarget target,out DatabaseProbeResult result)=>TryParseDatabaseProbe(output,target,DatabaseParseMongoNative,out result);

    private static bool TryParseDatabaseProbe(string? output,DatabaseTarget target,DatabaseProbeParser parser,out DatabaseProbeResult result)
    {
        nint input=AllocateUtf8(output);
        try{nint native=parser(input);if(native==nint.Zero){result=new DatabaseProbeResult(target,DatabaseProbeStatus.Unknown,DateTimeOffset.UtcNow,"","native-parser-unavailable");return false;}try{using JsonDocument document=JsonDocument.Parse(Marshal.PtrToStringUTF8(native)??"{}");result=MapDatabaseProbe(document.RootElement,target);return true;}catch(JsonException){result=new DatabaseProbeResult(target,DatabaseProbeStatus.Unknown,DateTimeOffset.UtcNow,"","native-parser-malformed-output");return false;}finally{FreeStringNative(native);}}finally{Marshal.FreeCoTaskMem(input);}
    }
    private static DatabaseProbeResult MapDatabaseProbe(JsonElement root,DatabaseTarget target)
    {
        DateTimeOffset now=DateTimeOffset.UtcNow;
        DatabaseProbeStatus status=JsonDatabaseStatus(JsonString(root,"status"));
        string version=JsonString(root,"version");string? error=JsonNullable(root,"error");double? uptimeSeconds=JsonDouble(root,"uptime");TimeSpan? uptime=uptimeSeconds is double s&&s>=0&&s<=TimeSpan.MaxValue.TotalSeconds?TimeSpan.FromSeconds(s):null;
        int? connected=JsonInt(root,"connected"),active=JsonInt(root,"active"),maximum=JsonInt(root,"maximum"),available=JsonInt(root,"available");
        long? databaseBytes=JsonLong(root,"database_bytes"),tableBytes=JsonLong(root,"table_bytes"),indexBytes=JsonLong(root,"index_bytes"),freeBytes=JsonLong(root,"free_bytes"),storageBytes=JsonLong(root,"storage_bytes");
        var items=new List<DatabaseStorageItem>();if(root.TryGetProperty("items",out JsonElement itemsElement)&&itemsElement.ValueKind==JsonValueKind.Array){foreach(JsonElement item in itemsElement.EnumerateArray()){string name=JsonString(item,"name");long? bytes=JsonLong(item,"bytes");if(name.Length>0&&bytes.HasValue)items.Add(new DatabaseStorageItem(name,bytes.Value,JsonLong(item,"index_bytes"),JsonLong(item,"dead_tuples")));}}
        var queries=new List<QueryActivityItem>();if(root.TryGetProperty("queries",out JsonElement queryElement)&&queryElement.ValueKind==JsonValueKind.Array){foreach(JsonElement query in queryElement.EnumerateArray()){string id=JsonString(query,"id");if(id.Length==0)continue;var blockers=new List<string>();if(query.TryGetProperty("blockers",out JsonElement b)&&b.ValueKind==JsonValueKind.Array){foreach(JsonElement x in b.EnumerateArray()){if(x.ValueKind==JsonValueKind.String)blockers.Add(x.GetString()??"");else if(x.ValueKind==JsonValueKind.Number)blockers.Add(x.ToString());}}queries.Add(new QueryActivityItem(id,JsonNullable(query,"user"),JsonString(query,"state") is {Length:>0} queryState?queryState:"unknown",JsonDouble(query,"age"),JsonNullable(query,"wait"),blockers.ToArray()));}}
        var rep=new ReplicationMetrics(JsonString(root,"replication_role") is {Length:>0} role?role:"unknown",JsonString(root,"replication_state") is {Length:>0} replicationState?replicationState:"unknown",JsonLong(root,"lag_bytes"),JsonDouble(root,"lag_seconds"),JsonNullable(root,"replication_source"),JsonNullable(root,"replication_last_error"));
        RedisMemoryMetrics? redis=null;if(root.TryGetProperty("redis_used",out _))redis=new RedisMemoryMetrics(JsonLong(root,"redis_used"),JsonLong(root,"redis_rss"),JsonLong(root,"redis_peak"),JsonLong(root,"redis_limit"),JsonString(root,"redis_policy"),JsonDouble(root,"redis_fragmentation"),JsonLong(root,"redis_evicted"),JsonBool(root,"redis_persistence"));
        var maintenance=new MaintenanceMetrics(JsonLong(root,"maintenance_dead"),JsonDouble(root,"maintenance_ratio"),UnixDatabaseDate(JsonLong(root,"maintenance_vacuum"),now),UnixDatabaseDate(JsonLong(root,"maintenance_analyze"),now),JsonDouble(root,"free_ratio"),JsonString(root,"maintenance_notes"));
        var storage=new StorageMetrics(databaseBytes??storageBytes,tableBytes,indexBytes,freeBytes,items.ToArray());
        return new DatabaseProbeResult(target,status,now,version,error){Uptime=uptime,Connections=new ConnectionMetrics(connected,active,maximum,available),Replication=rep,Cache=new CacheMetrics(JsonLong(root,"cache_hits"),JsonLong(root,"cache_misses"),JsonDouble(root,"cache_ratio"),JsonString(root,"cache_source")),Storage=storage,Maintenance=maintenance,LongQueries=queries.ToArray(),Redis=redis};
    }
    private static DatabaseProbeStatus JsonDatabaseStatus(string value)=>value.Trim().ToLowerInvariant() switch{"healthy"=>DatabaseProbeStatus.Healthy,"degraded"=>DatabaseProbeStatus.Degraded,"unreachable"=>DatabaseProbeStatus.Unreachable,"permission" or "permission-denied" or "permission_denied"=>DatabaseProbeStatus.PermissionDenied,"unsupported"=>DatabaseProbeStatus.Unsupported,_=>DatabaseProbeStatus.Unknown};
    private static int? JsonInt(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.Number&&v.TryGetInt32(out int x)&&x>=0?x:null;
    private static long? JsonLong(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.Number&&v.TryGetInt64(out long x)&&x>=0?x:null;
    private static double? JsonDouble(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.Number&&v.TryGetDouble(out double x)&&double.IsFinite(x)&&x>=0?x:null;
    private static string JsonString(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.String?v.GetString()??"":""; 
    private static string? JsonNullable(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.String?v.GetString():null;
    private static bool JsonBool(JsonElement e,string n)=>e.TryGetProperty(n,out JsonElement v)&&v.ValueKind==JsonValueKind.True;
    private static DateTimeOffset? UnixDatabaseDate(long? age,DateTimeOffset now){if(!age.HasValue||age.Value<0)return null;long unix=now.ToUnixTimeSeconds()-age.Value;return unix>=0&&unix<=253402300799?DateTimeOffset.FromUnixTimeSeconds(unix):null;}

    public static string ShellQuote(string value)
    {
        nint input = ToNative(value);
        try
        {
            nint native = ShellQuoteNative(input);
            if (native == nint.Zero)
                throw new InvalidOperationException("Rust Core could not quote the value.");

            try
            {
                return Marshal.PtrToStringUTF8(native)
                    ?? throw new InvalidOperationException("Rust Core returned an invalid UTF-8 string.");
            }
            finally
            {
                FreeStringNative(native);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static bool TryValidateToken(string value, out string trimmed, out int status)
    {
        nint input = ToNative(value);
        try
        {
            status = ValidateTokenNative(input, out nint native);
            try
            {
                trimmed = native == nint.Zero
                    ? string.Empty
                    : Marshal.PtrToStringUTF8(native) ?? string.Empty;
            }
            finally
            {
                if (native != nint.Zero)
                    FreeStringNative(native);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
        return status == 0;
    }

    public static bool TryValidateStrictIdentifier(string value, out string trimmed, out int status)
    {
        nint input = ToNative(value);
        try
        {
            status = ValidateStrictIdentifierNative(input, out nint native);
            try
            {
                trimmed = native == nint.Zero
                    ? string.Empty
                    : Marshal.PtrToStringUTF8(native) ?? string.Empty;
            }
            finally
            {
                if (native != nint.Zero)
                    FreeStringNative(native);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
        return status == 0;
    }

    public static bool TryParseUptime(string value, out long seconds)
    {
        nint input = ToNative(value);
        try
        {
            int status = ParseUptimeNative(input, out seconds);
            return status == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static bool TryParseLoad(string value, out double load1, out double load5, out double load15)
    {
        nint input = ToNative(value);
        try
        {
            int status = ParseLoadNative(input, out load1, out load5, out load15);
            return status == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static bool TryParseCpu(string cpu1, string cpu2, out double cpuPercent)
    {
        nint first = ToNative(cpu1);
        nint second = ToNative(cpu2);
        try
        {
            int status = ParseCpuNative(first, second, out cpuPercent);
            return status == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(second);
            Marshal.FreeCoTaskMem(first);
        }
    }

    public static bool TryParseCores(string value, out int cores)
    {
        nint input = ToNative(value);
        try
        {
            int status = ParseCoresNative(input, out cores);
            return status == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static bool TryParseMemory(IEnumerable<string> lines, out MemoryNative memory)
    {
        nint input = ToNative(string.Join('\n', lines));
        try
        {
            int status = ParseMemoryNative(input, out memory);
            return status == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static string ParseOsName(IEnumerable<string> lines)
    {
        nint input = ToNative(string.Join('\n', lines));
        try
        {
            nint native = ParseOsNameNative(input);
            if (native == nint.Zero)
                return "Linux";
            try
            {
                return Marshal.PtrToStringUTF8(native) ?? "Linux";
            }
            finally
            {
                FreeStringNative(native);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }

    public static bool TryParseDisks(IEnumerable<string> lines, out IReadOnlyList<DiskMetric> disks)
    {
        nint input = AllocateUtf8(string.Join('\n', lines));
        try
        {
            nint native = ParseDisksNative(input);
            try
            {
                return TryParseNativeJsonArray(native, item => new DiskMetric
                {
                    FileSystem = item.TryGetProperty("file_system", out JsonElement fileSystem)
                        ? fileSystem.GetString() ?? string.Empty
                        : string.Empty,
                    MountPoint = item.TryGetProperty("mount_point", out JsonElement mountPoint)
                        ? mountPoint.GetString() ?? "/"
                        : "/",
                    TotalBytes = item.TryGetProperty("total_bytes", out JsonElement total) ? total.GetInt64() : 0,
                    UsedBytes = item.TryGetProperty("used_bytes", out JsonElement used) ? used.GetInt64() : 0,
                    AvailableBytes = item.TryGetProperty("available_bytes", out JsonElement available) ? available.GetInt64() : 0
                }, out disks);
            }
            finally
            {
                FreeStringNative(native);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(input);
        }
    }


    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_depth_overview", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerDepthOverviewNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_stats_only", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerStatsOnlyNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_image_update_check", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerImageUpdateCheckNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_prune", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerPruneNative(int kind);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_prune_description", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerPruneDescriptionNative(int kind);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_pull_image", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerPullImageNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_volume_inspect", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerVolumeInspectNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_parse_overview", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerParseOverviewNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_parse_updates", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerParseUpdatesNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_flags", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeFlagsNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_up", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeUpNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_down", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeDownNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_pull", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposePullNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_pull_recreate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposePullRecreateNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_restart", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeRestartNative(nint stack, nint config, nint service);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_logs", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeLogsNative(nint stack, nint config, nint service, int tail);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_services", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeServicesNative(nint stack, nint config);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_config_check", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeConfigCheckNative(nint staged, nint project);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_container_inspect", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerContainerInspectNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_container_env", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerContainerEnvNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_mask_env", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeMaskEnvNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_exceeds_limit", CallingConvention = CallingConvention.Cdecl)]
    private static extern int DockerComposeExceedsLimitNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_install_private", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeInstallPrivateNative(nint staged, nint dest);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_compose_rollback", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerComposeRollbackNative(nint compose, nint env);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_forensics_inspect", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerForensicsInspectNative(nint container, nint json);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_forensics_env_masked", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerForensicsEnvMaskedNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_forensics_services", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerForensicsServicesNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_crash_summary", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerCrashSummaryNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_render", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletRenderNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_problem", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletProblemNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_validate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletValidateNative(nint staged, nint name, int rootless);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_install", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletInstallNative(nint staged, nint spec, int start);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_action", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletActionNative(nint unit, nint verb, int rootless);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_quadlet_logs", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerQuadletLogsNative(nint unit, int rootless);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_topology_scan", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerTopologyScanNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_volume_browse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerVolumeBrowseNative(nint name);
    [DllImport(LibraryName, EntryPoint = "opsdesk_docker_volume_export", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint DockerVolumeExportNative(nint name, nint dest);

    [DllImport(LibraryName, EntryPoint = "opsdesk_container_parse_bytes", CallingConvention = CallingConvention.Cdecl)]
    private static extern long ContainerParseBytesNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_format_bytes", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerFormatBytesNative(double value);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_format_percent", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerFormatPercentNative(double value);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_image_tag", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerImageTagNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_strip_sha", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerStripShaNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_short_id", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerShortIdNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_clean", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerCleanNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_middle_truncate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerMiddleTruncateNative(nint input, int max);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_parse_inspect", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerParseInspectNative(nint input, nint pods);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_parse_inventory", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerParseInventoryNative(nint output, nint stdErr);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_inventory_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerInventoryScriptNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_disk_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerDiskScriptNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_parse_disk", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerParseDiskNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_count_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerCountParseNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_count_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerCountScriptNative(int mode);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_state", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerStateNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_health", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerHealthNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_volume_remove", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerVolumeRemoveNative(nint engine, nint names);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_cleanup_freed", CallingConvention = CallingConvention.Cdecl)]
    private static extern long ContainerCleanupFreedNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_cleanup_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerCleanupScriptNative(nint selected, int runtime, nint volumes);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_stack_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerStackScriptNative(nint stacks, int stop);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_stack_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerStackParseNative(nint output, nint planned);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_stack_rollback", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerStackRollbackNative(nint dir, nint old);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_update_script", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerUpdateScriptNative(nint images);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_update_remote_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerUpdateRemoteParseNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_container_update_compare", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ContainerUpdateCompareNative(nint remote, nint local);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_dns_host_probe", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseDnsHostProbeNative(nint output, nint name, nint recordType);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_dns_provider_json", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseDnsProviderJsonNative(nint provider, nint kind, nint body, nint zoneName);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_doh_response", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseDohResponseNative(nint name, nint type, nint body);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_dns_error", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseDnsErrorNative(nint body);

    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_inventory", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeInventoryNative(nint output, int pollSucceeded);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_timers", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeTimersNative(nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_certbot", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeCertbotNative(nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_acmesh", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeAcmeShNative(nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_cron", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeCronNative(nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_services", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeServicesNative(nint output);
    [DllImport(LibraryName, EntryPoint = "opsdesk_parse_acme_dry_run", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ParseAcmeDryRunNative(nint tool, nint output, int exitCode);

    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_apply", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MonitorApplyNative(int status, int failures, long down, long last, long result, int success, int retries);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_is_due", CallingConvention = CallingConvention.Cdecl)]
    private static extern int MonitorIsDueNative(int enabled, int interval, long last, long now);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_uptime_percent", CallingConvention = CallingConvention.Cdecl)]
    private static extern double MonitorUptimePercentNative(nint input, long since);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_average_latency", CallingConvention = CallingConvention.Cdecl)]
    private static extern int MonitorAverageLatencyNative(nint input, long since);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_percentile", CallingConvention = CallingConvention.Cdecl)]
    private static extern long MonitorPercentileNative(nint input, double percentile);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_is_slow", CallingConvention = CallingConvention.Cdecl)]
    private static extern int MonitorIsSlowNative(nint input, long threshold, long from);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_downsample", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MonitorDownsampleNative(nint input, long slow, nint gaps);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_uptime", CallingConvention = CallingConvention.Cdecl)]
    private static extern double MonitorUptimeNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_error_budget", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MonitorErrorBudgetNative(nint input);
    [DllImport(LibraryName, EntryPoint = "opsdesk_monitor_filter_retained", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint MonitorFilterRetainedNative(nint input, long cutoff);
    [DllImport(LibraryName, EntryPoint = "opsdesk_retention_clamp", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RetentionClampNative(int days);
    [DllImport(LibraryName, EntryPoint = "opsdesk_incident_tracker_new", CallingConvention = CallingConvention.Cdecl)]
    private static extern IncidentTrackerHandle IncidentTrackerNewNative(nint open);
    [DllImport(LibraryName, EntryPoint = "opsdesk_incident_tracker_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void IncidentTrackerFreeNative(nint tracker);
    [DllImport(LibraryName, EntryPoint = "opsdesk_incident_tracker_apply", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint IncidentTrackerApplyNative(IncidentTrackerHandle tracker, nint monitor, int vantage, int success, int skipped, int maintenance, int latency, nint message, long time);
    [DllImport(LibraryName, EntryPoint = "opsdesk_hostside_command", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint HostSideCommandNative(int kind, nint target, int port, int timeout, int follow, int head);
    [DllImport(LibraryName, EntryPoint = "opsdesk_hostside_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint HostSideParseNative(int kind, int expected, nint dnsExpected, nint stdout, int sshFailed, long time);

    private static string ReadNative(nint native)
    {
        if (native == nint.Zero) return string.Empty;
        try { return Marshal.PtrToStringUTF8(native) ?? string.Empty; }
        finally { FreeStringNative(native); }
    }
    private static string? ReadNativeOptional(nint native) =>
        native == nint.Zero ? null : ReadNative(native);

    public static string DockerDepthOverview => ReadNative(DockerDepthOverviewNative());
    public static string DockerStatsOnly => ReadNative(DockerStatsOnlyNative());
    public static string DockerImageUpdateCheck => ReadNative(DockerImageUpdateCheckNative());
    public static string DockerPrune(int kind) => ReadNative(DockerPruneNative(kind));
    public static string DockerPruneDescription(int kind) => ReadNative(DockerPruneDescriptionNative(kind));
    public static string? DockerPullImage(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(DockerPullImageNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerVolumeInspect(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(DockerVolumeInspectNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string DockerParseOverview(string value) { nint i=AllocateUtf8(value);try{return ReadNative(DockerParseOverviewNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string DockerParseUpdates(string value) { nint i=AllocateUtf8(value);try{return ReadNative(DockerParseUpdatesNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerComposeFlags(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposeFlagsNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeUp(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposeUpNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeDown(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposeDownNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposePull(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposePullNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposePullRecreate(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposePullRecreateNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeRestart(string stack,string config,string? service) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config),v=AllocateOptional(service);try{return ReadNativeOptional(DockerComposeRestartNative(s,c,v));}finally{Marshal.FreeCoTaskMem(v);Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeLogs(string stack,string config,string? service,int tail) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config),v=AllocateOptional(service);try{return ReadNativeOptional(DockerComposeLogsNative(s,c,v,tail));}finally{Marshal.FreeCoTaskMem(v);Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeServices(string stack,string config) { nint s=AllocateUtf8(stack),c=AllocateUtf8(config);try{return ReadNativeOptional(DockerComposeServicesNative(s,c));}finally{Marshal.FreeCoTaskMem(c);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeConfigCheck(string staged,string? project) { nint s=AllocateUtf8(staged),p=AllocateUtf8(project);try{return ReadNativeOptional(DockerComposeConfigCheckNative(s,p));}finally{Marshal.FreeCoTaskMem(p);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerContainerInspect(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(DockerContainerInspectNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerContainerEnv(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(DockerContainerEnvNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string DockerComposeMaskEnv(string? value) { nint i=AllocateUtf8(value);try{return ReadNative(DockerComposeMaskEnvNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static bool DockerComposeExceedsLimit(string value) { nint i=AllocateUtf8(value);try{return DockerComposeExceedsLimitNative(i)!=0;}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerComposeInstallPrivate(string staged,string dest) { nint s=AllocateUtf8(staged),d=AllocateUtf8(dest);try{return ReadNativeOptional(DockerComposeInstallPrivateNative(s,d));}finally{Marshal.FreeCoTaskMem(d);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerComposeRollback(string compose,string env) { nint c=AllocateUtf8(compose),e=AllocateUtf8(env);try{return ReadNativeOptional(DockerComposeRollbackNative(c,e));}finally{Marshal.FreeCoTaskMem(e);Marshal.FreeCoTaskMem(c);} }
    public static string? DockerForensicsInspect(string container,string json) { nint c=AllocateUtf8(container),j=AllocateUtf8(json);try{return ReadNativeOptional(DockerForensicsInspectNative(c,j));}finally{Marshal.FreeCoTaskMem(j);Marshal.FreeCoTaskMem(c);} }
    public static string DockerForensicsEnvMasked(string output) { nint i=AllocateUtf8(output);try{return ReadNative(DockerForensicsEnvMaskedNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string DockerForensicsServices(string output) { nint i=AllocateUtf8(output);try{return ReadNative(DockerForensicsServicesNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerCrashSummary(string report) { nint i=AllocateUtf8(report);try{return ReadNativeOptional(DockerCrashSummaryNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    /// <summary>Why a unit cannot be written, or null when it is fine.</summary>
    public static string? DockerQuadletProblem(string spec) { nint i=AllocateUtf8(spec);try{return ReadNativeOptional(DockerQuadletProblemNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerQuadletRender(string spec) { nint i=AllocateUtf8(spec);try{return ReadNativeOptional(DockerQuadletRenderNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerQuadletValidate(string staged,string name,bool rootless) { nint s=AllocateUtf8(staged),n=AllocateUtf8(name);try{return ReadNativeOptional(DockerQuadletValidateNative(s,n,rootless?1:0));}finally{Marshal.FreeCoTaskMem(n);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerQuadletInstall(string staged,string spec,bool start) { nint s=AllocateUtf8(staged),v=AllocateUtf8(spec);try{return ReadNativeOptional(DockerQuadletInstallNative(s,v,start?1:0));}finally{Marshal.FreeCoTaskMem(v);Marshal.FreeCoTaskMem(s);} }
    public static string? DockerQuadletAction(string unit,string verb,bool rootless) { nint u=AllocateUtf8(unit),v=AllocateUtf8(verb);try{return ReadNativeOptional(DockerQuadletActionNative(u,v,rootless?1:0));}finally{Marshal.FreeCoTaskMem(v);Marshal.FreeCoTaskMem(u);} }
    public static string? DockerQuadletLogs(string unit,bool rootless) { nint u=AllocateUtf8(unit);try{return ReadNativeOptional(DockerQuadletLogsNative(u,rootless?1:0));}finally{Marshal.FreeCoTaskMem(u);} }
    public static string DockerTopologyScan => ReadNative(DockerTopologyScanNative());
    public static string? DockerVolumeBrowse(string name) { nint i=AllocateUtf8(name);try{return ReadNativeOptional(DockerVolumeBrowseNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? DockerVolumeExport(string name,string dest) { nint n=AllocateUtf8(name),d=AllocateUtf8(dest);try{return ReadNativeOptional(DockerVolumeExportNative(n,d));}finally{Marshal.FreeCoTaskMem(d);Marshal.FreeCoTaskMem(n);} }

    public static long ContainerParseBytes(string? value) { nint i=AllocateUtf8(value);try{return ContainerParseBytesNative(i);}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerFormatBytes(double value) => ReadNative(ContainerFormatBytesNative(value));
    public static string ContainerFormatPercent(double value) => ReadNative(ContainerFormatPercentNative(value));
    public static string ContainerImageTag(string value) { nint i=AllocateUtf8(value);try{return ReadNative(ContainerImageTagNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerStripSha(string value) { nint i=AllocateUtf8(value);try{return ReadNative(ContainerStripShaNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerShortId(string value) { nint i=AllocateUtf8(value);try{return ReadNative(ContainerShortIdNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerClean(string? value) { nint i=AllocateUtf8(value);try{return ReadNative(ContainerCleanNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerMiddleTruncate(string value,int max) { nint i=AllocateUtf8(value);try{return ReadNative(ContainerMiddleTruncateNative(i,max));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerParseInspect(string json,string? pods) { nint j=AllocateUtf8(json),p=AllocateUtf8(pods);try{return ReadNative(ContainerParseInspectNative(j,p));}finally{Marshal.FreeCoTaskMem(p);Marshal.FreeCoTaskMem(j);} }
    public static string ContainerParseInventory(string output,string? stdErr) { nint o=AllocateUtf8(output),e=AllocateUtf8(stdErr);try{return ReadNative(ContainerParseInventoryNative(o,e));}finally{Marshal.FreeCoTaskMem(e);Marshal.FreeCoTaskMem(o);} }
    public static string ContainerInventoryScript => ReadNative(ContainerInventoryScriptNative());
    public static string ContainerDiskScript => ReadNative(ContainerDiskScriptNative());
    public static string ContainerParseDisk(string output) { nint i=AllocateUtf8(output);try{return ReadNative(ContainerParseDiskNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ContainerCountParse(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ContainerCountParseNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerCountScript(int mode) => ReadNative(ContainerCountScriptNative(mode));
    public static string? ContainerState(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(ContainerStateNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ContainerHealth(string value) { nint i=AllocateUtf8(value);try{return ReadNativeOptional(ContainerHealthNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ContainerVolumeRemove(string engine,string names) { nint e=AllocateUtf8(engine),n=AllocateUtf8(names);try{return ReadNativeOptional(ContainerVolumeRemoveNative(e,n));}finally{Marshal.FreeCoTaskMem(n);Marshal.FreeCoTaskMem(e);} }
    public static long ContainerCleanupFreed(string output) { nint i=AllocateUtf8(output);try{return ContainerCleanupFreedNative(i);}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ContainerCleanupScript(string selected,int runtime,string volumes) { nint s=AllocateUtf8(selected),v=AllocateUtf8(volumes);try{return ReadNativeOptional(ContainerCleanupScriptNative(s,runtime,v));}finally{Marshal.FreeCoTaskMem(v);Marshal.FreeCoTaskMem(s);} }
    public static string? ContainerStackScript(string stacks,int stop) { nint i=AllocateUtf8(stacks);try{return ReadNativeOptional(ContainerStackScriptNative(i,stop));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerStackParse(string output,string planned) { nint o=AllocateUtf8(output),p=AllocateUtf8(planned);try{return ReadNative(ContainerStackParseNative(o,p));}finally{Marshal.FreeCoTaskMem(p);Marshal.FreeCoTaskMem(o);} }
    public static string? ContainerStackRollback(string dir,string old) { nint d=AllocateUtf8(dir),o=AllocateUtf8(old);try{return ReadNativeOptional(ContainerStackRollbackNative(d,o));}finally{Marshal.FreeCoTaskMem(o);Marshal.FreeCoTaskMem(d);} }
    public static string? ContainerUpdateScript(string images) { nint i=AllocateUtf8(images);try{return ReadNativeOptional(ContainerUpdateScriptNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerUpdateRemoteParse(string output) { nint i=AllocateUtf8(output);try{return ReadNative(ContainerUpdateRemoteParseNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string ContainerUpdateCompare(string? remote,string local) { nint r=AllocateUtf8(remote),l=AllocateUtf8(local);try{return ReadNative(ContainerUpdateCompareNative(r,l));}finally{Marshal.FreeCoTaskMem(l);Marshal.FreeCoTaskMem(r);} }

    public static string? ParseDnsHostProbe(string output, string name, string recordType)
    {
        nint o=AllocateUtf8(output),n=AllocateUtf8(name),t=AllocateUtf8(recordType);
        try { nint native=ParseDnsHostProbeNative(o,n,t); return native==nint.Zero?null:ReadNative(native); }
        finally { Marshal.FreeCoTaskMem(t);Marshal.FreeCoTaskMem(n);Marshal.FreeCoTaskMem(o); }
    }
    /// <summary>Zones or records as a JSON array; null when the body is not what this provider returns.</summary>
    public static string? ParseDnsProviderJson(string provider, string kind, string body, string? zoneName = null)
    {
        nint p=AllocateUtf8(provider),k=AllocateUtf8(kind),b=AllocateUtf8(body),z=AllocateUtf8(zoneName);
        try { return ReadNativeOptional(ParseDnsProviderJsonNative(p,k,b,z)); }
        finally { Marshal.FreeCoTaskMem(z);Marshal.FreeCoTaskMem(b);Marshal.FreeCoTaskMem(k);Marshal.FreeCoTaskMem(p); }
    }
    public static string? ParseDnsError(string body)
    {
        nint b=AllocateUtf8(body);
        try { nint native=ParseDnsErrorNative(b); return native==nint.Zero?null:ReadNative(native); }
        finally { Marshal.FreeCoTaskMem(b); }
    }
    public static string? ParseDohResponse(string name, string type, string body)
    {
        nint n=AllocateUtf8(name),t=AllocateUtf8(type),b=AllocateUtf8(body);
        try { return ReadNativeOptional(ParseDohResponseNative(n,t,b)); }
        finally { Marshal.FreeCoTaskMem(b);Marshal.FreeCoTaskMem(t);Marshal.FreeCoTaskMem(n); }
    }
    // Not ported yet: null makes the callers use their C# parsers.
    public static string? ParseRdapBootstrap(string body) => null;
    public static string? ParseRdapResponse(string domain, string body) => null;

    public static string? ParseAcmeInventory(string output, bool pollSucceeded)
    {
        nint i=AllocateUtf8(output);
        try { nint native=ParseAcmeInventoryNative(i,pollSucceeded?1:0); return native==nint.Zero?null:ReadNative(native); }
        finally { Marshal.FreeCoTaskMem(i); }
    }
    public static string? ParseAcmeTimers(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ParseAcmeTimersNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ParseAcmeCertbot(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ParseAcmeCertbotNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ParseAcmeAcmeSh(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ParseAcmeAcmeShNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ParseAcmeCron(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ParseAcmeCronNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ParseAcmeServices(string output) { nint i=AllocateUtf8(output);try{return ReadNativeOptional(ParseAcmeServicesNative(i));}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? ParseAcmeDryRun(string tool,string output,int exitCode)
    {
        nint t=AllocateUtf8(tool),o=AllocateUtf8(output);
        try { nint native=ParseAcmeDryRunNative(t,o,exitCode); return native==nint.Zero?null:ReadNative(native); }
        finally { Marshal.FreeCoTaskMem(o);Marshal.FreeCoTaskMem(t); }
    }

    public sealed class MonitorApplyNativeResult
    {
        public int Status { get; init; }
        public int Failures { get; init; }
        public long? DownSinceTicks { get; init; }
        public long LastCheckTicks { get; init; }
        public int Transition { get; init; }
    }
    public static MonitorApplyNativeResult ApplyMonitor(int status,int failures,long? down,long? last,long result,bool success,int retries)
    {
        nint native=MonitorApplyNative(status,failures,down??0,last??0,result,success?1:0,retries);
        try
        {
            string json=Marshal.PtrToStringUTF8(native)??"{}";
            using JsonDocument doc=JsonDocument.Parse(json);
            JsonElement root=doc.RootElement;
            long? downTicks=root.TryGetProperty("down_since_ms",out JsonElement d)&&d.ValueKind!=JsonValueKind.Null&&d.TryGetInt64(out long dt)?dt:null;
            return new MonitorApplyNativeResult
            {
                Status=root.TryGetProperty("status",out JsonElement s)&&s.TryGetInt32(out int sv)?sv:status,
                Failures=root.TryGetProperty("failures",out JsonElement f)&&f.TryGetInt32(out int fv)?fv:failures,
                DownSinceTicks=downTicks,
                LastCheckTicks=root.TryGetProperty("last_check_ms",out JsonElement l)&&l.TryGetInt64(out long lv)?lv:result,
                Transition=root.TryGetProperty("transition",out JsonElement tr)&&tr.TryGetInt32(out int tv)?tv:0
            };
        }
        catch(JsonException) { return new MonitorApplyNativeResult{Status=status,Failures=failures,DownSinceTicks=down,LastCheckTicks=result,Transition=0}; }
        finally { if(native!=nint.Zero)FreeStringNative(native); }
    }
    public static bool MonitorIsDue(bool enabled,int interval,long? last,long now)=>MonitorIsDueNative(enabled?1:0,interval,last??0,now)!=0;
    public static double MonitorUptimePercent(string input,long since){nint i=AllocateUtf8(input);try{return MonitorUptimePercentNative(i,since);}finally{Marshal.FreeCoTaskMem(i);} }
    public static int MonitorAverageLatency(string input,long since){nint i=AllocateUtf8(input);try{return MonitorAverageLatencyNative(i,since);}finally{Marshal.FreeCoTaskMem(i);} }
    public static int MonitorPercentile(string input,double percentile){nint i=AllocateUtf8(input);try{return (int)MonitorPercentileNative(i,percentile);}finally{Marshal.FreeCoTaskMem(i);} }
    public static bool MonitorIsSlow(string input,int threshold,long from){nint i=AllocateUtf8(input);try{return MonitorIsSlowNative(i,threshold,from)!=0;}finally{Marshal.FreeCoTaskMem(i);} }
    public static string MonitorDownsample(string input,long slow,string gaps){nint i=AllocateUtf8(input),g=AllocateUtf8(gaps);try{return ReadNative(MonitorDownsampleNative(i,slow,g));}finally{Marshal.FreeCoTaskMem(g);Marshal.FreeCoTaskMem(i);} }
    public static double MonitorUptime(string input){nint i=AllocateUtf8(input);try{return MonitorUptimeNative(i);}finally{Marshal.FreeCoTaskMem(i);} }
    public sealed record MonitorBudgetNative(double Allowed, double Consumed, double Remaining);
    public static MonitorBudgetNative MonitorErrorBudget(string input)
    {
        nint i=AllocateUtf8(input);
        try
        {
            string json=ReadNative(MonitorErrorBudgetNative(i));
            using JsonDocument document=JsonDocument.Parse(json);
            JsonElement root=document.RootElement;
            double allowed=root.TryGetProperty("allowed",out JsonElement a)?a.GetDouble():0;
            double consumed=root.TryGetProperty("consumed",out JsonElement c)?c.GetDouble():0;
            double remaining=root.TryGetProperty("remaining",out JsonElement r)?r.GetDouble():0;
            return new MonitorBudgetNative(allowed,consumed,remaining);
        }
        catch { return new MonitorBudgetNative(0,0,0); }
        finally { Marshal.FreeCoTaskMem(i); }
    }
    public static string MonitorFilterRetained(string input,long cutoff){nint i=AllocateUtf8(input);try{return ReadNative(MonitorFilterRetainedNative(i,cutoff));}finally{Marshal.FreeCoTaskMem(i);} }
    public static int RetentionClamp(int days)=>RetentionClampNative(days);

    public static IncidentTrackerHandle IncidentTrackerNew(string? open){nint i=AllocateUtf8(open);try{return IncidentTrackerNewNative(i);}finally{Marshal.FreeCoTaskMem(i);} }
    public static string? IncidentTrackerApply(IncidentTrackerHandle tracker,Guid monitor,int vantage,bool success,bool skipped,bool maintenance,int latency,string? message,long time)
    {
        nint m=AllocateUtf8(monitor.ToString("D")),msg=AllocateUtf8(message);
        try { nint native=IncidentTrackerApplyNative(tracker,m,vantage,success?1:0,skipped?1:0,maintenance?1:0,latency,msg,time); if(native==nint.Zero)return null;try{return Marshal.PtrToStringUTF8(native);}finally{FreeStringNative(native);} }
        finally { Marshal.FreeCoTaskMem(msg);Marshal.FreeCoTaskMem(m); }
    }
    public static string HostSideCommand(int kind,string target,int port,int timeout,bool follow,bool head)
    {
        nint t=AllocateUtf8(target);
        try{return ReadNative(HostSideCommandNative(kind,t,port,timeout,follow?1:0,head?1:0));}finally{Marshal.FreeCoTaskMem(t);}
    }
    public static string HostSideParse(int kind,int expected,string? dnsExpected,string? stdout,bool sshFailed,long time)
    {
        nint d=AllocateUtf8(dnsExpected),o=AllocateUtf8(stdout);
        try{return ReadNative(HostSideParseNative(kind,expected,d,o,sshFailed?1:0,time));}finally{Marshal.FreeCoTaskMem(o);Marshal.FreeCoTaskMem(d);}
    }

    public static bool NeedsSudoStdin(string command, int mode)
    {
        nint input = Utf8(command);
        try { return NeedsSudoStdinNative(input, mode) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool IsSudoAuthFailure(int exitCode, string? stderr)
    {
        nint input = Utf8(stderr);
        try { return IsSudoAuthFailureNative(exitCode, input) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string WrapStaged(string script)
    {
        nint input = Utf8(script);
        try { return ReadNative(WrapStagedNative(input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool IsStaged(string command)
    {
        nint input = Utf8(command);
        try { return IsStagedNative(input) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string StagedBody(string command)
    {
        nint input = Utf8(command);
        try { return ReadNative(StagedBodyNative(input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string StageCommand(int byteCount) => ReadNative(StageCommandNative(byteCount));
    public static string BuildStagedRunCommand(string remotePath, int mode)
    {
        nint input = Utf8(remotePath);
        try { return ReadNative(BuildStagedRunCommandNative(input, mode)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string Redact(string text)
    {
        nint input = Utf8(text);
        try { return ReadNative(RedactNative(input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool TryRedact(string text, out string redacted)
    {
        try { redacted = Redact(text); return true; }
        catch { redacted = text; return false; }
    }
    public static string AiProviderCatalogJson() => ReadNative(AiProviderCatalogNative());
    public static string NormalizeAiBaseUrl(string rawUrl, int preset)
    {
        nint input = Utf8(rawUrl);
        try { return ReadNative(AiNormalizeBaseUrlNative(input, preset)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool AiIsConfigured(int preset, string baseUrl, string model, string? key, Guid? host, int savedHostCount)
    {
        nint basePtr = Utf8(baseUrl), modelPtr = Utf8(model), keyPtr = Utf8(key), hostPtr = Utf8(host?.ToString("D"));
        try { return AiIsConfiguredNative(preset, basePtr, modelPtr, keyPtr, hostPtr, savedHostCount) != 0; }
        finally { Marshal.FreeCoTaskMem(hostPtr); Marshal.FreeCoTaskMem(keyPtr); Marshal.FreeCoTaskMem(modelPtr); Marshal.FreeCoTaskMem(basePtr); }
    }
    public static string AiDetectEnvironmentApiKeyJson(int preset, IReadOnlyDictionary<string, string?> env)
    {
        nint input = Utf8(JsonSerializer.Serialize(env));
        try { return ReadNative(AiDetectEnvironmentApiKeyNative(preset, input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string OnboardingCatalogJson() => ReadNative(OnboardingCatalogNative());
    public static string? OnboardingCheck(string topic)
    {
        nint input = Utf8(topic);
        try
        {
            nint native = OnboardingCheckNative(input);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string OnboardingStatus(string topic, string explicitStatus, string facts)
    {
        nint topicPtr = Utf8(topic), statusPtr = Utf8(explicitStatus), factsPtr = Utf8(facts);
        try { return ReadNative(OnboardingStatusNative(topicPtr, statusPtr, factsPtr)); }
        finally { Marshal.FreeCoTaskMem(factsPtr); Marshal.FreeCoTaskMem(statusPtr); Marshal.FreeCoTaskMem(topicPtr); }
    }
    public static string NavCatalogJson() => ReadNative(NavCatalogNative());
    public static string? NavDescription(string tag)
    {
        nint input = Utf8(tag);
        try
        {
            nint native = NavDescriptionNative(input);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string? NavGroupTag(string group)
    {
        nint input = Utf8(group);
        try
        {
            nint native = NavGroupTagNative(input);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string NotificationCatalogJson() => ReadNative(NotificationCatalogNative());
    public static string NotificationCleanText(string? text, int max)
    {
        nint input = Utf8(text);
        try { return ReadNative(NotificationCleanTextNative(input, max)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string NotificationTag(string issue)
    {
        nint input = Utf8(issue);
        try { return ReadNative(NotificationTagNative(input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static IReadOnlyList<string> SnippetVariables(string template)
    {
        nint input = Utf8(template);
        try
        {
            nint native = SnippetVariablesNative(input);
            if (native == nint.Zero) return [];
            try { return JsonSerializer.Deserialize<List<string>>(Marshal.PtrToStringUTF8(native) ?? "[]") ?? []; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool SnippetLooksDestructive(string template)
    {
        nint input = Utf8(template);
        try { return SnippetDestructiveNative(input) == 1; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static (int Status, string Output) SnippetRender(string template, string host, string values, bool shellQuote, bool requireAll)
    {
        nint templatePtr = Utf8(template), hostPtr = Utf8(host), valuesPtr = Utf8(values);
        try
        {
            int status = SnippetRenderNative(templatePtr, hostPtr, valuesPtr, shellQuote ? 1 : 0, requireAll ? 1 : 0, out nint native);
            try { return (status, native == nint.Zero ? string.Empty : Marshal.PtrToStringUTF8(native) ?? string.Empty); }
            finally { if (native != nint.Zero) FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(valuesPtr); Marshal.FreeCoTaskMem(hostPtr); Marshal.FreeCoTaskMem(templatePtr); }
    }
    public static string SnippetDefaultsJson() => ReadNative(SnippetDefaultsNative());

    public static bool IsValidNonce(string? nonce)
    {
        nint input = Utf8(nonce);
        try { return NonceIsValidNative(input) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string? NonceHeader(string name, string? nonce)
    {
        nint namePtr = Utf8(name), noncePtr = Utf8(nonce);
        try
        {
            nint native = NonceHeaderNative(namePtr, noncePtr);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(namePtr); }
    }
    public static string? NonceApply(string script, string? nonce)
    {
        nint scriptPtr = Utf8(script), noncePtr = Utf8(nonce);
        try
        {
            nint native = NonceApplyNative(scriptPtr, noncePtr);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(scriptPtr); }
    }
    public static bool TryParseNonceHeader(string line, string? nonce, out string name)
    {
        name = string.Empty;
        nint linePtr = Utf8(line), noncePtr = Utf8(nonce);
        try
        {
            int status = NonceTryParseHeaderNative(linePtr, noncePtr, out nint native);
            if (status != 0 || native == nint.Zero) return false;
            try { name = Marshal.PtrToStringUTF8(native) ?? string.Empty; return true; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(linePtr); }
    }
    public static bool TryParseRunningJobs(IEnumerable<string> lines, out IReadOnlyList<RunningJobInfo> jobs)
    {
        jobs = [];
        nint input = Utf8(string.Join('\n', lines));
        try
        {
            nint native = ParseRunningJobsNative(input);
            if (native == nint.Zero) return false;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(Marshal.PtrToStringUTF8(native) ?? "[]");
                List<RunningJobInfo> parsed = [];
                foreach (JsonElement item in doc.RootElement.EnumerateArray())
                    parsed.Add(new RunningJobInfo(
                        item.TryGetProperty("unit", out JsonElement unit) ? unit.GetString() ?? string.Empty : string.Empty,
                        item.TryGetProperty("description", out JsonElement desc) ? desc.GetString() ?? string.Empty : string.Empty,
                        item.TryGetProperty("elapsed_seconds", out JsonElement elapsed) ? elapsed.GetInt64() : 0));
                jobs = parsed;
                return true;
            }
            finally { FreeStringNative(native); }
        }
        catch { return false; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool IsVirtualInterface(string iface)
    {
        nint input = Utf8(iface);
        try { return IsVirtualInterfaceNative(input) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool TryParseNetworkBytes(IEnumerable<string> lines, out ulong rx, out ulong tx)
    {
        rx = 0; tx = 0;
        nint input = Utf8(string.Join('\n', lines));
        try
        {
            int status = ParseNetworkNative(input, out NetworkNative native);
            rx = native.RxBytes; tx = native.TxBytes;
            return status == 0 && native.Found != 0;
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool TryParseMetrics(string raw, string? nonce, out MetricsNative metrics)
    {
        metrics = new MetricsNative();
        nint rawPtr = Utf8(raw), noncePtr = Utf8(nonce);
        try
        {
            nint native = ParseMetricsNative(rawPtr, noncePtr);
            if (native == nint.Zero) return false;
            try
            {
                metrics = ReadMetrics(native);
                return true;
            }
            finally { FreeStringNative(native); }
        }
        catch { return false; }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(rawPtr); }
    }
    public static nint CreateMetricsStream() => MetricsStreamCreateNative();
    public static void FreeMetricsStream(nint session) { if (session != nint.Zero) MetricsStreamFreeNative(session); }
    public static bool ApplyMetricsStreamInit(nint session, string init, string? nonce)
    {
        nint initPtr = Utf8(init), noncePtr = Utf8(nonce);
        try { return session != nint.Zero && MetricsStreamApplyInitNative(session, initPtr, noncePtr) == 0; }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(initPtr); }
    }
    private static MetricsNative ReadMetrics(nint native)
    {
        using JsonDocument doc = JsonDocument.Parse(Marshal.PtrToStringUTF8(native) ?? "{}");
        JsonElement root = doc.RootElement;
        List<DiskNative> disks = [];
        if (root.TryGetProperty("disks", out JsonElement diskArray) && diskArray.ValueKind == JsonValueKind.Array)
            foreach (JsonElement d in diskArray.EnumerateArray())
                disks.Add(new DiskNative
                {
                    FileSystem = d.TryGetProperty("file_system", out JsonElement fs) ? fs.GetString() ?? string.Empty : string.Empty,
                    MountPoint = d.TryGetProperty("mount_point", out JsonElement mp) ? mp.GetString() ?? "/" : "/",
                    TotalBytes = d.TryGetProperty("total_bytes", out JsonElement total) ? total.GetInt64() : 0,
                    UsedBytes = d.TryGetProperty("used_bytes", out JsonElement used) ? used.GetInt64() : 0,
                    AvailableBytes = d.TryGetProperty("available_bytes", out JsonElement available) ? available.GetInt64() : 0
                });
        List<RunningJobNative> jobs = [];
        if (root.TryGetProperty("running_jobs", out JsonElement jobArray) && jobArray.ValueKind == JsonValueKind.Array)
            foreach (JsonElement j in jobArray.EnumerateArray())
                jobs.Add(new RunningJobNative
                {
                    Unit = j.TryGetProperty("unit", out JsonElement unit) ? unit.GetString() ?? string.Empty : string.Empty,
                    Description = j.TryGetProperty("description", out JsonElement desc) ? desc.GetString() ?? string.Empty : string.Empty,
                    ElapsedSeconds = j.TryGetProperty("elapsed_seconds", out JsonElement elapsed) ? elapsed.GetInt64() : 0
                });
        return new MetricsNative
        {
            RemoteHostname = root.TryGetProperty("remote_hostname", out JsonElement host) ? host.GetString() ?? string.Empty : string.Empty,
            OsName = root.TryGetProperty("os_name", out JsonElement os) ? os.GetString() ?? "Linux" : "Linux",
            KernelVersion = root.TryGetProperty("kernel_version", out JsonElement kernel) ? kernel.GetString() ?? string.Empty : string.Empty,
            Architecture = root.TryGetProperty("architecture", out JsonElement arch) ? arch.GetString() ?? string.Empty : string.Empty,
            CpuCores = root.TryGetProperty("cpu_cores", out JsonElement cores) ? cores.GetInt32() : 0,
            CpuUsagePercent = root.TryGetProperty("cpu_usage_percent", out JsonElement cpu) ? cpu.GetDouble() : 0,
            LoadAverage1 = root.TryGetProperty("load_average1", out JsonElement l1) ? l1.GetDouble() : 0,
            LoadAverage5 = root.TryGetProperty("load_average5", out JsonElement l5) ? l5.GetDouble() : 0,
            LoadAverage15 = root.TryGetProperty("load_average15", out JsonElement l15) ? l15.GetDouble() : 0,
            MemoryTotalBytes = root.TryGetProperty("memory_total_bytes", out JsonElement mt) ? mt.GetInt64() : 0,
            MemoryUsedBytes = root.TryGetProperty("memory_used_bytes", out JsonElement mu) ? mu.GetInt64() : 0,
            MemoryAvailableBytes = root.TryGetProperty("memory_available_bytes", out JsonElement ma) ? ma.GetInt64() : 0,
            SwapTotalBytes = root.TryGetProperty("swap_total_bytes", out JsonElement st) ? st.GetInt64() : 0,
            SwapUsedBytes = root.TryGetProperty("swap_used_bytes", out JsonElement su) ? su.GetInt64() : 0,
            NetworkRxBytesPerSec = root.TryGetProperty("network_rx_bytes_per_sec", out JsonElement rx) ? rx.GetDouble() : 0,
            NetworkTxBytesPerSec = root.TryGetProperty("network_tx_bytes_per_sec", out JsonElement tx) ? tx.GetDouble() : 0,
            UptimeSeconds = root.TryGetProperty("uptime_seconds", out JsonElement uptime) ? uptime.GetDouble() : 0,
            Disks = disks,
            RunningJobs = jobs,
            IsStreaming = root.TryGetProperty("is_streaming", out JsonElement stream) && stream.ValueKind == JsonValueKind.True
        };
    }

    public static bool TryParseMetricsFrame(nint session, string frame, string? nonce, DateTimeOffset now, out MetricsNative metrics)
    {
        metrics = new MetricsNative();
        nint framePtr = Utf8(frame), noncePtr = Utf8(nonce);
        try
        {
            nint native = MetricsStreamParseFrameNative(session, framePtr, noncePtr, now.UtcTicks);
            if (native == nint.Zero) return false;
            try
            {
                metrics = ReadMetrics(native);
                return true;
            }
            finally { FreeStringNative(native); }
        }
        catch { return false; }
        finally { Marshal.FreeCoTaskMem(noncePtr); Marshal.FreeCoTaskMem(framePtr); }
    }

    public static TimeSpan TunnelBackoff(int attempts) => TimeSpan.FromSeconds(TunnelBackoffNative(attempts));
    public static bool TunnelShouldGiveUp(int attempts) => TunnelShouldGiveUpNative(attempts) != 0;
    public static bool TunnelIsValidPort(int port, bool allowZero) => TunnelIsValidPortNative(port, allowZero ? 1 : 0) != 0;
    public static bool TunnelIsValidHost(string host, bool allowWildcard)
    {
        nint input = Utf8(host);
        try { return TunnelIsValidHostNative(input, allowWildcard ? 1 : 0) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string TunnelNormalizeBind(string? bind)
    {
        nint input = Utf8(bind);
        try { return ReadNative(TunnelNormalizeBindNative(input)); }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool TunnelIsLoopback(string bind)
    {
        nint input = Utf8(bind);
        try { return TunnelIsLoopbackNative(input) != 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string? TunnelBindWarning(int direction, string bind)
    {
        nint input = Utf8(bind);
        try
        {
            nint native = TunnelBindWarningNative(direction, input);
            if (native == nint.Zero) return null;
            try { string value = Marshal.PtrToStringUTF8(native) ?? string.Empty; return string.IsNullOrEmpty(value) ? null : value; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static string? TunnelValidate(string name, Guid host, int direction, string? bind, int localPort, string? remote, int remotePort, string? scheme, string? path)
    {
        nint namePtr = Utf8(name), hostPtr = Utf8(host.ToString("D")), bindPtr = Utf8(bind), remotePtr = Utf8(remote), schemePtr = Utf8(scheme), pathPtr = Utf8(path);
        try
        {
            nint native = TunnelValidateNative(namePtr, hostPtr, direction, bindPtr, localPort, remotePtr, remotePort, schemePtr, pathPtr);
            if (native == nint.Zero) return null;
            try { string value = Marshal.PtrToStringUTF8(native) ?? string.Empty; return string.IsNullOrEmpty(value) ? null : value; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(pathPtr); Marshal.FreeCoTaskMem(schemePtr); Marshal.FreeCoTaskMem(remotePtr); Marshal.FreeCoTaskMem(bindPtr); Marshal.FreeCoTaskMem(hostPtr); Marshal.FreeCoTaskMem(namePtr); }
    }
    public static string? TunnelBuildBrowserUrl(int direction, string? bind, int boundPort, string? scheme, string? path)
    {
        nint bindPtr = Utf8(bind), schemePtr = Utf8(scheme), pathPtr = Utf8(path);
        try
        {
            nint native = TunnelBuildBrowserUrlNative(direction, bindPtr, boundPort, schemePtr, pathPtr);
            if (native == nint.Zero) return null;
            try { string value = Marshal.PtrToStringUTF8(native) ?? string.Empty; return string.IsNullOrEmpty(value) ? null : value; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(pathPtr); Marshal.FreeCoTaskMem(schemePtr); Marshal.FreeCoTaskMem(bindPtr); }
    }
    public static string? TunnelBuildSocksUrl(int direction, string? bind, int boundPort)
    {
        nint bindPtr = Utf8(bind);
        try
        {
            nint native = TunnelBuildSocksUrlNative(direction, bindPtr, boundPort);
            if (native == nint.Zero) return null;
            try { string value = Marshal.PtrToStringUTF8(native) ?? string.Empty; return string.IsNullOrEmpty(value) ? null : value; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(bindPtr); }
    }
    public static string TunnelFindConflict(string candidate, string others)
    {
        nint candidatePtr = Utf8(candidate), othersPtr = Utf8(others);
        try { return ReadNative(TunnelFindConflictNative(candidatePtr, othersPtr)); }
        finally { Marshal.FreeCoTaskMem(othersPtr); Marshal.FreeCoTaskMem(candidatePtr); }
    }

    public static TerminalHandle TerminalCreate(int cols, int rows) => TerminalCreateNative(cols, rows);
    public static string TerminalFeed(TerminalHandle handle, string input)
    {
        nint ptr = Utf8(input);
        try { return ReadNative(TerminalFeedNative(handle, ptr)); }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }
    public static void TerminalResize(TerminalHandle handle, int cols, int rows) { if (!handle.IsInvalid) TerminalResizeNative(handle, cols, rows); }
    public static void TerminalClear(TerminalHandle handle) { if (!handle.IsInvalid) TerminalClearNative(handle); }
    public static string TerminalRenderVisible(TerminalHandle handle) => ReadNative(TerminalRenderVisibleNative(handle));
    public static string TerminalRenderAll(TerminalHandle handle) => ReadNative(TerminalRenderAllNative(handle));
    public static string TerminalSpans(TerminalHandle handle, bool show) => ReadNative(TerminalSpansNative(handle, show ? 1 : 0));
    public static string TerminalSearch(TerminalHandle handle, string query)
    {
        nint ptr = Utf8(query);
        try { return ReadNative(TerminalSearchNative(handle, ptr)); }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }
    public static string TerminalLines(TerminalHandle handle, string query, int max)
    {
        nint ptr = Utf8(query);
        try { return ReadNative(TerminalLinesNative(handle, ptr, max)); }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }
    public static bool TerminalApplicationCursorKeys(TerminalHandle handle) => !handle.IsInvalid && TerminalBoolNative(handle, 1) != 0;
    public static bool TerminalBracketedPaste(TerminalHandle handle) => !handle.IsInvalid && TerminalBoolNative(handle, 2) != 0;
    public static bool TerminalCursorVisible(TerminalHandle handle) => !handle.IsInvalid && TerminalBoolNative(handle, 3) != 0;
    public static bool TerminalAlternateScreen(TerminalHandle handle) => !handle.IsInvalid && TerminalBoolNative(handle, 4) != 0;
    public static byte[] TerminalEncodeKey(int key, bool application)
    {
        nint native = TerminalEncodeKeyNative(key, application ? 1 : 0);
        if (native == nint.Zero) return [];
        try { return Encoding.UTF8.GetBytes(Marshal.PtrToStringUTF8(native) ?? string.Empty); }
        finally { FreeStringNative(native); }
    }
    public static byte[] TerminalEncodeControl(string input)
    {
        nint ptr = Utf8(input);
        try
        {
            nint native = TerminalEncodeControlNative(ptr);
            if (native == nint.Zero) return [];
            try { return Encoding.UTF8.GetBytes(Marshal.PtrToStringUTF8(native) ?? string.Empty); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }
    public static byte[] TerminalEncodeControl(char c) => TerminalEncodeControl(c.ToString());
    public static byte[] TerminalEncodePaste(string input, bool bracketed)
    {
        nint ptr = Utf8(input);
        try
        {
            nint native = TerminalEncodePasteNative(ptr, bracketed ? 1 : 0);
            if (native == nint.Zero) return [];
            try { return Encoding.UTF8.GetBytes(Marshal.PtrToStringUTF8(native) ?? string.Empty); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }
    public static IReadOnlyList<string> TerminalExtractUrls(string input, int max)
    {
        nint ptr = Utf8(input);
        try
        {
            nint native = TerminalExtractUrlsNative(ptr, max);
            if (native == nint.Zero) return [];
            try { return JsonSerializer.Deserialize<List<string>>(Marshal.PtrToStringUTF8(native) ?? "[]") ?? []; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }


    public static int DetectPackageManager(string? value) { nint input = AllocateUtf8(value); try { return PackageManagerDetectNative(input); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return 0; } finally { Marshal.FreeCoTaskMem(input); } }
    public static string PackageManagerUpdateIndex(int mode) { try { return ReadNative(PackageManagerUpdateIndexNative(mode)); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return ": no supported package manager"; } }
    public static string PackageManagerInstall(int mode, string packages) { nint input = AllocateUtf8(packages); try { return ReadNative(PackageManagerInstallNative(mode, input)); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return $"echo 'No supported package manager for: {packages}' >&2; exit 1"; } finally { Marshal.FreeCoTaskMem(input); } }
    public static string PackageManagerInstallAny(string packages) { nint input = AllocateUtf8(packages); try { return ReadNative(PackageManagerInstallAnyNative(input)); } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return string.Empty; } finally { Marshal.FreeCoTaskMem(input); } }
    public static bool TryValidateBrowserUri(string? value) { nint input = AllocateUtf8(value); try { return ValidateBrowserUriNative(input) == 0; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(input); } }
    public static bool TryValidateDirectoryPath(string? value) { nint input = AllocateUtf8(value); try { return ValidateDirectoryPathNative(input) == 0; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(input); } }
    public static bool TryParseSecurityFacts(string output, string? nonce, out string json) { json = string.Empty; nint outputNative = AllocateUtf8(output), nonceNative = AllocateUtf8(nonce); try { nint native = ParseSecurityFactsNative(outputNative, nonceNative); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? string.Empty; return json.Length > 0; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nonceNative); Marshal.FreeCoTaskMem(outputNative); } }
    public static bool TryParseCrowdSecDecisions(string? input, out string json) { json = "[]"; nint nativeInput = AllocateUtf8(input); try { nint native = ParseCrowdSecDecisionsNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "[]"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }
    public static bool TryParseCrowdSecBouncers(string? input, out string json) { json = "[]"; nint nativeInput = AllocateUtf8(input); try { nint native = ParseCrowdSecBouncersNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "[]"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }
    public static bool TryParseCrowdSecCapiLocal(string? input, out string json) { json = "{}"; nint nativeInput = AllocateUtf8(input); try { nint native = ParseCrowdSecCapiLocalNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "{}"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }
    public static bool TryValidateIpOrCidr(string? value, out string normalized) { normalized = string.Empty; nint input = AllocateUtf8(value); try { int status = ValidateIpOrCidrNative(input, out nint native); if (status != 0 || native == nint.Zero) return false; normalized = Marshal.PtrToStringUTF8(native) ?? string.Empty; return normalized.Length > 0; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(input); } }
    public static bool TryParseAllowlistEntries(string? input, out string json) { json = "[]"; nint nativeInput = AllocateUtf8(input); try { nint native = ParseAllowlistEntriesNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "[]"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }
    public static bool TryInsertAllowlistEntry(string text, string value, out string output) { output = text; nint textNative = AllocateUtf8(text), valueNative = AllocateUtf8(value); try { nint native = InsertAllowlistEntryNative(textNative, valueNative); if (native == nint.Zero) return false; output = Marshal.PtrToStringUTF8(native) ?? text; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(valueNative); Marshal.FreeCoTaskMem(textNative); } }
    public static bool TryRemoveAllowlistEntry(string text, string value, out string output) { output = text; nint textNative = AllocateUtf8(text), valueNative = AllocateUtf8(value); try { nint native = RemoveAllowlistEntryNative(textNative, valueNative); if (native == nint.Zero) return false; output = Marshal.PtrToStringUTF8(native) ?? text; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(valueNative); Marshal.FreeCoTaskMem(textNative); } }
    public static bool TryParseSshd(string? input, out string json) { json = "{}"; nint nativeInput = AllocateUtf8(input); try { nint native = ParseSshdNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "{}"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }
    public static bool TrySummarizeSecurity(string input, out string json) { json = "{}"; nint nativeInput = AllocateUtf8(input); try { nint native = SummarizeSecurityNative(nativeInput); if (native == nint.Zero) return false; json = Marshal.PtrToStringUTF8(native) ?? "{}"; return true; } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return false; } finally { Marshal.FreeCoTaskMem(nativeInput); } }

    public static bool TryNormalizeDnsName(string? value, out string normalized)
    {
        normalized = string.Empty;
        nint input = AllocateUtf8(value);
        try
        {
            int status = NormalizeDnsNameNative(input, out nint native);
            if (status != 0 || native == nint.Zero) return false;
            try { normalized = Marshal.PtrToStringUTF8(native) ?? string.Empty; return true; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }
    public static bool TryNormalizeDnsType(string? value, out string normalized)
    {
        normalized = string.Empty;
        nint input = AllocateUtf8(value);
        try
        {
            int status = NormalizeDnsTypeNative(input, out nint native);
            if (status != 0 || native == nint.Zero) return false;
            try { normalized = Marshal.PtrToStringUTF8(native) ?? string.Empty; return true; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }

    public static bool TryNormalizeDnsIp(string? value, out string normalized)
    {
        normalized = string.Empty;
        nint input = AllocateUtf8(value);
        try
        {
            int status = NormalizeDnsIpNative(input, out nint native);
            if (status != 0 || native == nint.Zero) return false;
            try { normalized = Marshal.PtrToStringUTF8(native) ?? string.Empty; return true; }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }

    public sealed record MonitorNativeTransition(int Status, int Failures, long? DownSinceTicks, long LastCheckTicks, int Transition);

    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_new", CallingConvention = CallingConvention.Cdecl)]
    private static extern AlertEngineHandle AlertEngineNewNative(long reminderTicks);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void AlertEngineFreeNative(nint engine);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_set_reminder", CallingConvention = CallingConvention.Cdecl)]
    private static extern void AlertEngineSetReminderNative(AlertEngineHandle engine, long ticks);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_evaluate", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint AlertEngineEvaluateNative(AlertEngineHandle engine, nint hostName, nint hostId, long timeTicks, int online, double cpu, double memory, double disk, double load, nint rules);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_remove_host", CallingConvention = CallingConvention.Cdecl)]
    private static extern void AlertEngineRemoveHostNative(AlertEngineHandle engine, nint hostId);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_is_active", CallingConvention = CallingConvention.Cdecl)]
    private static extern int AlertEngineIsActiveNative(AlertEngineHandle engine, nint ruleId, nint hostId);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_is_rule_active", CallingConvention = CallingConvention.Cdecl)]
    private static extern int AlertEngineIsRuleActiveNative(AlertEngineHandle engine, nint ruleId);
    [DllImport(LibraryName, EntryPoint = "opsdesk_alert_engine_active_count", CallingConvention = CallingConvention.Cdecl)]
    private static extern int AlertEngineActiveCountNative(AlertEngineHandle engine);
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_policy_new", CallingConvention = CallingConvention.Cdecl)]
    private static extern NotificationPolicyHandle NotificationPolicyNewNative();
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_policy_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void NotificationPolicyFreeNative(nint policy);
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_policy_decide", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NotificationPolicyDecideNative(NotificationPolicyHandle policy, nint eventJson, nint settingsJson, long nowTicks, int localHour);
    [DllImport(LibraryName, EntryPoint = "opsdesk_in_quiet_hours", CallingConvention = CallingConvention.Cdecl)]
    private static extern int InQuietHoursNative(int hour, int start, int end);
    [DllImport(LibraryName, EntryPoint = "opsdesk_webhook_detect", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WebhookDetectNative(nint url);
    [DllImport(LibraryName, EntryPoint = "opsdesk_webhook_request", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint WebhookRequestNative(nint url, nint message);
    [DllImport(LibraryName, EntryPoint = "opsdesk_notification_channel_request", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint NotificationChannelRequestNative(int kind, nint url, nint target, nint token, nint message, nint transactionId);
    [DllImport(LibraryName, EntryPoint = "opsdesk_service_import_parse", CallingConvention = CallingConvention.Cdecl)]
    private static extern nint ServiceImportParseNative(nint output, nint hostAddress);

    /// <summary>Owns a Rust alert engine; the runtime keeps it alive during calls and frees it once.</summary>
    public sealed class AlertEngineHandle() : SafeHandle(nint.Zero, ownsHandle: true)
    {
        public override bool IsInvalid => handle == nint.Zero;
        protected override bool ReleaseHandle() { AlertEngineFreeNative(handle); return true; }
    }

    /// <summary>Owns a Rust terminal screen. Closed tabs drop their buffer, so the runtime frees it.</summary>
    public sealed class TerminalHandle() : SafeHandle(nint.Zero, ownsHandle: true)
    {
        public override bool IsInvalid => handle == nint.Zero;
        protected override bool ReleaseHandle() { TerminalFreeNative(handle); return true; }
    }

    public sealed class IncidentTrackerHandle() : SafeHandle(nint.Zero, ownsHandle: true)
    {
        public override bool IsInvalid => handle == nint.Zero;
        protected override bool ReleaseHandle() { IncidentTrackerFreeNative(handle); return true; }
    }

    public sealed class NotificationPolicyHandle() : SafeHandle(nint.Zero, ownsHandle: true)
    {
        public override bool IsInvalid => handle == nint.Zero;
        protected override bool ReleaseHandle() { NotificationPolicyFreeNative(handle); return true; }
    }

    private static string Require(nint native, string operation) =>
        ReadNativeOptional(native) ?? throw new InvalidOperationException($"The Rust core rejected the input for {operation}.");

    public static AlertEngineHandle AlertEngineNew() => AlertEngineNewNative(0);
    public static void AlertEngineSetReminder(AlertEngineHandle engine, long ticks) => AlertEngineSetReminderNative(engine, ticks);
    public static string AlertEngineEvaluate(AlertEngineHandle engine, string hostName, Guid hostId, long timeTicks, bool online, double cpu, double memory, double disk, double load, string rulesJson)
    {
        nint name = AllocateUtf8(hostName), host = AllocateUtf8(hostId.ToString("D")), rules = AllocateUtf8(rulesJson);
        try { return Require(AlertEngineEvaluateNative(engine, name, host, timeTicks, online ? 1 : 0, cpu, memory, disk, load, rules), "alert evaluation"); }
        finally { Marshal.FreeCoTaskMem(rules); Marshal.FreeCoTaskMem(host); Marshal.FreeCoTaskMem(name); }
    }
    public static void AlertEngineRemoveHost(AlertEngineHandle engine, Guid hostId)
    {
        nint host = AllocateUtf8(hostId.ToString("D"));
        try { AlertEngineRemoveHostNative(engine, host); }
        finally { Marshal.FreeCoTaskMem(host); }
    }
    public static bool AlertEngineIsActive(AlertEngineHandle engine, Guid ruleId, Guid hostId)
    {
        nint rule = AllocateUtf8(ruleId.ToString("D")), host = AllocateUtf8(hostId.ToString("D"));
        try { return AlertEngineIsActiveNative(engine, rule, host) != 0; }
        finally { Marshal.FreeCoTaskMem(host); Marshal.FreeCoTaskMem(rule); }
    }
    public static bool AlertEngineIsRuleActive(AlertEngineHandle engine, Guid ruleId)
    {
        nint rule = AllocateUtf8(ruleId.ToString("D"));
        try { return AlertEngineIsRuleActiveNative(engine, rule) != 0; }
        finally { Marshal.FreeCoTaskMem(rule); }
    }
    public static int AlertEngineActiveCount(AlertEngineHandle engine) => AlertEngineActiveCountNative(engine);

    public static NotificationPolicyHandle NotificationPolicyNew() => NotificationPolicyNewNative();
    public static string NotificationPolicyDecide(NotificationPolicyHandle policy, string eventJson, string settingsJson, long nowTicks, int localHour)
    {
        nint e = AllocateUtf8(eventJson), s = AllocateUtf8(settingsJson);
        try { return Require(NotificationPolicyDecideNative(policy, e, s, nowTicks, localHour), "the notification policy"); }
        finally { Marshal.FreeCoTaskMem(s); Marshal.FreeCoTaskMem(e); }
    }
    public static bool InQuietHours(int hour, int start, int end) => InQuietHoursNative(hour, start, end) != 0;

    public static int WebhookDetect(string url)
    {
        nint u = AllocateUtf8(url);
        try { return WebhookDetectNative(u); }
        finally { Marshal.FreeCoTaskMem(u); }
    }
    public static string WebhookRequest(string url, string message)
    {
        nint u = AllocateUtf8(url), m = AllocateUtf8(message);
        try { return Require(WebhookRequestNative(u, m), "a webhook request"); }
        finally { Marshal.FreeCoTaskMem(m); Marshal.FreeCoTaskMem(u); }
    }
    public static string NotificationChannelRequest(int kind, string? url, string? target, string? token, string message, string transactionId)
    {
        nint u = AllocateUtf8(url), t = AllocateUtf8(target), k = AllocateUtf8(token), m = AllocateUtf8(message), x = AllocateUtf8(transactionId);
        try { return Require(NotificationChannelRequestNative(kind, u, t, k, m, x), "a notification request"); }
        finally { Marshal.FreeCoTaskMem(x); Marshal.FreeCoTaskMem(m); Marshal.FreeCoTaskMem(k); Marshal.FreeCoTaskMem(t); Marshal.FreeCoTaskMem(u); }
    }
    public static string ServiceImportParse(string output, string hostAddress)
    {
        nint o = AllocateUtf8(output), h = AllocateUtf8(hostAddress);
        try { return Require(ServiceImportParseNative(o, h), "service import"); }
        finally { Marshal.FreeCoTaskMem(h); Marshal.FreeCoTaskMem(o); }
    }

    public static string Elevate(string command, int mode)
    {
        nint input = AllocateUtf8(command);
        try
        {
            nint native = ElevateNative(input, mode);
            if (native == nint.Zero) return command.Replace("\r\n", "\n");
            try { return Marshal.PtrToStringUTF8(native) ?? command.Replace("\r\n", "\n"); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }

    public static string K8sCommand(string operation, object? args = null)
    {
        nint operationNative = AllocateUtf8(operation);
        nint argsNative = AllocateUtf8(JsonSerializer.Serialize(args ?? new { }));
        try
        {
            nint native = K8sCommandNative(operationNative, argsNative);
            if (native == nint.Zero)
                throw new InvalidOperationException("Rust Core could not build the Kubernetes command.");
            try
            {
                string envelope = Marshal.PtrToStringUTF8(native) ?? "{}";
                using JsonDocument document = JsonDocument.Parse(envelope);
                JsonElement root = document.RootElement;
                bool ok = root.TryGetProperty("ok", out JsonElement okElement)
                    && okElement.ValueKind == JsonValueKind.True;
                if (ok)
                    return root.TryGetProperty("command", out JsonElement command)
                        ? command.GetString() ?? string.Empty
                        : string.Empty;
                string error = root.TryGetProperty("error", out JsonElement errorElement)
                    ? errorElement.GetString() ?? "Invalid Kubernetes command."
                    : "Invalid Kubernetes command.";
                string kind = root.TryGetProperty("error_kind", out JsonElement kindElement)
                    ? kindElement.GetString() ?? "invalid_operation"
                    : "invalid_operation";
                throw kind switch
                {
                    "argument" => new ArgumentException(error, nameof(args)),
                    "out_of_range" => new ArgumentOutOfRangeException(nameof(args), error),
                    "not_supported" => new NotSupportedException(error),
                    _ => new InvalidOperationException(error)
                };
            }
            finally { FreeStringNative(native); }
        }
        finally
        {
            Marshal.FreeCoTaskMem(argsNative);
            Marshal.FreeCoTaskMem(operationNative);
        }
    }

    public static IReadOnlyList<T> K8sParseList<T>(string kind, string? input, object? options = null)
    {
        nint kindNative = AllocateUtf8(kind);
        nint inputNative = AllocateUtf8(input);
        nint optionsNative = AllocateUtf8(JsonSerializer.Serialize(options ?? new { }));
        try
        {
            nint native = K8sParseNative(kindNative, inputNative, optionsNative);
            if (native == nint.Zero) throw new InvalidOperationException($"The Rust core has no Kubernetes parser named {kind}.");
            try
            {
                string json = Marshal.PtrToStringUTF8(native) ?? "[]";
                return JsonSerializer.Deserialize<List<T>>(json, K8sJsonOptions) ?? [];
            }
            finally { FreeStringNative(native); }
        }
        finally
        {
            Marshal.FreeCoTaskMem(optionsNative);
            Marshal.FreeCoTaskMem(inputNative);
            Marshal.FreeCoTaskMem(kindNative);
        }
    }

    public static T? K8sParse<T>(string kind, string? input, object? options = null) where T : class
    {
        nint kindNative = AllocateUtf8(kind);
        nint inputNative = AllocateUtf8(input);
        nint optionsNative = AllocateUtf8(JsonSerializer.Serialize(options ?? new { }));
        try
        {
            nint native = K8sParseNative(kindNative, inputNative, optionsNative);
            if (native == nint.Zero) return null;
            try
            {
                string json = Marshal.PtrToStringUTF8(native) ?? "{}";
                return JsonSerializer.Deserialize<T>(json, K8sJsonOptions);
            }
            finally { FreeStringNative(native); }
        }
        finally
        {
            Marshal.FreeCoTaskMem(optionsNative);
            Marshal.FreeCoTaskMem(inputNative);
            Marshal.FreeCoTaskMem(kindNative);
        }
    }

    public static string? K8sTrimJson(string? input)
    {
        nint inputNative = AllocateUtf8(input);
        try
        {
            nint native = K8sTrimJsonNative(inputNative);
            if (native == nint.Zero) return null;
            try { return Marshal.PtrToStringUTF8(native); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(inputNative); }
    }

    public static bool TryParseK8sQuantity(string? value, out double result)
    {
        nint input = AllocateUtf8(value);
        try { return K8sQuantityParseNative(input, out result) == 0; }
        finally { Marshal.FreeCoTaskMem(input); }
    }

    public static string FormatK8sQuantity(double value, bool bytes)
    {
        nint input = AllocateUtf8(value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        try
        {
            nint native = K8sFormatQuantityNative(input, bytes ? 1 : 0);
            if (native == nint.Zero) return bytes ? "0 B" : "0";
            try { return Marshal.PtrToStringUTF8(native) ?? (bytes ? "0 B" : "0"); }
            finally { FreeStringNative(native); }
        }
        finally { Marshal.FreeCoTaskMem(input); }
    }

    private static readonly JsonSerializerOptions K8sJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static string Version
    {
        get
        {
            nint native = CoreVersionNative();
            if (native == nint.Zero)
                return "unknown";

            try
            {
                return Marshal.PtrToStringUTF8(native) ?? "unknown";
            }
            finally
            {
                FreeStringNative(native);
            }
        }
    }
}
