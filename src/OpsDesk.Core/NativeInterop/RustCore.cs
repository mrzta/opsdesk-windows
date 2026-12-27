using System.Runtime.InteropServices;
using System.Text.Json;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.NativeInterop;

internal static class RustCore
{
    private const string LibraryName = "opsdesk_core";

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

    public static string ShellQuote(string value)
    {
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint first = Marshal.StringToCoTaskMemUTF8(cpu1);
        nint second = Marshal.StringToCoTaskMemUTF8(cpu2);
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
        nint input = Marshal.StringToCoTaskMemUTF8(value);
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
        nint input = Marshal.StringToCoTaskMemUTF8(string.Join('\n', lines));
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
        nint input = Marshal.StringToCoTaskMemUTF8(string.Join('\n', lines));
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
        nint input = Marshal.StringToCoTaskMemUTF8(string.Join('\n', lines));
        try
        {
            nint native = ParseDisksNative(input);
            if (native == nint.Zero)
            {
                disks = [];
                return false;
            }

            try
            {
                string json = Marshal.PtrToStringUTF8(native) ?? "[]";
                using JsonDocument document = JsonDocument.Parse(json);
                List<DiskMetric> parsed = [];
                foreach (JsonElement item in document.RootElement.EnumerateArray())
                {
                    parsed.Add(new DiskMetric
                    {
                        FileSystem = item.GetProperty("file_system").GetString() ?? string.Empty,
                        MountPoint = item.GetProperty("mount_point").GetString() ?? "/",
                        TotalBytes = item.GetProperty("total_bytes").GetInt64(),
                        UsedBytes = item.GetProperty("used_bytes").GetInt64(),
                        AvailableBytes = item.GetProperty("available_bytes").GetInt64()
                    });
                }

                disks = parsed;
                return true;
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
