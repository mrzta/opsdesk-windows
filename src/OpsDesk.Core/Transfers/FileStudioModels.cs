using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Transfers;

/// <summary>Unix permission helpers for the SFTP chmod dialog.</summary>
public static class FilePermissions
{
    private const string Rwx = "rwxrwxrwx";

    /// <summary>Parses "-rwxr-xr--", "drwxr-xr-x" or "rwxr-xr-x" (setuid/sticky letters count as executable) into an octal mode.</summary>
    public static bool TryFromSymbolic(string? raw, out int mode)
    {
        mode = 0;
        if (string.IsNullOrWhiteSpace(raw) || raw.Length < 9) return false;
        string nine = raw[^9..];
        for (int i = 0; i < 9; i++)
        {
            char c = nine[i];
            bool special = (i is 2 or 5 && c is 's' or 'S') || (i == 8 && c is 't' or 'T');
            if (c != '-' && c != Rwx[i] && !special) return false;
            // Lowercase s/t mean the execute bit is also set; uppercase S/T mean it is not.
            if (c == Rwx[i] || c is 's' or 't') mode |= 1 << (8 - i);
        }
        return true;
    }

    public static string ToSymbolic(int mode)
    {
        char[] s = new char[9];
        for (int i = 0; i < 9; i++)
            s[i] = (mode & (1 << (8 - i))) != 0 ? Rwx[i] : '-';
        return new string(s);
    }

    /// <summary>Accepts 3 or 4 octal digits (0-7777).</summary>
    public static bool TryParseOctal(string? text, out int mode)
    {
        mode = 0;
        string t = (text ?? string.Empty).Trim();
        if (t.Length is < 3 or > 4 || t.Any(c => c is < '0' or > '7')) return false;
        mode = Convert.ToInt32(t, 8);
        return true;
    }

    public static string ToOctal(int mode) => Convert.ToString(mode & 0xFFF, 8).PadLeft(3, '0');

    /// <summary>Flags the modes that are usually a mistake, so the dialog can warn before applying.</summary>
    public static string? Warning(int mode, bool isDirectory)
    {
        if ((mode & 0b10) != 0) return "World-writable: any user on the server can modify this.";
        if ((mode & 0b100_000_000) == 0 && isDirectory) return "The owner has no read access to this folder.";
        if (isDirectory && (mode & 0b001_000_000) == 0) return "The owner cannot enter this folder (no execute bit).";
        return null;
    }
}

/// <summary>Per-profile remembered remote directories, stored in file-bookmarks.json.</summary>
public sealed class FileBookmarkStore
{
    private readonly string _path;
    private readonly Lock _gate = new();

    private readonly Func<string, string> _normalize;

    /// <param name="normalize">Path normaliser; defaults to remote (POSIX) normalisation. The local pane passes a Windows-aware one.</param>
    public FileBookmarkStore(string? path = null, Func<string, string>? normalize = null)
    {
        _path = path ?? AppDataPaths.Combine("file-bookmarks.json");
        _normalize = normalize ?? UnifiedFileTransferService.NormalizePath;
    }

    /// <summary>Local Windows folders: full path without a trailing separator (drive roots keep theirs).</summary>
    public static string NormalizeLocalPath(string path)
    {
        string full = Path.GetFullPath(path.Trim());
        string root = Path.GetPathRoot(full) ?? string.Empty;
        return full.Length > root.Length ? full.TrimEnd('\\', '/') : full;
    }

    public IReadOnlyList<string> Get(Guid profileId)
    {
        lock (_gate)
            return Load().TryGetValue(profileId.ToString("N"), out List<string>? list) ? [.. list] : [];
    }

    /// <summary>Adds the path, or removes it if already bookmarked. Returns true when it is bookmarked afterwards.</summary>
    public bool Toggle(Guid profileId, string path)
    {
        string norm = _normalize(path);
        lock (_gate)
        {
            Dictionary<string, List<string>> all = Load();
            string key = profileId.ToString("N");
            if (!all.TryGetValue(key, out List<string>? list)) all[key] = list = [];
            bool added = !list.Remove(norm);
            if (added) list.Add(norm);
            Save(all);
            return added;
        }
    }

    private Dictionary<string, List<string>> Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), BookmarksJsonContext.Default.DictionaryStringListString) ?? [];
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return [];
    }

    private void Save(Dictionary<string, List<string>> all)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(all, BookmarksJsonContext.Default.DictionaryStringListString));
    }
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(Dictionary<string, List<string>>))]
internal sealed partial class BookmarksJsonContext : JsonSerializerContext;
