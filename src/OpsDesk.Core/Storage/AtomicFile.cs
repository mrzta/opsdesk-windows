namespace OpsDesk.Core.Storage;

/// <summary>Crash-safe writes: content goes to a temp file first and then replaces the target in one move.</summary>
public static class AtomicFile
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> PathLocks =
        new(StringComparer.OrdinalIgnoreCase);

    internal static object LockFor(string path) =>
        PathLocks.GetOrAdd(Path.GetFullPath(path), _ => new object());

    public static void WriteAllText(string path, string contents, bool encrypt = true)
    {
        if (encrypt)
        {
            DataVault.WriteAllText(path, contents);
            return;
        }
        WriteRaw(path, contents);
    }

    public static string ReadAllText(string path) => DataVault.ReadAllText(path);

    public static void WriteAllLines(string path, IEnumerable<string> lines) =>
        WriteRaw(path, string.Join(Environment.NewLine, lines) + Environment.NewLine);

    /// <summary>Unique temp file, flushed to disk, then swapped over the target.</summary>
    internal static void WriteRaw(string path, string contents)
    {
        if (ProfileBackup.IsRestoredPath(path)) return;
        lock (LockFor(path))
        {
            string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] bytes = new System.Text.UTF8Encoding(false).GetBytes(contents);
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
                if (File.Exists(path)) File.Replace(tmp, path, null);
                else File.Move(tmp, path, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }
}
