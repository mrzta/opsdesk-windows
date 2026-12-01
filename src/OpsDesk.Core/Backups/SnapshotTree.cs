using System.Text;
using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

public enum SnapshotNodeKind
{
    Struct,
    File,
    Symlink
}

public sealed record SnapshotNode(
    SnapshotNodeKind Kind,
    string Path,
    long Size,
    DateTimeOffset? Mtime)
{
    public bool IsFile => Kind == SnapshotNodeKind.File;
}

public sealed record SnapshotTreeResult(
    IReadOnlyList<SnapshotNode> Nodes,
    bool Truncated,
    long FileBytes,
    long InputBytes,
    int IgnoredLines)
{
    public int Count => Nodes.Count;
    public long TotalSize => FileBytes;
}

public sealed record SnapshotTreeLimits
{
    public int MaxNodes { get; init; } = 10_000;
    public long MaxInputBytes { get; init; } = 8L * 1024 * 1024;
    public long MaxFileBytes { get; init; } = 64L * 1024 * 1024 * 1024;
}

/// <summary>Bounded parsing and directory browsing for restic's JSON-lines snapshot tree.</summary>
public static class SnapshotTree
{
    public static SnapshotTreeResult Parse(string? output, SnapshotTreeLimits? limits = null)
    {
        limits ??= new SnapshotTreeLimits();
        return ParseCore(output ?? "", limits);
    }

    /// <summary>The maxBytes overload bounds the summed size of regular files.</summary>
    public static SnapshotTreeResult Parse(string? output, int maxNodes, long maxBytes) =>
        Parse(output, new SnapshotTreeLimits { MaxNodes = maxNodes, MaxFileBytes = maxBytes });

    public static SnapshotTreeResult Parse(string? output, int maxNodes, long maxInputBytes, long maxFileBytes) =>
        Parse(output, new SnapshotTreeLimits
        {
            MaxNodes = maxNodes,
            MaxInputBytes = maxInputBytes,
            MaxFileBytes = maxFileBytes
        });

    public static string BuildDirectoryCommand(
        string planName,
        string snapshotId,
        string directory,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        BackupRestoreCommands.ListFiles(planName, snapshotId, directory, elevation);

    private static SnapshotTreeResult ParseCore(string output, SnapshotTreeLimits limits)
    {
        if (limits.MaxNodes <= 0) throw new ArgumentOutOfRangeException(nameof(limits), "MaxNodes must be positive.");
        if (limits.MaxInputBytes <= 0) throw new ArgumentOutOfRangeException(nameof(limits), "MaxInputBytes must be positive.");
        if (limits.MaxFileBytes < 0) throw new ArgumentOutOfRangeException(nameof(limits), "MaxFileBytes cannot be negative.");

        long inputBytes = Encoding.UTF8.GetByteCount(output);
        int prefixLength = inputBytes <= limits.MaxInputBytes
            ? output.Length
            : Utf8PrefixWithinBudget(output, limits.MaxInputBytes);
        bool truncated = prefixLength < output.Length;
        List<SnapshotNode> nodes = [];
        long fileBytes = 0;
        int ignoredLines = 0;
        int position = 0;

        while (position < prefixLength && nodes.Count < limits.MaxNodes)
        {
            int newline = output.IndexOf('\n', position);
            int lineEnd = newline < 0 || newline > prefixLength ? prefixLength : newline;
            ReadOnlySpan<char> line = output.AsSpan(position, lineEnd - position).Trim();
            position = newline < 0 || newline > prefixLength ? prefixLength : newline + 1;
            if (line.IsEmpty) continue;

            SnapshotNode? node = ParseLine(line);
            if (node is null)
            {
                ignoredLines++;
                continue;
            }

            if (node.IsFile && node.Size > limits.MaxFileBytes - fileBytes)
            {
                truncated = true;
                break;
            }

            nodes.Add(node);
            if (node.IsFile) fileBytes += node.Size;
        }

        // Reaching a bound is truncation only when another complete node remains.
        if (!truncated && nodes.Count >= limits.MaxNodes && HasFurtherNode(output, position, prefixLength))
            truncated = true;

        return new SnapshotTreeResult([.. nodes], truncated, fileBytes, inputBytes, ignoredLines);
    }

    private static bool HasFurtherNode(string output, int position, int prefixLength)
    {
        while (position < prefixLength)
        {
            int newline = output.IndexOf('\n', position);
            int lineEnd = newline < 0 || newline > prefixLength ? prefixLength : newline;
            ReadOnlySpan<char> line = output.AsSpan(position, lineEnd - position).Trim();
            if (!line.IsEmpty && ParseLine(line) is not null) return true;
            position = newline < 0 || newline > prefixLength ? prefixLength : newline + 1;
        }

        return false;
    }

    private static SnapshotNode? ParseLine(ReadOnlySpan<char> line)
    {
        if (line.Length < 2 || line[0] != '{') return null;

        try
        {
            using JsonDocument document = JsonDocument.Parse(line.ToString(), new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                MaxDepth = 8
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (root.TryGetProperty("struct_type", out JsonElement structType) &&
                (structType.ValueKind != JsonValueKind.String ||
                 !string.Equals(structType.GetString(), "node", StringComparison.Ordinal)))
                return null;

            SnapshotNodeKind? kind = StringProperty(root, "type") switch
            {
                "struct" or "dir" => SnapshotNodeKind.Struct,
                "file" => SnapshotNodeKind.File,
                "symlink" => SnapshotNodeKind.Symlink,
                _ => null
            };
            if (kind is null) return null;

            string? path = StringProperty(root, "path");
            if (string.IsNullOrEmpty(path) || path.Length > 4096 || !SafePath(path)) return null;

            long size = 0;
            if (root.TryGetProperty("size", out JsonElement sizeElement))
            {
                if (sizeElement.ValueKind != JsonValueKind.Number ||
                    !sizeElement.TryGetInt64(out size) || size < 0)
                    return null;
            }
            else if (kind != SnapshotNodeKind.Struct)
            {
                return null;
            }

            DateTimeOffset? mtime = null;
            if (root.TryGetProperty("mtime", out JsonElement mtimeElement) &&
                mtimeElement.ValueKind == JsonValueKind.String &&
                mtimeElement.TryGetDateTimeOffset(out DateTimeOffset parsed))
                mtime = parsed;

            return new SnapshotNode(kind.Value, path, size, mtime);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? StringProperty(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static bool SafePath(string path) =>
        path.StartsWith('/') && !path.Any(char.IsControl) && !BackupSliceText.HasTraversal(path);

    private static int Utf8PrefixWithinBudget(string output, long maxBytes)
    {
        int low = 0;
        int high = output.Length;
        while (low < high)
        {
            int middle = low + ((high - low + 1) / 2);
            if (Encoding.UTF8.GetByteCount(output.AsSpan(0, middle)) <= maxBytes) low = middle;
            else high = middle - 1;
        }

        return low;
    }
}

internal static class BackupSliceText
{
    public static string Lf(string value) => value.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

    public static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    public static bool HasTraversal(string path)
    {
        string current = path;
        for (int pass = 0; pass < 4; pass++)
        {
            if (current.Any(char.IsControl)) return true;
            foreach (string segment in current.Replace('\\', '/').Split('/'))
                if (segment.Trim() == "..") return true;

            string decoded;
            try { decoded = Uri.UnescapeDataString(current); }
            catch (UriFormatException) { return true; }
            if (string.Equals(decoded, current, StringComparison.Ordinal)) return false;
            current = decoded;
        }

        return true;
    }
}
