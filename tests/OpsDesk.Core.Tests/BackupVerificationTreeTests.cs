using System.Text.Json;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupVerificationTreeTests
{
    [Fact]
    public void SnapshotTree_ToleratesNoiseAndMalformedLines()
    {
        string output = string.Join('\n',
            "warning: repository is being checked",
            "not json",
            Node("struct", "/", 0),
            "{\"type\":\"file\"}",
            Node("file", "/etc/hosts", 12, "2026-11-29T01:02:03Z"),
            Node("symlink", "/etc/localtime", 19),
            "[]",
            Node("file", "/var/lib/app/data.db", 1024));

        SnapshotTreeResult tree = SnapshotTree.Parse(output);

        Assert.Equal(4, tree.Count);
        Assert.Equal(SnapshotNodeKind.Struct, tree.Nodes[0].Kind);
        Assert.Equal(SnapshotNodeKind.File, tree.Nodes[1].Kind);
        Assert.Equal(SnapshotNodeKind.Symlink, tree.Nodes[2].Kind);
        Assert.Equal(new DateTimeOffset(2026, 11, 29, 1, 2, 3, TimeSpan.Zero), tree.Nodes[1].Mtime);
        Assert.Equal(1036, tree.FileBytes);
        Assert.Equal(4, tree.IgnoredLines);
        Assert.False(tree.Truncated);
    }

    [Theory]
    [InlineData("/../etc/passwd")]
    [InlineData("/safe/%2e%2e/etc/passwd")]
    [InlineData("/safe/%252e%252e/etc/passwd")]
    [InlineData("/safe\\..\\etc\\passwd")]
    [InlineData("relative/path")]
    [InlineData("/safe/\nfile")]
    [InlineData("/safe/\0file")]
    [InlineData("/safe/\tfile")]
    [InlineData("/safe/%00file")]
    public void SnapshotTree_RejectsTraversalRelativePathsAndControls(string path)
    {
        SnapshotTreeResult tree = SnapshotTree.Parse(Node("file", path, 1));
        Assert.Empty(tree.Nodes);
        Assert.Equal(1, tree.IgnoredLines);
    }

    [Fact]
    public void SnapshotTree_RejectsBadSizesAndUnsupportedNodes()
    {
        string output = string.Join('\n',
            "{\"type\":\"file\",\"path\":\"/a\",\"size\":-1}",
            "{\"type\":\"file\",\"path\":\"/b\",\"size\":9223372036854775808}",
            "{\"type\":\"file\",\"path\":\"/c\"}",
            "{\"type\":\"socket\",\"path\":\"/d\",\"size\":0}",
            "{\"struct_type\":\"snapshot\",\"type\":\"file\",\"path\":\"/e\",\"size\":1}",
            Node("file", "/good", 7, "not-a-time"));

        SnapshotTreeResult tree = SnapshotTree.Parse(output);
        SnapshotNode node = Assert.Single(tree.Nodes);
        Assert.Equal("/good", node.Path);
        Assert.Null(node.Mtime);
        Assert.Equal(5, tree.IgnoredLines);
    }

    [Fact]
    public void SnapshotTree_NodeAndFileByteBoundsTruncate()
    {
        string nodes = string.Join('\n', Node("file", "/a", 4), Node("file", "/b", 4), Node("file", "/c", 4));
        SnapshotTreeResult byCount = SnapshotTree.Parse(nodes, new SnapshotTreeLimits { MaxNodes = 2 });
        Assert.Equal(2, byCount.Count);
        Assert.True(byCount.Truncated);

        SnapshotTreeResult byBytes = SnapshotTree.Parse(nodes, maxNodes: 10, maxBytes: 5);
        Assert.Single(byBytes.Nodes);
        Assert.Equal(4, byBytes.FileBytes);
        Assert.True(byBytes.Truncated);

        SnapshotTreeResult exact = SnapshotTree.Parse(nodes, maxNodes: 3, maxBytes: 12);
        Assert.Equal(3, exact.Count);
        Assert.False(exact.Truncated);
    }

    [Fact]
    public void SnapshotTree_InputByteBoundTruncatesWithoutPartialNodes()
    {
        string output = "noise\n" + Node("file", "/etc/hosts", 12) + "\n" + Node("file", "/tail", 1);
        SnapshotTreeResult tree = SnapshotTree.Parse(output, maxNodes: 10, maxInputBytes: 12, maxFileBytes: 100);
        Assert.Empty(tree.Nodes);
        Assert.True(tree.Truncated);
        Assert.True(tree.InputBytes > 12);
    }

    [Fact]
    public void SnapshotTree_InvalidBoundsAndDirectoryBuilder()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => SnapshotTree.Parse("", maxNodes: 0, maxBytes: 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => SnapshotTree.Parse("", maxNodes: 1, maxBytes: -1));
        string command = SnapshotTree.BuildDirectoryCommand("nightly", "abc123", "/var/www");
        Assert.Contains("restic ls 'abc123' --json '/var/www'", command);
        Assert.DoesNotContain("'/var/www' '/etc'", command);
        Assert.Throws<ArgumentException>(() => SnapshotTree.BuildDirectoryCommand("nightly", "abc123", "/var/../etc"));
    }

    private static string Node(string type, string path, long size = 1, string? mtime = "2026-11-29T01:02:03Z") =>
        JsonSerializer.Serialize(new { struct_type = "node", type, path, size, mtime });
}
