using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class LocalUploadPlannerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "opsdesk-upload-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void BuildPlan_plans_standalone_files_and_mixed_nested_folders_in_top_down_order()
    {
        Directory.CreateDirectory(_root);
        string standalone = Path.Combine(_root, "readme.txt");
        File.WriteAllText(standalone, "hello");

        string folder = Path.Combine(_root, "site");
        string subAssets = Path.Combine(folder, "assets");
        string emptyLeaf = Path.Combine(folder, "empty-leaf");
        Directory.CreateDirectory(subAssets);
        Directory.CreateDirectory(emptyLeaf);

        File.WriteAllText(Path.Combine(folder, "index.html"), "<h1>Hi</h1>");
        File.WriteAllText(Path.Combine(subAssets, "app.css"), "body{}");

        LocalUploadPlan plan = LocalUploadPlanner.BuildPlan([standalone, folder, Path.Combine(_root, "missing.txt")]);

        Assert.Equal(1, plan.RootFileCount);
        Assert.Equal(1, plan.RootFolderCount);
        Assert.Equal(3, plan.Files.Count);
        Assert.Equal(
            new[] { "readme.txt", "site/index.html", "site/assets/app.css" },
            plan.Files.Select(f => f.RelativeUnixPath).ToArray());

        long expectedBytes = new FileInfo(standalone).Length
            + new FileInfo(Path.Combine(folder, "index.html")).Length
            + new FileInfo(Path.Combine(subAssets, "app.css")).Length;
        Assert.Equal(expectedBytes, plan.TotalBytes);

        // Parent "site" precedes child directories
        Assert.Equal(new[] { "site", "site/assets", "site/empty-leaf" }, plan.RelativeDirectories);

        IReadOnlyList<string> emptyLeaves = LocalUploadPlanner.FindLeafEmptyDirectories(plan);
        Assert.Equal(["site/empty-leaf"], emptyLeaves);
    }

    [Fact]
    public void FindLeafEmptyDirectories_handles_nested_empty_chains_returning_only_deepest_leaf()
    {
        string outer = Path.Combine(_root, "empty-root");
        string inner = Path.Combine(outer, "nested");
        Directory.CreateDirectory(inner);

        LocalUploadPlan plan = LocalUploadPlanner.BuildPlan([outer]);

        Assert.Empty(plan.Files);
        Assert.Equal(1, plan.RootFolderCount);
        Assert.Equal(["empty-root", "empty-root/nested"], plan.RelativeDirectories);
        Assert.Equal(["empty-root/nested"], LocalUploadPlanner.FindLeafEmptyDirectories(plan));
    }
}
