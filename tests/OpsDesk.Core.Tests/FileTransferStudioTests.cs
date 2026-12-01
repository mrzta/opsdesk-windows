using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class FileTransferStudioTests
{
    [Theory]
    [InlineData(100, null, ResumeAction.Start, 0)]
    [InlineData(100, 0L, ResumeAction.Start, 0)]
    [InlineData(100, 40L, ResumeAction.Resume, 40)]
    [InlineData(100, 100L, ResumeAction.Skip, 100)]
    [InlineData(100, 150L, ResumeAction.Restart, 0)]
    [InlineData(0, null, ResumeAction.Start, 0)]
    public void ResumePlanner_picks_action(long source, long? part, ResumeAction action, long offset)
    {
        ResumePlan plan = ResumePlanner.Plan(source, part);
        Assert.Equal(action, plan.Action);
        Assert.Equal(offset, plan.Offset);
    }

    [Fact]
    public void PartPath_appends_suffix() => Assert.Equal("/srv/a.iso.part", ResumePlanner.PartPath("/srv/a.iso"));

    [Fact]
    public void PermissionGrid_round_trips_bits()
    {
        int mode = 0;
        mode = PermissionGrid.With(mode, PermissionGrid.Owner, PermissionGrid.Read, true);
        mode = PermissionGrid.With(mode, PermissionGrid.Owner, PermissionGrid.Write, true);
        mode = PermissionGrid.With(mode, PermissionGrid.Owner, PermissionGrid.Execute, true);
        mode = PermissionGrid.With(mode, PermissionGrid.Group, PermissionGrid.Read, true);
        mode = PermissionGrid.With(mode, PermissionGrid.Group, PermissionGrid.Execute, true);
        mode = PermissionGrid.With(mode, PermissionGrid.Other, PermissionGrid.Read, true);
        Assert.Equal("754", FilePermissions.ToOctal(mode));
        Assert.True(PermissionGrid.IsSet(mode, PermissionGrid.Group, PermissionGrid.Execute));
        Assert.False(PermissionGrid.IsSet(mode, PermissionGrid.Other, PermissionGrid.Write));
        Assert.Equal(0b111_101_000, PermissionGrid.With(mode, PermissionGrid.Other, PermissionGrid.Read, false));
        Assert.Throws<ArgumentOutOfRangeException>(() => PermissionGrid.IsSet(mode, 3, 0));
    }

    [Theory]
    [InlineData("755", true)]
    [InlineData("0644", true)]
    [InlineData(" 640 ", true)]
    [InlineData("75", false)]
    [InlineData("12345", false)]
    [InlineData("789", false)]
    [InlineData("u+x", false)]
    [InlineData("", false)]
    public void Mode_validation(string text, bool valid) => Assert.Equal(valid, RemoteFileCommands.TryNormalizeMode(text, out _));

    [Theory]
    [InlineData("www-data", true)]
    [InlineData("deploy:deploy", true)]
    [InlineData(":staff", true)]
    [InlineData("1000:1000", true)]
    [InlineData("", false)]
    [InlineData(":", false)]
    [InlineData("-R", false)]
    [InlineData("a b", false)]
    [InlineData("root;reboot", false)]
    [InlineData("a:b:c", false)]
    [InlineData("$(id)", false)]
    public void Owner_validation(string text, bool valid) => Assert.Equal(valid, RemoteFileCommands.TryNormalizeOwner(text, out _));

    [Fact]
    public void BuildChmod_quotes_path_and_supports_recursive()
    {
        Assert.Equal("chmod 755 -- '/srv/a b'", RemoteFileCommands.BuildChmod("755", "/srv/a b", false));
        Assert.Equal("chmod -R 0750 -- '/srv/it'\"'\"'s'", RemoteFileCommands.BuildChmod("0750", "/srv/it's", true));
        Assert.Throws<ArgumentException>(() => RemoteFileCommands.BuildChmod("755; rm -rf /", "/x", false));
        Assert.Throws<ArgumentException>(() => RemoteFileCommands.BuildChmod("755", "/x\n/y", false));
    }

    [Fact]
    public void BuildChown_validates_and_quotes()
    {
        Assert.Equal("chown -h -R 'app:app' -- '/srv/x'", RemoteFileCommands.BuildChown("app:app", "/srv/x", true));
        Assert.Equal("chown -h 'bob' -- '/srv/x'", RemoteFileCommands.BuildChown("bob", "/srv/x", false));
        Assert.Throws<ArgumentException>(() => RemoteFileCommands.BuildChown("bob; id", "/srv/x", false));
    }

    [Fact]
    public void Sha256Sum_command_and_parser()
    {
        Assert.StartsWith("sha256sum -- '/srv/f' ", RemoteFileCommands.BuildSha256Sum("/srv/f"));
        string hash = new('A', 64);
        Assert.True(RemoteFileCommands.TryParseSha256Sum(hash + "  /srv/f\n", out string parsed));
        Assert.Equal(new string('a', 64), parsed);
        Assert.False(RemoteFileCommands.TryParseSha256Sum("sha256sum: /srv/f: No such file", out _));
        Assert.False(RemoteFileCommands.TryParseSha256Sum("", out _));
    }

    [Theory]
    [InlineData("report.txt", "report.txt")]
    [InlineData("../../evil.dll", "evil.dll")]
    [InlineData("..\\..\\evil.dll", "evil.dll")]
    [InlineData("a:b*c.txt", "a_b_c.txt")]
    [InlineData("..", "download")]
    [InlineData("", "download")]
    public void SafeLocalName_strips_traversal(string remote, string expected) => Assert.Equal(expected, TransferPaths.SafeLocalName(remote));

    [Fact]
    public async Task LocalFolderLister_lists_folders_first_and_hashes()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-studio-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(dir, "zdir"));
        try
        {
            string file = Path.Combine(dir, "a.txt");
            await File.WriteAllTextAsync(file, "abc", TestContext.Current.CancellationToken);

            IReadOnlyList<LocalFileEntry> list = LocalFolderLister.List(dir);
            Assert.Equal("zdir,a.txt", string.Join(",", list.Select(e => e.Name)));
            Assert.Equal(3, list[1].SizeBytes);

            string hash = await LocalFolderLister.Sha256Async(file, null, TestContext.Current.CancellationToken);
            Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Bookmark_store_uses_custom_normalizer()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-bm-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new FileBookmarkStore(path, FileBookmarkStore.NormalizeLocalPath);
            string folder = Path.GetTempPath().TrimEnd('\\', '/');
            Assert.True(store.Toggle(Guid.Empty, folder + Path.DirectorySeparatorChar));
            Assert.Equal(FileBookmarkStore.NormalizeLocalPath(folder), Assert.Single(store.Get(Guid.Empty)));
            Assert.False(store.Toggle(Guid.Empty, folder));
            Assert.Empty(store.Get(Guid.Empty));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
