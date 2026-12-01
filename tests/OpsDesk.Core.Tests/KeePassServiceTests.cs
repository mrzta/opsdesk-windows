using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Secrets;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class KeePassServiceTests : IDisposable
{
    private sealed class FakeProtector : ISecretProtector
    {
        public string? Protect(string? p) => p is null ? null : "enc:" + p;
        public string? Unprotect(string? c) => c?.StartsWith("enc:") == true ? c[4..] : null;
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kp-" + Guid.NewGuid().ToString("N"));

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private KeePassService Create(KeePassRunner runner)
    {
        var svc = new KeePassService(new FakeProtector(), Path.Combine(_dir, "keepass.json"), runner);
        svc.Configure(@"C:\db.kdbx", @"C:\key.keyx", null);
        return svc;
    }

    [Fact]
    public async Task Fetches_password_passing_master_on_stdin_and_caches()
    {
        int calls = 0;
        string? seenStdin = null;
        IReadOnlyList<string>? seenArgs = null;
        var svc = Create((args, stdin, ct) =>
        {
            calls++;
            seenStdin = stdin;
            seenArgs = args;
            return Task.FromResult((0, "s3cret\r\n", ""));
        });
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", false));

        var ct = TestContext.Current.CancellationToken;
        Assert.Equal("s3cret", await svc.GetPasswordAsync("Servers/us", ct));
        Assert.Equal("s3cret", await svc.GetPasswordAsync("Servers/us", ct));

        Assert.Equal(1, calls);
        Assert.Equal("master", seenStdin);
        Assert.Equal(new[] { "show", "-q", "-s", "-a", "Password", "-k", @"C:\key.keyx", "--", @"C:\db.kdbx", "Servers/us" }, seenArgs);
    }

    [Fact]
    public async Task Remembered_master_is_protected_and_reused_without_prompt()
    {
        var svc = Create((a, s, c) => Task.FromResult((0, "x", "")));
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", true));
        await svc.GetPasswordAsync("A", TestContext.Current.CancellationToken);
        Assert.Equal("enc:master", svc.Settings.ProtectedMaster);

        var again = new KeePassService(new FakeProtector(), Path.Combine(_dir, "keepass.json"), (a, s, c) => Task.FromResult((0, "y", "")));
        again.PromptForMaster = _ => throw new InvalidOperationException("should not prompt");
        Assert.Equal("y", await again.GetPasswordAsync("B", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Cancelled_prompt_throws()
    {
        var svc = Create((a, s, c) => Task.FromResult((0, "x", "")));
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(null);
        var ex = await Assert.ThrowsAsync<KeePassException>(() => svc.GetPasswordAsync("A", TestContext.Current.CancellationToken));
        Assert.Contains("cancelled", ex.Message);
    }

    [Fact]
    public async Task Wrong_master_is_reported()
    {
        var svc = Create((a, s, c) => Task.FromResult((1, "", "Error while reading the database: Invalid credentials were provided")));
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("bad", false));
        var ex = await Assert.ThrowsAsync<KeePassException>(() => svc.GetPasswordAsync("A", TestContext.Current.CancellationToken));
        Assert.True(ex.WrongMaster);
    }

    [Fact]
    public void ParseShowOutput_parses_standard_multiline_notes_custom_fields_and_attachments()
    {
        const string sample = """
            Title: web-01
            UserName: ops
            Password: 
            URL: https://example.com
            Notes: line one
            line two
            Uuid: {a0161703-3245-49c1-97f4-cc528527f893}
            Tags: prod
            SSH_Key_Hint: ed25519
            Attachments:
              - id_ed25519.pub (98 bytes)
              - deploy.key (419 bytes)
            """;

        KeePassEntryDetails details = KeePassService.ParseShowOutput("Servers/web-01", sample);
        Assert.Equal("Servers/web-01", details.Path);
        Assert.Equal("web-01", details.Title);
        Assert.Equal("ops", details.UserName);
        Assert.Equal(string.Empty, details.Password);
        Assert.Equal("https://example.com", details.Url);
        Assert.Equal("line one\nline two", details.Notes);
        Assert.Equal("ed25519", details.CustomAttributes["SSH_Key_Hint"]);
        Assert.Equal(2, details.Attachments.Count);
        Assert.Equal("id_ed25519.pub", details.Attachments[0].Name);
        Assert.Equal("98 bytes", details.Attachments[0].SizeDisplay);
    }

    [Fact]
    public async Task ListEntries_filters_empty_sentinel_and_groups()
    {
        var svc = Create((args, stdin, ct) => Task.FromResult((0, "Servers/\n[empty]\nEmptyGroup/[empty]\nRecycle Bin/old\nServers/app\n", "")));
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", false));

        IReadOnlyList<string> entries = await svc.ListEntriesAsync(TestContext.Current.CancellationToken);
        Assert.Equal(["Servers/app"], entries);
        Assert.Equal(["show", "-q", "-s", "--all", "--show-attachments", "-k", @"C:\key.keyx", "--", @"C:\db.kdbx", "Servers/app"], svc.ShowDetailsArgs("Servers/app"));
        Assert.Equal(["attachment-export", "-q", "-k", @"C:\key.keyx", "--", @"C:\db.kdbx", "Servers/app", "key.pem", @"C:\out\key.pem"], svc.ExportAttachmentArgs("Servers/app", "key.pem", @"C:\out\key.pem"));
    }

    [Fact]
    public void ParseExportXml_parses_groups_metadata_attachments_and_ignores_history_and_recycle_bin()
    {
        const string xml = """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <KeePassFile>
              <Meta>
                <RecycleBinUUID>UmVjeWNsZUJpblVVSUQAAA==</RecycleBinUUID>
              </Meta>
              <Root>
                <Group>
                  <Name>Vault</Name>
                  <Entry>
                    <String><Key>Title</Key><Value>RootSecret</Value></String>
                    <String><Key>Password</Key><Value ProtectInMemory="True">s3cret</Value></String>
                  </Entry>
                  <Group>
                    <Name>Servers</Name>
                    <Entry>
                      <String><Key>Title</Key><Value>api/prod</Value></String>
                      <String><Key>UserName</Key><Value>ops</Value></String>
                      <String><Key>Password</Key><Value ProtectInMemory="True"/></String>
                      <String><Key>URL</Key><Value>https://example.com</Value></String>
                      <String><Key>Notes</Key><Value>PEM note</Value></String>
                      <String><Key>SSH_Hint</Key><Value>ed25519</Value></String>
                      <Binary Key="deploy.pub" Ref="0"/>
                      <History>
                        <Entry>
                          <String><Key>Title</Key><Value>OldTitleShouldIgnore</Value></String>
                          <String><Key>Password</Key><Value>oldpass</Value></String>
                        </Entry>
                      </History>
                    </Entry>
                  </Group>
                  <Group>
                    <UUID>UmVjeWNsZUJpblVVSUQAAA==</UUID>
                    <Name>Trash</Name>
                    <Entry>
                      <String><Key>Title</Key><Value>DeletedEntry</Value></String>
                      <String><Key>Password</Key><Value>old</Value></String>
                    </Entry>
                  </Group>
                </Group>
              </Root>
            </KeePassFile>
            """;

        IReadOnlyList<KeePassEntrySummary> parsed = KeePassService.ParseExportXml(xml);
        Assert.Equal(3, parsed.Count);

        KeePassEntrySummary top = Assert.Single(parsed, e => e.Title == "RootSecret");
        Assert.Equal(string.Empty, top.GroupPath);
        Assert.Equal("RootSecret", top.FullPath);
        Assert.True(top.HasPassword);
        Assert.False(top.IsInRecycleBin);

        KeePassEntrySummary api = Assert.Single(parsed, e => e.Title == "api/prod");
        Assert.Equal("Servers", api.GroupPath);
        Assert.Equal("Servers/api/prod", api.FullPath);
        Assert.Equal("ops", api.UserName);
        Assert.Equal("https://example.com", api.Url);
        Assert.False(api.HasPassword);
        Assert.True(api.HasNotes);
        Assert.Equal(1, api.CustomAttributeCount);
        Assert.Equal(["deploy.pub"], api.AttachmentNames);
        Assert.False(api.IsInRecycleBin);

        KeePassEntrySummary trashed = Assert.Single(parsed, e => e.Title == "DeletedEntry");
        Assert.True(trashed.IsInRecycleBin);
    }

    [Fact]
    public async Task ListEntrySummaries_lists_paths_without_exporting_excludes_recycle_bin_and_caches()
    {
        int calls = 0;
        var svc = Create((args, stdin, ct) =>
        {
            calls++;
            Assert.Equal(["ls", "-q", "-R", "-f", "-k", @"C:\key.keyx", "--", @"C:\db.kdbx"], args);
            return Task.FromResult((0, "SSH/\nSSH/Bastion\nRecycle Bin/\nRecycle Bin/Old\n", ""));
        });
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", false));

        var ct = TestContext.Current.CancellationToken;
        IReadOnlyList<KeePassEntrySummary> active = await svc.ListEntrySummariesAsync(includeRecycleBin: false, ct: ct);
        IReadOnlyList<KeePassEntrySummary> all = await svc.ListEntrySummariesAsync(includeRecycleBin: true, ct: ct);

        Assert.Equal(1, calls);
        Assert.Single(active);
        Assert.Equal("SSH/Bastion", active[0].FullPath);
        Assert.Equal(2, all.Count);
    }

    [Fact]
    public async Task ListEntrySummaries_never_calls_export()
    {
        int calls = 0;
        var svc = Create((args, stdin, ct) =>
        {
            calls++;
            Assert.NotEqual("export", args[0]);
            return Task.FromResult((0, "Servers/\nEmptyGroup/[empty]\nServers/db-01\n", ""));
        });
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", false));

        IReadOnlyList<KeePassEntrySummary> list = await svc.ListEntrySummariesAsync(ct: TestContext.Current.CancellationToken);
        Assert.Equal(1, calls);
        KeePassEntrySummary item = Assert.Single(list);
        Assert.Equal("Servers/db-01", item.FullPath);
        Assert.Equal("Servers", item.GroupPath);
        Assert.Equal("db-01", item.Title);
        Assert.Null(item.HasPassword);
    }

    [Fact]
    public async Task UnlockAsync_caches_summaries_and_supports_keyfile_only_no_password()
    {
        int lsCalls = 0;
        var svc = Create((args, stdin, ct) =>
        {
            Assert.Contains("--no-password", args);
            if (args[0] == "ls")
            {
                lsCalls++;
                return Task.FromResult((0, "Deploy\n", ""));
            }
            return Task.FromResult((0, "tok\n", ""));
        });

        var ct = TestContext.Current.CancellationToken;
        (bool ok, string msg) = await svc.UnlockAsync(string.Empty, remember: true, ct: ct);
        Assert.True(ok);
        Assert.True(svc.IsUnlocked);
        Assert.Contains("1 entries", msg);
        Assert.False(svc.Settings.RememberMaster);

        IReadOnlyList<KeePassEntrySummary> summaries = await svc.ListEntrySummariesAsync(ct: ct);
        Assert.Single(summaries);
        Assert.Equal(1, lsCalls);

        Assert.Equal("tok", await svc.GetPasswordAsync("Deploy", ct));
    }

    [Fact]
    public async Task EnsureMaster_from_remembered_dpapi_raises_Changed_event()
    {
        var svc = Create((a, s, c) => Task.FromResult((0, "x", "")));
        svc.PromptForMaster = _ => Task.FromResult<(string, bool)?>(("master", true));
        await svc.GetPasswordAsync("A", TestContext.Current.CancellationToken);

        var again = new KeePassService(new FakeProtector(), Path.Combine(_dir, "keepass.json"), (a, s, c) => Task.FromResult((0, "y", "")));
        int changedCount = 0;
        again.Changed += () => changedCount++;

        Assert.Equal("y", await again.GetPasswordAsync("B", TestContext.Current.CancellationToken));
        Assert.True(again.IsUnlocked);
        Assert.True(changedCount >= 1);
    }
}
