using System.Text.Json.Nodes;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AuditStorageTests
{
    [Fact]
    public void StripSecrets_FailsClosedOnInvalidJson()
    {
        Assert.Throws<InvalidDataException>(() => ProfileBackup.StripSecrets("{ not json"));
    }

    [Fact]
    public void Import_RejectsOutOfRangeIterations()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string backup = Path.Combine(dir, "b" + ProfileBackup.Extension);
            var env = new JsonObject
            {
                ["version"] = 1,
                ["iterations"] = 1,
                ["salt"] = Convert.ToBase64String(new byte[16]),
                ["nonce"] = Convert.ToBase64String(new byte[12]),
                ["tag"] = Convert.ToBase64String(new byte[16]),
                ["data"] = Convert.ToBase64String(new byte[4])
            };
            File.WriteAllText(backup, env.ToJsonString());
            Assert.Throws<InvalidDataException>(() => ProfileBackup.Import(backup, dir, "passphrase1"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task AtomicFile_ConcurrentWritesLeaveValidFile()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "x.json");
            await Task.WhenAll(Enumerable.Range(0, 20).Select(i =>
                Task.Run(() => AtomicFile.WriteAllText(path, $"{{\"n\":{i}}}", encrypt: false), TestContext.Current.CancellationToken)));
            Assert.StartsWith("{\"n\":", File.ReadAllText(path));
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        }
        finally { Directory.Delete(dir, true); }
    }
}
