using OpsDesk.Core.Backups;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupRestoreTests
{
    [Theory]
    [InlineData("")]
    [InlineData("Bad Name")]
    [InlineData("UPPER")]
    [InlineData("a/b")]
    [InlineData("-lead")]
    [InlineData("a;rm")]
    public void InvalidPlanNames_Rejected(string name)
    {
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ValidatePlanName(name));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ListFiles(name, "latest", "/"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.SnapshotLs(name));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile(name, "latest", "/etc/hosts", "/tmp/restore/hosts"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("ABC123")]
    [InlineData("abc 123")]
    [InlineData("abc!")]
    [InlineData("../etc")]
    public void InvalidSnapshotIds_Rejected(string id)
    {
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ValidateSnapshotId(id));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ListFiles("nightly", id, "/"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("nightly", id, "/etc/hosts", "/tmp/restore/hosts"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("relative/path")]
    [InlineData("-etc/hosts")]
    public void InvalidPaths_Rejected(string path)
    {
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ValidateAbsolutePath(path, "Path"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ListFiles("nightly", "latest", path));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("nightly", "latest", path, "/tmp/restore/x"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("nightly", "latest", "/etc/hosts", path));
    }

    [Fact]
    public void RestoreFile_NeverOverwritesSource() =>
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("nightly", "abc123", "/etc/hosts", "/etc/hosts"));

    [Fact]
    public void ListFiles_BuildsResticLs()
    {
        string cmd = BackupRestoreCommands.ListFiles("nightly", "abc123", "/var/www");
        Assert.Contains("restic ls", cmd);
        Assert.Contains("'abc123'", cmd);
        Assert.Contains("'/var/www'", cmd);
        Assert.Contains("--json", cmd);
        Assert.Contains("/etc/opsdesk-backup/nightly/repo.env", cmd);
    }

    [Fact]
    public void SnapshotLs_UsesLatest()
    {
        string cmd = BackupRestoreCommands.SnapshotLs("nightly");
        Assert.Contains("restic ls", cmd);
        Assert.Contains("'latest'", cmd);
        Assert.Contains("'/'", cmd);
        string sub = BackupRestoreCommands.SnapshotLs("nightly", "/etc");
        Assert.Contains("'/etc'", sub);
    }

    [Fact]
    public void RestoreFile_BuildsResticDump_ToTempDir()
    {
        string cmd = BackupRestoreCommands.RestoreFile("nightly", "abc123", "/etc/hosts", "/tmp/opsdesk-restore/hosts");
        Assert.Contains("restic dump", cmd);
        Assert.Contains("'abc123'", cmd);
        Assert.Contains("'/etc/hosts'", cmd);
        Assert.Contains("'/tmp/opsdesk-restore/hosts'", cmd);
        // stdout IS the file content: errors must stay on stderr, not corrupt the file.
        Assert.DoesNotContain("2>&1", cmd.Split("restic dump")[1]);
    }

    [Fact]
    public void Elevation_WrapsCommands()
    {
        string cmd = BackupRestoreCommands.ListFiles("nightly", "latest", "/", OpsDesk.Core.Models.PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("sudo -n", cmd);
    }

    [Theory]
    // 3-2-1 Ready: local + offsite with a fresh success.
    [InlineData(true, true, 1, "3-2-1 Ready", 100)]
    [InlineData(true, true, 36, "3-2-1 Ready", 100)]
    // Stale but present: partial credit, worse with a single target or older data.
    [InlineData(true, true, 37, "Partial", 60)]
    [InlineData(true, true, 100, "Partial", 60)]
    [InlineData(true, false, 1, "Partial", 60)]
    [InlineData(false, true, 1, "Partial", 70)]
    [InlineData(true, false, 100, "Partial", 40)]
    [InlineData(false, true, 100, "Partial", 40)]
    // No success yet, very stale, or no targets: at risk.
    [InlineData(true, true, 200, "At Risk", 20)]
    [InlineData(true, false, 200, "At Risk", 10)]
    [InlineData(false, false, 1, "At Risk", 0)]
    public void Posture_Matrix(bool local, bool offsite, int ageHours, string label, int score)
    {
        PostureBadge badge = BackupRestoreCommands.BackupPosture(local, offsite, TimeSpan.FromHours(ageHours));
        Assert.Equal(label, badge.Label);
        Assert.Equal(score, badge.Score);
    }

    [Fact]
    public void Posture_NeverSucceeded_IsAtRisk()
    {
        Assert.Equal("At Risk", BackupRestoreCommands.BackupPosture(true, true, null).Label);
        Assert.Equal(10, BackupRestoreCommands.BackupPosture(true, true, null).Score);
        Assert.Equal("At Risk", BackupRestoreCommands.BackupPosture(false, false, null).Label);
        Assert.Equal(0, BackupRestoreCommands.BackupPosture(false, false, null).Score);
    }
}
