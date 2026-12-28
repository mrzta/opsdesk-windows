using System.Text.Json;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewTransfersTests
{
    [Theory]
    [InlineData(0x180, 600)]
    [InlineData(0x1A0, 640)]
    [InlineData(0x1B4, 664)]
    [InlineData(0x1C0, 700)]
    [InlineData(0x1ED, 755)]
    [InlineData(0x1A4, 644)]
    [InlineData(0xFFFF, 7777)]
    public void SftpPermissions_ConvertsBitmaskToDecimalCodedOctal(int bitmask, int expected) =>
        Assert.Equal((short)expected, SftpPermissions.ToSshNetMode(bitmask));

    [Theory]
    [InlineData("//etc/sudoers")]
    [InlineData("/etc/../etc/sudoers")]
    [InlineData("/etc/./sudoers")]
    [InlineData("/etc//sudoers")]
    public void InstallScript_ValidatesSudoersEvenWhenPathIsNotCanonical(string path)
    {
        Assert.True(SafeConfigEdit.IsProtectedPath(path));
        Assert.Contains("visudo -cf", SafeConfigEdit.BuildInstallScript("/tmp/s", path));
    }

    [Fact]
    public void ProtectedPath_DotDotCannotEscapeIntoProtectedTree() =>
        Assert.True(SafeConfigEdit.IsProtectedPath("/home/me/../../etc/hosts"));

    [Fact]
    public void InstallScript_RefusesSymlinksAndUsesDoubleDash()
    {
        string script = SafeConfigEdit.BuildInstallScript("/tmp/s", "/etc/resolv.conf");
        Assert.Contains("-L '/etc/resolv.conf'", script);
        Assert.Contains("stat -L", script);
        Assert.Contains(" -- '/tmp/s' '/etc/resolv.conf'", script);
    }

    [Fact]
    public void FtpProfile_DoesNotAcceptAnyCertificateByDefault_ButHonoursSavedTrue()
    {
        Assert.False(new FtpProfile().AcceptAnyTlsCertificate);
        Assert.False(JsonSerializer.Deserialize<FtpProfile>("{}")!.AcceptAnyTlsCertificate);
        Assert.True(JsonSerializer.Deserialize<FtpProfile>("{\"AcceptAnyTlsCertificate\":true}")!.AcceptAnyTlsCertificate);
    }

    [Theory]
    [InlineData("", true, false)]
    [InlineData("https://s3.us-west-2.amazonaws.com", true, false)]
    [InlineData("https://s3.example.com", true, true)]
    [InlineData("https://s3.example.com", false, false)]
    public void S3_PathStyleIsOffForStandardAws(string endpoint, bool profileValue, bool expected) =>
        Assert.Equal(expected, AwsS3ClientService.EffectiveForcePathStyle(new S3Profile { EndpointUrl = endpoint, ForcePathStyle = profileValue }));

    [Fact]
    public void UploadPlanner_SkipsUnreadableEntriesAndPlansFolder()
    {
        string root = Path.Combine(Path.GetTempPath(), "opsdesk-plan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "sub"));
        try
        {
            File.WriteAllText(Path.Combine(root, "a.txt"), "x");
            File.WriteAllText(Path.Combine(root, "sub", "b.txt"), "yy");
            LocalUploadPlan plan = LocalUploadPlanner.BuildPlan([root]);
            Assert.Equal(2, plan.Files.Count);
            Assert.Equal(3, plan.TotalBytes);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
