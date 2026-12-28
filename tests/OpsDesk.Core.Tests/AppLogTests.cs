using OpsDesk.Core.Logging;
using Xunit;

namespace OpsDesk.Core.Tests;

[CollectionDefinition("AppLogStatics", DisableParallelization = true)]
public sealed class AppLogStaticsCollection;

[Collection("AppLogStatics")]
public class AppLogTests
{
    [Theory]
    [InlineData("password=hunter2 next", "password=*** next")]
    [InlineData("login with Token: abc123xyz", "login with Token: ***")]
    [InlineData("AWS_SECRET_ACCESS_KEY='abcd1234'", "AWS_SECRET_ACCESS_KEY=***")]
    [InlineData("key AKIAIOSFODNN7EXAMPLE used", "key *** used")]
    public void Redact_MasksCredentials(string input, string expected)
    {
        string result = LogRedactor.Redact(input);
        Assert.StartsWith(expected, result);
        Assert.DoesNotContain("hunter2", result);
        Assert.DoesNotContain("abcd1234", result);
    }

    [Fact]
    public void Redact_MasksPrivateKeyAndLongBlobs()
    {
        string key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----";
        Assert.DoesNotContain("AAAA", LogRedactor.Redact("x " + key));
        Assert.DoesNotContain(new string('A', 250), LogRedactor.Redact("blob " + new string('A', 250)));
    }

    [Fact]
    public void Redact_KeepsOrdinaryText() => Assert.Equal("Restart nginx on us: ok (120 ms)", LogRedactor.Redact("Restart nginx on us: ok (120 ms)"));

    [Theory]
    [InlineData("restic password hunter2 failed", "hunter2")]
    [InlineData("account_key=K001abcDEF123ghiJKL456mnoPQR789stu", "K001abc")]
    [InlineData("B2_ACCOUNT_KEY: K001abcDEF123ghiJKL456mnoPQR789stu", "K001abc")]
    [InlineData("RESTIC_PASSWORD=s3cret-value", "s3cret")]
    [InlineData("key ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDhA9", "AAAAB3NzaC1")]
    [InlineData("cred 3f9Zq81KxT0mVbN72LpWd5RcYe4HsAu6GjQ1oXiZ9", "3f9Zq81KxT0m")]
    public void Redact_MasksSpaceSeparatedAndProviderSecrets(string input, string secret) =>
        Assert.DoesNotContain(secret, LogRedactor.Redact(input));

    [Theory]
    [InlineData("password is required for user root")]
    [InlineData("sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 ok")]
    public void Redact_KeepsProseAndDigests(string text) => Assert.Equal(text, LogRedactor.Redact(text));

    [Theory]
    [InlineData(EventLogMode.Off, AppLogLevel.Error, false)]
    [InlineData(EventLogMode.ErrorsOnly, AppLogLevel.Warning, false)]
    [InlineData(EventLogMode.ErrorsOnly, AppLogLevel.Error, true)]
    [InlineData(EventLogMode.WarningsAndErrors, AppLogLevel.Info, false)]
    [InlineData(EventLogMode.WarningsAndErrors, AppLogLevel.Warning, true)]
    [InlineData(EventLogMode.Everything, AppLogLevel.Info, true)]
    [InlineData(EventLogMode.Everything, AppLogLevel.Debug, false)]
    public void EventLogFilter(EventLogMode mode, AppLogLevel level, bool expected) =>
        Assert.Equal(expected, AppLog.ShouldReachEventLog(mode, level));

    private sealed class Capture : ILogSink
    {
        public List<(AppLogLevel Level, int Id, string Message)> Items { get; } = [];
        public void Write(DateTimeOffset time, AppLogLevel level, string category, int eventId, string message) => Items.Add((level, eventId, message));
    }

    [Fact]
    public void AppLog_RoutesBySettings_AndRedacts()
    {
        var file = new Capture();
        var ev = new Capture();
        AppLog.Configure(file, ev, new LogSettings { EventLog = EventLogMode.WarningsAndErrors });
        try
        {
            AppLog.Info("t", 1, "hello password=abc");
            AppLog.Warn("t", 2, "careful");
            Assert.Equal(2, file.Items.Count);
            Assert.DoesNotContain("abc", file.Items[0].Message);
            Assert.Single(ev.Items);
            Assert.Equal(2, ev.Items[0].Id);
        }
        finally
        {
            AppLog.Configure(null, null, new LogSettings());
        }
    }

    [Fact]
    public void FileLogSink_WritesDailyFile_AndPrunesOld()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-log-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string old = Path.Combine(dir, "opsdesk-20200101.log");
            File.WriteAllText(old, "x");
            File.SetLastWriteTime(old, DateTime.Now.AddDays(-60));

            new FileLogSink(dir, 14).Write(DateTimeOffset.Now, AppLogLevel.Error, "cat", 1900, "boom\nline2");

            // Pruning runs off the write path now: wait for it.
            for (int i = 0; i < 100 && File.Exists(old); i++) System.Threading.Thread.Sleep(50);
            string[] files = Directory.GetFiles(dir);
            Assert.Single(files);
            string text = File.ReadAllText(files[0]);
            Assert.Contains("[ERROR  ] cat #1900 boom", text);
            Assert.Contains("    line2", text);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
