using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class RemoteActionCommandsTests
{
    [Fact]
    public void LogFollowCommands_QuoteInputAndMergeStderr()
    {
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.JournalFollow("ssh.service; rm -rf /"));
        string cmd = RemoteActionCommands.JournalFollow("ssh.service");
        Assert.StartsWith("exec 2>&1;", cmd);
        Assert.Contains("-u 'ssh.service'", cmd);
        Assert.Contains("-f", RemoteActionCommands.DockerLogsFollow("web"));
    }

    [Fact]
    public void SystemdControl_RejectsUnknownVerbs()
    {
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.SystemdControl("ssh.service", "mask; reboot"));
        Assert.Contains("systemctl stop 'ssh.service'", RemoteActionCommands.SystemdControl("ssh.service", "stop"));
    }

    [Fact]
    public void ShellQuote_EscapesSingleQuotesSafely()
    {
        string quoted = RemoteActionCommands.ShellQuote("foo'bar;rm -rf /");
        Assert.Equal("'foo'\"'\"'bar;rm -rf /'", quoted);
    }

    [Fact]
    public void SystemdTriggerServiceAsync_MapsTimerToService()
    {
        string cmd = RemoteActionCommands.SystemdTriggerServiceAsync("restic-backup.timer");
        Assert.Contains("systemctl start --no-block 'restic-backup.service'", cmd);
    }

    [Fact]
    public void CronJobRunNow_HandlesPeriodicScriptsAndCrontabEntries()
    {
        CronJobInfo periodic = new("/etc/cron.daily", "@daily", "root", "apt-compat");
        string periodicCmd = RemoteActionCommands.CronJobRunNow(periodic);
        Assert.Contains("'/etc/cron.daily/apt-compat'", periodicCmd);

        CronJobInfo userJob = new("/etc/cron.d/custom", "0 4 * * *", "www-data", "/usr/bin/php /var/www/cron.php");
        string userCmd = RemoteActionCommands.CronJobRunNow(userJob);
        Assert.Contains("su -s /bin/sh -c '/usr/bin/php /var/www/cron.php' -- 'www-data'", userCmd);
    }

    [Fact]
    public void ValidateToken_RejectsNewlines()
    {
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.DockerRestart("gitea\nrm -rf /"));
    }

    [Fact]
    public void ServerCheckUpdates_ends_with_success_even_when_no_reboot_is_pending()
    {
        string cmd = RemoteActionCommands.ServerCheckUpdates();
        Assert.Contains("apt-get update", cmd);
        Assert.Contains("apt-get update reported an error", cmd);
        Assert.EndsWith("true", cmd.TrimEnd(), StringComparison.Ordinal);
    }
}
