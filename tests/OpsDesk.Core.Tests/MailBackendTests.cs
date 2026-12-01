using OpsDesk.Core.Connectors;
using OpsDesk.Core.Mail;
using OpsDesk.Core.Mail.Backends;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class MailBackendTests
{
    private static DetectedMailBackend DockerDetected(string container = "mailserver") => new(
        MailBackendRegistry.DockerMailserverId, "Docker Mailserver", container,
        null, null, MailBackendRegistry.DockerMailserverCaps, null);

    private static DetectedMailBackend PasswdDetected() => new(
        MailBackendRegistry.PostfixDovecotPasswdId, "Postfix + Dovecot (passwd file)", null,
        "/etc/dovecot/users", "/etc/postfix/virtual",
        MailBackendRegistry.PostfixDovecotPasswdCaps, null);

    // ---------- discovery ----------

    [Fact]
    public void DiscoveryFindsDockerMailserverByImage()
    {
        string output = "@@DOCKER|mailserver|docker-mailserver:latest\n@@DOCKER|web|nginx:1.25\n";
        var found = MailBackendRegistry.ParseDiscovery(output);
        var dms = Assert.Single(found);
        Assert.Equal("docker-mailserver", dms.BackendId);
        Assert.Equal("mailserver", dms.ContainerName);
        Assert.True(dms.Capabilities is { ListAccounts: true, ManageAccounts: true, ChangePassword: true, ManageQuotas: true, SuspendAccounts: true, ManageAliases: true, GenerateDkim: true, ManageQueue: true, ViewLogs: true });
    }

    [Fact]
    public void DiscoveryFindsDockerMailserverByName()
    {
        string output = "@@DOCKER|dms|ghcr.io/docker-mailserver/docker-mailserver:edge\n";
        var found = MailBackendRegistry.ParseDiscovery(output);
        Assert.Equal("dms", Assert.Single(found).ContainerName);
    }

    [Fact]
    public void DiscoveryWebmailContainerDoesNotAddBackend()
    {
        string output = "@@DOCKER|mailserver|docker-mailserver:latest\n@@DOCKER|roundcube|roundcube/roundcubemail:1.6\n";
        var found = MailBackendRegistry.ParseDiscovery(output);
        Assert.Single(found); // discovery stays pure: webmail is flagged in inventory, not here
    }

    [Fact]
    public void DiscoveryFindsPasswdFileBackend()
    {
        string output = "@@MAILCONF|myhostname|mail.example.com\n"
            + "@@MAILCONF|virtual_alias_maps|hash:/etc/postfix/virtual\n"
            + "@@MAILCONF|passdb|passdb {;  driver = passwd-file;  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/users;}\n"
            + "@@SVC|postfix|active\n";
        var found = MailBackendRegistry.ParseDiscovery(output);
        var backend = Assert.Single(found);
        Assert.Equal("postfix-dovecot-passwd", backend.BackendId);
        Assert.Equal("/etc/dovecot/users", backend.AccountsFilePath);
        Assert.Equal("/etc/postfix/virtual", backend.AliasFilePath);
        Assert.True(backend.Capabilities is { ListAccounts: true, ManageAccounts: true, ChangePassword: true, ManageAliases: true, ManageQueue: true, ViewLogs: true });
        Assert.False(backend.Capabilities.ManageQuotas);
        Assert.False(backend.Capabilities.SuspendAccounts);
        Assert.False(backend.Capabilities.GenerateDkim);
    }

    [Fact]
    public void DiscoverySqlPassdbIsGenericReadonly()
    {
        string output = "@@MAILCONF|myhostname|mail.example.com\n"
            + "@@MAILCONF|passdb|passdb {;  driver = mysql;  connect = host=db dbname=mail;}\n";
        var found = MailBackendRegistry.ParseDiscovery(output);
        var backend = Assert.Single(found);
        Assert.Equal("generic-readonly", backend.BackendId);
        Assert.NotNull(backend.ReadOnlyNote);
        Assert.True(backend.Capabilities.ViewLogs);
        Assert.True(backend.Capabilities.ManageQueue);
        Assert.False(backend.Capabilities.ManageAccounts);
    }

    [Fact]
    public void DiscoveryFindsStalwartByService()
    {
        var found = MailBackendRegistry.ParseDiscovery("@@SVC|stalwart-mail|active\n");
        var backend = Assert.Single(found);
        Assert.Equal("stalwart", backend.BackendId);
        Assert.True(backend.Capabilities is { ListAccounts: true, ViewLogs: true, ManageQueue: false });
        Assert.False(backend.Capabilities.ManageAccounts);
    }

    [Fact]
    public void DiscoveryFindsStalwartByBinary()
    {
        var found = MailBackendRegistry.ParseDiscovery("@@BIN|stalwart-cli\n");
        Assert.Equal("stalwart", Assert.Single(found).BackendId);
    }

    [Fact]
    public void DiscoveryFindsEximAsGenericReadonly()
    {
        var found = MailBackendRegistry.ParseDiscovery("@@BIN|exim4\n");
        var backend = Assert.Single(found);
        Assert.Equal("generic-readonly", backend.BackendId);
        Assert.NotNull(backend.ReadOnlyNote);
    }

    [Fact]
    public void DiscoveryEmptyWhenNothingFound()
    {
        Assert.Empty(MailBackendRegistry.ParseDiscovery("some noise\n@@SVC|postfix|inactive\n"));
        Assert.Empty(MailBackendRegistry.ParseDiscovery(""));
    }

    [Fact]
    public void DiscoveryProbeIsReadOnlyAndLf()
    {
        string probe = MailBackendRegistry.BuildDiscoveryProbe(PrivilegeEscalationMode.None);
        Assert.DoesNotContain('\r', probe);
        Assert.StartsWith("export LC_ALL=C LANG=C;", probe);
        Assert.Contains("command -v docker", probe);
        Assert.Contains("postconf -h myhostname", probe);
        Assert.Contains("virtual_alias_maps", probe);
        Assert.Contains("doveconf -h passdb", probe);
        Assert.Contains("systemctl is-active", probe);
        Assert.DoesNotContain("postfix check", probe);
    }

    [Fact]
    public void ResolveReturnsAllAdaptersAndThrowsForUnknown()
    {
        Assert.IsType<DockerMailserverBackend>(MailBackendRegistry.Resolve("docker-mailserver"));
        Assert.IsType<PostfixDovecotPasswdBackend>(MailBackendRegistry.Resolve("postfix-dovecot-passwd"));
        Assert.IsType<StalwartMailBackend>(MailBackendRegistry.Resolve("stalwart"));
        Assert.IsType<GenericReadonlyMailBackend>(MailBackendRegistry.Resolve("generic-readonly"));
        Assert.Throws<ArgumentException>(() => MailBackendRegistry.Resolve("sendmail"));
    }

    // ---------- docker-mailserver inventory parsing ----------

    private const string DockerSample =
        "@@ACCT|* alice@example.com ( 12M / 1G ) [1%]\n" +
        "@@ACCT|* bob@example.com ( 0 / ~ )\n" +
        "@@ALIAS|sales@example.com -> alice@example.com, bob@example.com\n" +
        "@@RESTRICT|alice@example.com send\n" +
        "@@QUEUE|{\"queue_name\":\"active\",\"queue_id\":\"A1B2C307\",\"arrival_time\":1700000000,\"message_size\":1234,\"sender\":\"a@example.com\",\"recipients\":[{\"address\":\"b@example.com\",\"delay_reason\":\"connect timeout\"}]}\n" +
        "@@QUEUE|this is not json\n" +
        "@@QUEUE|{\"queue_name\":\"hold\",\"queue_id\":\"D4E5F607\",\"arrival_time\":1700000100,\"message_size\":10,\"sender\":\"\",\"recipients\":[]}\n" +
        "@@HOST|mail.example.com\n" +
        "@@SVC|postfix|RUNNING\n" +
        "@@SVC|dovecot|STOPPED\n" +
        "@@DOCKER|mailserver|docker-mailserver:latest\n" +
        "@@DOCKER|roundcube|roundcube/roundcubemail:1.6\n";

    [Fact]
    public void DockerParsesAccountsWithAndWithoutQuota()
    {
        var inv = new DockerMailserverBackend().ParseInventory(DockerSample, DockerDetected());
        Assert.Equal(2, inv.Accounts.Count);
        MailAccount alice = inv.Accounts.Single(a => a.Email == "alice@example.com");
        Assert.Equal("example.com", alice.Domain);
        Assert.Equal(12L * 1024 * 1024, alice.UsedBytes);
        Assert.Equal(1024L * 1024 * 1024, alice.QuotaBytes);
        Assert.True(alice.SendRestricted);
        Assert.False(alice.ReceiveRestricted);
        MailAccount bob = inv.Accounts.Single(a => a.Email == "bob@example.com");
        Assert.Equal(0, bob.UsedBytes);
        Assert.Null(bob.QuotaBytes);
    }

    [Fact]
    public void DockerParsesAliasList()
    {
        var inv = new DockerMailserverBackend().ParseInventory(DockerSample, DockerDetected());
        Assert.Equal(2, inv.Aliases.Count);
        Assert.Contains(inv.Aliases, a => a is { Source: "sales@example.com", Destination: "alice@example.com" });
        Assert.Contains(inv.Aliases, a => a is { Source: "sales@example.com", Destination: "bob@example.com" });
    }

    [Fact]
    public void DockerParsesQueueSkippingBadLines()
    {
        var inv = new DockerMailserverBackend().ParseInventory(DockerSample, DockerDetected());
        Assert.Equal(2, inv.Queue.Count);
        Assert.Equal("A1B2C307", inv.Queue[0].QueueId);
        Assert.Equal("b@example.com", Assert.Single(inv.Queue[0].Recipients));
        Assert.Equal("connect timeout", inv.Queue[0].Reason);
        Assert.False(inv.Queue[0].IsHeld);
        Assert.True(inv.Queue[1].IsHeld);
    }

    [Fact]
    public void DockerQueueIsCappedAt200()
    {
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < 250; i++)
            sb.Append("@@QUEUE|{\"queue_name\":\"active\",\"queue_id\":\"AB12CD")
              .Append(i.ToString("X4")).Append("\",\"arrival_time\":1700000000,\"message_size\":1,\"sender\":\"\",\"recipients\":[]}\n");
        var inv = new DockerMailserverBackend().ParseInventory(sb.ToString(), DockerDetected());
        Assert.Equal(200, inv.Queue.Count);
    }

    [Fact]
    public void DockerParsesSupervisorctlAndWebmail()
    {
        var inv = new DockerMailserverBackend().ParseInventory(DockerSample, DockerDetected());
        Assert.Contains(inv.Services, s => s is { Name: "postfix", Active: true });
        Assert.Contains(inv.Services, s => s is { Name: "dovecot", Active: false });
        Assert.True(inv.WebmailDetected);
        Assert.Equal("mail.example.com", inv.MailHostname);
        Assert.Contains("example.com", inv.Domains);
    }

    [Fact]
    public void DockerParsesPublicDkimTxt()
    {
        string b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("v=DKIM1; k=rsa; p=MIIBdata"));
        var inv = new DockerMailserverBackend().ParseInventory(
            $"@@DKIM|/tmp/docker-mailserver/opendkim/keys/example.com/mail.txt|{b64}\n", DockerDetected());
        DkimKeyInfo key = Assert.Single(inv.LocalDkimKeys);
        Assert.Equal("example.com", key.Domain);
        Assert.Equal("mail", key.Selector);
        Assert.Contains("v=DKIM1", key.PublicKeyTxt);
    }

    // ---------- postfix/dovecot inventory parsing ----------

    [Fact]
    public void PostfixProbeExtractsUsernamesOnly()
    {
        string probe = new PostfixDovecotPasswdBackend().BuildInventoryProbe(PasswdDetected(), PrivilegeEscalationMode.None);
        Assert.Contains("cut -d: -f1", probe);
        Assert.DoesNotContain("-f2", probe);
        Assert.DoesNotContain(".private", probe);
        Assert.DoesNotContain('\r', probe);
    }

    [Fact]
    public void PostfixParsesAccountsAndQuota()
    {
        string output = "@@ACCT|alice@example.com\n@@ACCT|bob\n"
            + "@@HOST|mail.example.com\n"
            + "@@QUOTA|alice@example.com User quota STORAGE 1234 102400 1\n"
            + "@@ALIAS|support@example.com alice@example.com\n"
            + "@@ALIAS|# comment line\n@@ALIAS|\n"
            + "@@SVC|postfix|active\n@@SVC|dovecot|active\n";
        var inv = new PostfixDovecotPasswdBackend().ParseInventory(output, PasswdDetected());
        Assert.Equal(2, inv.Accounts.Count);
        MailAccount alice = inv.Accounts.Single(a => a.Email == "alice@example.com");
        Assert.Equal(1234L * 1024, alice.UsedBytes);
        Assert.Equal(102400L * 1024, alice.QuotaBytes);
        Assert.Contains(inv.Accounts, a => a.Email == "bob@mail.example.com");
        Assert.Contains(inv.Aliases, a => a is { Source: "support@example.com", Destination: "alice@example.com" });
        Assert.All(inv.Services, s => Assert.True(s.Active));
    }

    // ---------- safety: staged password scripts ----------

    public static TheoryData<string, Func<IMailBackend, DetectedMailBackend, PrivilegeEscalationMode, string>> StagedBuilders =>
        new()
        {
            { "docker-add", (b, d, e) => ((DockerMailserverBackend)b).BuildAddAccountScript(d, "alice@example.com", "Sup3r$ecret-Pw9", "1G", e) },
            { "docker-changepw", (b, d, e) => ((DockerMailserverBackend)b).BuildChangePasswordScript(d, "alice@example.com", "Sup3r$ecret-Pw9", e) },
            { "passwd-add", (b, d, e) => ((PostfixDovecotPasswdBackend)b).BuildAddAccountScript(d, "alice@example.com", "Sup3r$ecret-Pw9", null, e) },
            { "passwd-changepw", (b, d, e) => ((PostfixDovecotPasswdBackend)b).BuildChangePasswordScript(d, "alice@example.com", "Sup3r$ecret-Pw9", e) },
        };

    private static IMailBackend BackendFor(string key, out DetectedMailBackend detected)
    {
        if (key.StartsWith("docker", StringComparison.Ordinal))
        {
            detected = DockerDetected();
            return new DockerMailserverBackend();
        }
        detected = PasswdDetected();
        return new PostfixDovecotPasswdBackend();
    }

    [Theory]
    [MemberData(nameof(StagedBuilders))]
    public void PasswordScriptsAreStagedAndSafe(string key, Func<IMailBackend, DetectedMailBackend, PrivilegeEscalationMode, string> build)
    {
        IMailBackend backend = BackendFor(key, out DetectedMailBackend detected);
        string script = build(backend, detected, PrivilegeEscalationMode.SudoNoPass);
        Assert.True(PrivilegeElevation.IsStaged(script));
        string body = PrivilegeElevation.StagedBody(script);
        Assert.Contains("export LC_ALL=C LANG=C;", body);
        Assert.Contains("--", body);
        Assert.Contains("trap", body);
        Assert.DoesNotContain("PASS", body);
        Assert.DoesNotContain("echo -e", body);
        Assert.DoesNotContain("Sup3r$ecret-Pw9", body); // secret travels base64-encoded only
        Assert.DoesNotContain('\r', body);
    }

    [Fact]
    public void PasswdUpsertUsesDoveadmWithOpensslFallback()
    {
        string script = PrivilegeElevation.StagedBody(new PostfixDovecotPasswdBackend()
            .BuildAddAccountScript(PasswdDetected(), "alice@example.com", "Sup3r$ecret-Pw9", null, PrivilegeEscalationMode.None));
        Assert.Contains("doveadm pw -s SHA512-CRYPT", script);
        Assert.Contains("openssl passwd -6 -stdin", script);
        Assert.Contains(".bak", script);
        Assert.Contains("doveconf -n", script);
    }

    [Fact]
    public void BuildersValidateInputsFirst()
    {
        var docker = new DockerMailserverBackend();
        Assert.Throws<ArgumentException>(() => docker.BuildAddAccountScript(DockerDetected(), "not-an-email", "Sup3r$ecret-Pw9", null, PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => docker.BuildAddAccountScript(DockerDetected(), "a@example.com", "short", null, PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => docker.BuildDeleteQueueItemCommand(DockerDetected(), "bad id!", PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => docker.BuildInventoryProbe(DockerDetected(""), PrivilegeEscalationMode.None));
        var postfix = new PostfixDovecotPasswdBackend();
        Assert.Throws<NotSupportedException>(() => postfix.BuildSetQuotaScript(PasswdDetected(), "a@example.com", "1G", PrivilegeEscalationMode.None));
        Assert.Throws<NotSupportedException>(() => postfix.BuildSuspendAccountScript(PasswdDetected(), "a@example.com", true, PrivilegeEscalationMode.None));
        Assert.Throws<NotSupportedException>(() => postfix.BuildGenerateDkimCommand(PasswdDetected(), "example.com", PrivilegeEscalationMode.None));
        Assert.Throws<NotSupportedException>(() => postfix.BuildDeleteAccountScript(PasswdDetected(), "a@example.com", deleteMaildir: true, PrivilegeEscalationMode.None));
    }

    [Fact]
    public void NoPrivateKeyPathInAnyBuiltCommand()
    {
        var docker = new DockerMailserverBackend();
        var postfix = new PostfixDovecotPasswdBackend();
        var stalwart = new StalwartMailBackend();
        var generic = new GenericReadonlyMailBackend();
        var dd = DockerDetected();
        var pd = PasswdDetected();
        var ro = new DetectedMailBackend("generic-readonly", "Exim", null, null, null,
            MailBackendRegistry.GenericReadonlyCaps, "read-only");
        var st = new DetectedMailBackend("stalwart", "Stalwart", null, null, null,
            MailBackendRegistry.StalwartCaps, "read-only");
        string[] commands =
        [
            docker.BuildInventoryProbe(dd, PrivilegeEscalationMode.None),
            docker.BuildDeleteAccountScript(dd, "a@example.com", true, PrivilegeEscalationMode.None),
            docker.BuildFlushQueueCommand(dd, PrivilegeEscalationMode.None),
            docker.BuildLogsCommand(dd, 50, PrivilegeEscalationMode.None),
            docker.BuildGenerateDkimCommand(dd, "example.com", PrivilegeEscalationMode.None),
            postfix.BuildInventoryProbe(pd, PrivilegeEscalationMode.None),
            postfix.BuildDeleteAccountScript(pd, "a@example.com", false, PrivilegeEscalationMode.None),
            postfix.BuildAddAliasScript(pd, "a@example.com", "b@example.com", PrivilegeEscalationMode.None),
            postfix.BuildRemoveAliasScript(pd, "a@example.com", "b@example.com", PrivilegeEscalationMode.None),
            postfix.BuildLogsCommand(pd, 50, PrivilegeEscalationMode.None),
            stalwart.BuildInventoryProbe(st, PrivilegeEscalationMode.None),
            stalwart.BuildLogsCommand(st, 50, PrivilegeEscalationMode.None),
            generic.BuildInventoryProbe(ro, PrivilegeEscalationMode.None),
            generic.BuildFlushQueueCommand(ro, PrivilegeEscalationMode.None),
            generic.BuildLogsCommand(ro, 50, PrivilegeEscalationMode.None),
        ];
        Assert.All(commands, c => Assert.DoesNotContain(".private", c));
        Assert.All(commands, c => Assert.DoesNotContain('\r', c));
    }

    [Fact]
    public void ElevationChangesWrappedCommands()
    {
        var docker = new DockerMailserverBackend();
        var dd = DockerDetected();
        Assert.NotEqual(
            docker.BuildInventoryProbe(dd, PrivilegeEscalationMode.None),
            docker.BuildInventoryProbe(dd, PrivilegeEscalationMode.SudoNoPass));
        Assert.NotEqual(
            docker.BuildLogsCommand(dd, 50, PrivilegeEscalationMode.None),
            docker.BuildLogsCommand(dd, 50, PrivilegeEscalationMode.SudoNoPass));
        Assert.NotEqual(
            new PostfixDovecotPasswdBackend().BuildFlushQueueCommand(PasswdDetected(), PrivilegeEscalationMode.None),
            new PostfixDovecotPasswdBackend().BuildFlushQueueCommand(PasswdDetected(), PrivilegeEscalationMode.SudoNoPass));
    }

    [Fact]
    public void ReadonlyBackendsThrowWithNote()
    {
        var ro = new DetectedMailBackend("generic-readonly", "Exim", null, null, null,
            MailBackendRegistry.GenericReadonlyCaps, "custom note");
        var generic = new GenericReadonlyMailBackend();
        var ex = Assert.Throws<NotSupportedException>(() =>
            generic.BuildAddAccountScript(ro, "a@example.com", "Sup3r$ecret-Pw9", null, PrivilegeEscalationMode.None));
        Assert.Contains("custom note", ex.Message);
        Assert.Throws<NotSupportedException>(() => generic.BuildChangePasswordScript(ro, "a@example.com", "Sup3r$ecret-Pw9", PrivilegeEscalationMode.None));
        var st = new DetectedMailBackend("stalwart", "Stalwart", null, null, null,
            MailBackendRegistry.StalwartCaps, null);
        var stalwart = new StalwartMailBackend();
        Assert.Throws<NotSupportedException>(() => stalwart.BuildAddAccountScript(st, "a@example.com", "Sup3r$ecret-Pw9", null, PrivilegeEscalationMode.None));
        Assert.Throws<NotSupportedException>(() => stalwart.BuildFlushQueueCommand(st, PrivilegeEscalationMode.None));
        var stalwartInv = stalwart.ParseInventory("@@SVC|stalwart-mail|active\n", st);
        Assert.Empty(stalwartInv.Accounts);
        Assert.True(stalwartInv.Services.Single().Active);
    }

    [Fact]
    public void GenericParsesEximQueueAndDkim()
    {
        string b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("v=DKIM1; p=XYZ"));
        string output = "@@EXIMQ|1h  1.2K 1abc12-000ABC-XY <> *** frozen ***\n"
            + "@@EXIMQ|     alice@example.com\n"
            + $"@@DKIM|/etc/exim4/dkim/example.com/default.txt|{b64}\n"
            + "@@HOST|mail.example.com\n";
        var ro = new DetectedMailBackend("generic-readonly", "Exim", null, null, null,
            MailBackendRegistry.GenericReadonlyCaps, "read-only");
        var inv = new GenericReadonlyMailBackend().ParseInventory(output, ro);
        Assert.Single(inv.Queue);
        Assert.Equal("1abc12-000ABC-XY", inv.Queue[0].QueueId);
        Assert.Contains("alice@example.com", inv.Queue[0].Recipients);
        Assert.Equal("example.com", Assert.Single(inv.LocalDkimKeys).Domain);
    }

    [Fact]
    public void AliasRoundTripCommandsContainPostmapAndReload()
    {
        var postfix = new PostfixDovecotPasswdBackend();
        string add = postfix.BuildAddAliasScript(PasswdDetected(), "a@example.com", "b@example.com", PrivilegeEscalationMode.None);
        Assert.Contains("postmap", add);
        Assert.Contains("postfix reload", add);
        Assert.Contains(".bak", add);
        Assert.Contains("--", add);
        string del = postfix.BuildRemoveAliasScript(PasswdDetected(), "a@example.com", "b@example.com", PrivilegeEscalationMode.None);
        Assert.Contains("postfix check", del);
    }

    [Fact]
    public void DockerDeleteWithMaildirRemovesBothLayouts()
    {
        string script = new DockerMailserverBackend().BuildDeleteAccountScript(
            DockerDetected(), "alice@example.com", deleteMaildir: true, PrivilegeEscalationMode.None);
        Assert.Contains("email='alice@example.com'", script);
        Assert.Contains("setup email del \"$email\"", script);
        Assert.Contains("rm -rf --", script);
        Assert.Contains("/var/mail/example.com/alice", script);
    }
}
