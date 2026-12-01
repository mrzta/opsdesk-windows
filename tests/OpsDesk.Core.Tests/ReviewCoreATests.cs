using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Terminal;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class ReviewCoreATests
{
    private sealed class Rev : ISecretProtector
    {
        public string? Protect(string? plaintext) => plaintext is null ? null : new string([.. plaintext.Reverse()]);
        public string? Unprotect(string? ciphertext) => ciphertext is null ? null : new string([.. ciphertext.Reverse()]);
    }

    [Fact]
    public void Terminal_hostile_csi_sequences_do_not_throw()
    {
        var buf = new AnsiTerminalBuffer(80, 24);
        string[] hostile =
        [
            "\x1b[2147483647B", "\x1b[2147483647C", "\x1b[99999999999999999999A", "\x1b[2147483647;2147483647H",
            "\x1b[2147483647@", "\x1b[2147483647P", "\x1b[2147483647X", "\x1b[2147483647L", "\x1b[2147483647M",
            "\x1b[2147483647S", "\x1b[2147483647T", "\x1b[2147483647b", "\x1b[2147483647;2147483647r",
            "\x1b[38;2;2147483647;99999999999;4294967296m", "\x1b[38:2::2147483647:1:1m", "\x1b[-5A", "\x1b[;;;;;;m",
            "\x1b[?2147483647h", "\x1b[2147483647n"
        ];
        foreach (string seq in hostile)
        {
            Exception? ex = Record.Exception(() => { buf.Feed(seq); buf.Feed("x"); buf.RenderVisibleText(); });
            Assert.Null(ex);
        }

        var rng = new Random(1234);
        char[] alphabet = "\x1b[]0123456789;:?ABCDHJKLMPSTXbfmrn@ \u00e9".ToCharArray();
        for (int i = 0; i < 300; i++)
        {
            char[] chunk = new char[rng.Next(1, 200)];
            for (int j = 0; j < chunk.Length; j++) chunk[j] = alphabet[rng.Next(alphabet.Length)];
            Assert.Null(Record.Exception(() => buf.Feed(chunk)));
        }
    }

    [Fact]
    public void Terminal_large_cursor_move_clamps_to_screen()
    {
        var buf = new AnsiTerminalBuffer(10, 5);
        buf.Feed("\x1b[2147483647B\x1b[2147483647CZ");
        Assert.Contains('Z', buf.RenderVisibleText());
    }

    [Fact]
    public void WindowsTerminal_args_never_contain_semicolons_from_host_fields()
    {
        var host = new HostConfig { Name = "prod ; new-tab cmd.exe /c x", Hostname = "h.example.com", Username = "u" };
        IReadOnlyList<string> args = ExternalTerminalLauncher.BuildWindowsTerminalArguments(host);
        Assert.DoesNotContain(args, a => a.Contains(';'));
        Assert.Equal(1, args.Count(a => a == "new-tab"));
    }

    [Theory]
    [InlineData("a;new-tab", "u")]
    [InlineData("h.example.com", "u;calc")]
    [InlineData("h.example.com", "u\nx")]
    public void Ssh_tokens_with_separators_are_rejected(string hostname, string user)
    {
        var host = new HostConfig { Name = "n", Hostname = hostname, Username = user };
        Assert.Throws<ArgumentException>(() => ExternalTerminalLauncher.BuildSshArguments(host));
    }

    [Fact]
    public void ProxyJump_with_semicolon_is_rejected()
    {
        var host = new HostConfig { Name = "n", Hostname = "h.example.com", Username = "u", ProxyJump = "j;new-tab" };
        Assert.Throws<ArgumentException>(() => ExternalTerminalLauncher.BuildSshArguments(host));
    }

    [Theory]
    [InlineData("{\"password\": \"hunter2\"}", "hunter2")]
    [InlineData("{\"apiKey\":\"abc123secret\",\"x\":1}", "abc123secret")]
    [InlineData("Authorization: Bearer abcdef123456", "abcdef123456")]
    [InlineData("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz")]
    [InlineData("GET https://bob:s3cret@example.com/path", "s3cret")]
    [InlineData("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl end", "eyJhbGciOiJIUzI1NiJ9")]
    [InlineData("key sk-ant-api03-ABCDEFGHIJKLMNOPQRST", "ABCDEFGHIJKLMNOPQRST")]
    [InlineData("key sk-ABCDEFGHIJKLMNOPQRSTUV", "ABCDEFGHIJKLMNOPQRSTUV")]
    [InlineData("t github_pat_11ABCDEFG0abcdefghij1234", "11ABCDEFG0abcdefghij1234")]
    [InlineData("t ghp_abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnopqrstuvwxyz0123")]
    [InlineData("id ASIAABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOP")]
    [InlineData("https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX", "XXXXXXXXXXXX")]
    [InlineData("https://discord.com/api/webhooks/123456789/abcDEF_ghi-JKL", "abcDEF_ghi-JKL")]
    public void Redactor_masks_secrets(string input, string secret)
    {
        string result = LogRedactor.Redact(input);
        Assert.DoesNotContain(secret, result);
    }

    [Fact]
    public void Redactor_keeps_ordinary_text()
    {
        const string text = "Host prod-1 basic configuration loaded in 12ms";
        Assert.Equal(text, LogRedactor.Redact(text));
    }

    [Fact]
    public void FileLogSink_rolls_to_new_segment_when_full()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "logtest-" + Guid.NewGuid().ToString("N"));
        try
        {
            var sink = new FileLogSink(dir, 14, 1);
            string big = new('x', 400_000);
            for (int i = 0; i < 4; i++) sink.Write(DateTimeOffset.Now, AppLogLevel.Info, "T", 1, big);
            Assert.True(Directory.GetFiles(dir, "opsdesk-*.log").Length >= 2);
            Assert.All(Directory.GetFiles(dir), f => Assert.True(new FileInfo(f).Length <= 1024 * 1024 + 1));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData("[::1]:25", "::1", 25)]
    [InlineData("[2001:db8::1]", "2001:db8::1", 587)]
    [InlineData("mail.example.com", "mail.example.com", 587)]
    [InlineData("mail.example.com:465", "mail.example.com", 465)]
    public void ParseServer_handles_ipv6_and_ports(string input, string host, int port)
    {
        Assert.Equal((host, port), EmailSender.ParseServer(input));
    }

    [Theory]
    [InlineData("[::1")]
    [InlineData("[::1]:abc")]
    [InlineData("host:0")]
    [InlineData("host:+25")]
    public void ParseServer_rejects_malformed(string input) => Assert.Null(EmailSender.ParseServer(input));

    [Fact]
    public void Token_with_whitespace_yields_no_request_instead_of_throwing()
    {
        var channel = new NotificationChannel { Kind = ChannelKind.Url, Url = "https://ntfy.example.com/topic", ProtectedToken = "bad token\nvalue" };
        Assert.Null(channel.BuildRequest("hi", new Rev()));

        var ok = new NotificationChannel { Kind = ChannelKind.Url, Url = "https://ntfy.example.com/topic", ProtectedToken = " tok ".Reverse().Aggregate("", (a, c) => a + c) };
        using HttpRequestMessage? req = ok.BuildRequest("hi", new Rev());
        Assert.Equal("tok", req?.Headers.Authorization?.Parameter);
    }

    [Fact]
    public async Task Notifier_does_not_throw_for_malformed_token()
    {
        var settings = new AlertSettings();
        settings.Channels.Add(new NotificationChannel { Url = "https://ntfy.example.com/t", ProtectedToken = "a b\r\nc", MinSeverity = AlertSeverity.Info });
        bool ok = await WebhookNotifier.SendToTargetsAsync(settings, new Rev(), "m", AlertSeverity.Critical, TestContext.Current.CancellationToken);
        Assert.False(ok);
    }

    [Fact]
    public void Store_encrypts_urls_at_rest_and_loads_legacy_plain()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "alertstore-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "alerts.json");
        try
        {
            var store = new AlertSettingsStore(path, new Rev());
            var settings = new AlertSettings { WebhookUrl = "https://hooks.example.com/SECRETPATH" };
            settings.Channels.Add(new NotificationChannel { Url = "https://ntfy.example.com/SECRETTOPIC" });
            store.Save(settings);

            string raw = File.ReadAllText(path);
            Assert.DoesNotContain("SECRETPATH", raw);
            Assert.DoesNotContain("SECRETTOPIC", raw);
            Assert.Equal("https://hooks.example.com/SECRETPATH", settings.WebhookUrl); // caller's object untouched

            AlertSettings loaded = store.Load();
            Assert.Equal("https://hooks.example.com/SECRETPATH", loaded.WebhookUrl);
            Assert.Equal("https://ntfy.example.com/SECRETTOPIC", loaded.Channels[0].Url);

            Assert.Throws<InvalidOperationException>(() => new AlertSettingsStore(path).Save(settings)); // no protector: fail closed
            Assert.Equal("https://hooks.example.com/SECRETPATH", new AlertSettingsStore(path, new Rev()).Load().WebhookUrl);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Engine_drops_state_for_deleted_or_disabled_rules()
    {
        var engine = new AlertEngine();
        var host = Guid.NewGuid();
        var rule = new AlertRule { Name = "cpu", Metric = AlertMetric.Cpu, Threshold = 50, ForSeconds = 0 };
        var m = new HostMetrics { HostId = host, IsOnline = true, CpuUsagePercent = 95 };
        Assert.Single(engine.Evaluate("h", m, [rule]));
        Assert.True(engine.IsActive(rule.Id, host));

        engine.Evaluate("h", m, []);
        Assert.False(engine.IsActive(rule.Id, host));
        Assert.Equal(0, engine.ActiveCount());
    }

    [Fact]
    public void Quiet_hours_mute_does_not_start_cooldown_or_announce()
    {
        var policy = new NotificationPolicy();
        var settings = new AlertSettings { QuietHoursEnabled = true, QuietStartHour = 0, QuietEndHour = 23, CooldownMinutes = 60, WebhookUrl = string.Empty };
        var rule = Guid.NewGuid();
        var host = Guid.NewGuid();
        DateTimeOffset now = new(2026, 1, 1, 12, 0, 0, DateTimeOffset.Now.Offset);
        var fired = new AlertEvent(rule, "r", host, "h", AlertEventKind.Fired, 1, "m", now, AlertSeverity.Warning);

        Assert.Equal(NotifyDecision.None, policy.Decide(fired, settings, now));

        settings.QuietHoursEnabled = false;
        NotifyDecision second = policy.Decide(fired, settings, now.AddMinutes(1));
        Assert.True(second.Toast);
    }
}
