using System.Text;
using OpsDesk.Core.Models;
using OpsDesk.Core.Snippets;
using OpsDesk.Core.Terminal;
using OpsDesk.Core.Tunnels;
using Xunit;

namespace OpsDesk.Core.Tests;

public class Week3TunnelsTerminalSnippetsTests
{
    private static string TempJsonPath(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), "OpsDeskTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, $"{prefix}.json");
    }

    [Fact]
    public void TunnelStore_round_trips_upsert_and_delete()
    {
        string path = TempJsonPath("tunnels");
        try
        {
            var store = new TunnelStore(path);
            Assert.Empty(store.Load());

            var cfg = new TunnelConfig
            {
                Name = "Grafana UI",
                HostId = Guid.NewGuid(),
                Direction = TunnelDirection.Local,
                BindAddress = "127.0.0.1",
                LocalPort = 3000,
                RemoteHost = "127.0.0.1",
                RemotePort = 3000,
                AutoReconnect = true,
                LaunchUrlScheme = "https",
                LaunchPath = "/dashboards"
            };
            store.Upsert(cfg);

            List<TunnelConfig> loaded = store.Load();
            Assert.Single(loaded);
            Assert.Equal("Grafana UI", loaded[0].Name);
            Assert.Equal(TunnelDirection.Local, loaded[0].Direction);
            Assert.Equal("https", loaded[0].LaunchUrlScheme);
            Assert.Equal("/dashboards", loaded[0].LaunchPath);

            cfg.Name = "Grafana Updated";
            store.Upsert(cfg);
            Assert.Equal("Grafana Updated", Assert.Single(store.Load()).Name);

            store.Delete(cfg.Id);
            Assert.Empty(store.Load());
        }
        finally
        {
            try { Directory.Delete(Path.GetDirectoryName(path)!, true); } catch { }
        }
    }

    [Fact]
    public void TunnelValidation_and_browser_url_handle_ephemeral_and_remote_forwards()
    {
        Guid hostId = Guid.NewGuid();
        var localEphemeral = new TunnelConfig
        {
            Name = "Prometheus",
            HostId = hostId,
            Direction = TunnelDirection.Local,
            BindAddress = "0.0.0.0",
            LocalPort = 0,
            RemoteHost = "127.0.0.1",
            RemotePort = 9090,
            LaunchUrlScheme = "http",
            LaunchPath = "graph"
        };
        Assert.Null(SshTunnelManager.Validate(localEphemeral));
        Assert.Equal("http://127.0.0.1:54321/graph", SshTunnelManager.BuildBrowserUrl(localEphemeral, 54321));
        Assert.Null(SshTunnelManager.BuildBrowserUrl(localEphemeral, 0));

        var remoteInvalidZero = new TunnelConfig
        {
            Name = "Expose webhook",
            HostId = hostId,
            Direction = TunnelDirection.Remote,
            LocalPort = 0,
            RemotePort = 9000,
            LaunchUrlScheme = "http"
        };
        Assert.NotNull(SshTunnelManager.Validate(remoteInvalidZero));
        Assert.Null(SshTunnelManager.BuildBrowserUrl(remoteInvalidZero, 9000));

        var remoteValid = new TunnelConfig
        {
            Name = "Expose webhook",
            HostId = hostId,
            Direction = TunnelDirection.Remote,
            LocalPort = 5000,
            RemotePort = 9000,
            LaunchUrlScheme = ""
        };
        Assert.Null(SshTunnelManager.Validate(remoteValid));
        Assert.Contains("-R 127.0.0.1:9000", remoteValid.DisplaySpec());
    }

    [Fact]
    public void ExternalTerminalLauncher_builds_safe_wt_and_ssh_arguments()
    {
        var host = new HostConfig
        {
            Name = "Web-01",
            Hostname = "192.0.2.25",
            Port = 2222,
            Username = "ops",
            AuthMethod = HostAuthMethod.PrivateKey,
            PrivateKeyPath = "/tmp/test_key",
            ProxyJump = "bastion@192.0.2.10:22"
        };

        IReadOnlyList<string> sshArgs = ExternalTerminalLauncher.BuildSshArguments(host);
        Assert.Equal(["-p", "2222", "-i", "/tmp/test_key", "-J", "bastion@192.0.2.10:22", "ops@192.0.2.25"], sshArgs);

        IReadOnlyList<string> wtArgs = ExternalTerminalLauncher.BuildWindowsTerminalArguments(host);
        Assert.Equal("-w", wtArgs[0]);
        Assert.Equal("0", wtArgs[1]);
        Assert.Equal("new-tab", wtArgs[2]);
        Assert.Equal("--title", wtArgs[3]);
        Assert.Equal("OpsDesk · Web-01", wtArgs[4]);
        Assert.Equal("--", wtArgs[5]);
        Assert.Equal("ssh.exe", wtArgs[6]);

        // Auto-discovery / SSH Agent must omit -i
        var agentHost = new HostConfig
        {
            Name = "Agent Host",
            Hostname = "server.example.com",
            Port = 22,
            Username = "deploy",
            AuthMethod = HostAuthMethod.SshAgent
        };
        Assert.Equal(["deploy@server.example.com"], ExternalTerminalLauncher.BuildSshArguments(agentHost));

        var autoKeyHost = new HostConfig
        {
            Name = "Auto Key",
            Hostname = "server.example.com",
            Port = 22,
            Username = "deploy",
            AuthMethod = HostAuthMethod.PrivateKey,
            PrivateKeyPath = "auto"
        };
        Assert.Equal(["deploy@server.example.com"], ExternalTerminalLauncher.BuildSshArguments(autoKeyHost));

        var unsafeHost = new HostConfig { Hostname = "-oProxyCommand=bad", Username = "root" };
        Assert.Throws<ArgumentException>(() => ExternalTerminalLauncher.BuildSshArguments(unsafeHost));
    }

    [Fact]
    public void AnsiTerminalBuffer_handles_cursor_erase_truecolor_osc_and_altscreen()
    {
        var buf = new AnsiTerminalBuffer(cols: 40, rows: 10);

        // OSC title & 24-bit color text
        buf.Feed("\x1b]0;htop on server\x07");
        Assert.Equal("htop on server", buf.WindowTitle);

        buf.Feed("\x1b[38;2;255;128;0mHello");
        buf.Feed("\x1b[0m World\r\nLine2");
        string visible = buf.RenderVisibleText();
        Assert.Contains("Hello World", visible);
        Assert.Contains("Line2", visible);

        IReadOnlyList<IReadOnlyList<TerminalSpan>> spans = buf.GetVisibleRowSpans();
        Assert.Equal(2, spans[0].Count);
        Assert.Equal("Hello", spans[0][0].Text);
        Assert.Equal(0x00FF8000u, spans[0][0].FgRgb);
        Assert.Equal(" World", spans[0][1].Text);
        Assert.Equal(AnsiTerminalBuffer.DefaultColor, spans[0][1].FgRgb);

        // Switch to alternate screen (like htop/vim), write, then switch back
        buf.Feed("\x1b[?1049h\x1b[1;1HALT_SCREEN_TUI");
        Assert.Contains("ALT_SCREEN_TUI", buf.RenderVisibleText());
        Assert.DoesNotContain("Hello World", buf.RenderVisibleText());

        buf.Feed("\x1b[?1049l");
        Assert.Contains("Hello World", buf.RenderVisibleText());
        Assert.DoesNotContain("ALT_SCREEN_TUI", buf.RenderVisibleText());

        // Split escape sequence across chunks + backspace + search
        buf.Feed("\r\nfindme\x1b");
        buf.Feed("[1D");
        buf.Feed("\x1b[K"); // erase 'e'
        buf.Feed("!");
        (int count, IReadOnlyList<int> lines) = buf.Search("findm!");
        Assert.Equal(1, count);
        Assert.Single(lines);
    }

    [Fact]
    public void PtySession_EncodeKey_produces_expected_vt_sequences()
    {
        Assert.Equal([(byte)'\r'], PtySession.EncodeKey(PtyKey.Enter));
        Assert.Equal([(byte)'\t'], PtySession.EncodeKey(PtyKey.Tab));
        Assert.Equal([0x03], PtySession.EncodeKey(PtyKey.CtrlC));
        Assert.Equal([0x04], PtySession.EncodeKey(PtyKey.CtrlD));
        Assert.Equal(Encoding.ASCII.GetBytes("\x1b[A"), PtySession.EncodeKey(PtyKey.Up));
        Assert.Equal(Encoding.ASCII.GetBytes("\x1b[3~"), PtySession.EncodeKey(PtyKey.Delete));
    }

    [Fact]
    public void SnippetStore_and_SnippetTemplate_ignore_go_templates_and_quote_inputs()
    {
        string path = TempJsonPath("snippets");
        try
        {
            var store = new SnippetStore(path);
            List<CommandSnippet> defaults = store.Load();
            Assert.True(defaults.Count >= 6);
            Assert.Contains(defaults, s => s.IsMutating);
            Assert.Contains(defaults, s => !s.IsMutating);

            // Go template tokens like {{.Names}} must NOT be treated as prompt variables
            IReadOnlyList<string> dockerVars = SnippetTemplate.ExtractVariables("docker ps --format 'table {{.Names}}\\t{{.Status}}' # {{host}}");
            Assert.Equal(["host"], dockerVars);

            var host = new HostConfig
            {
                Name = "prod-web",
                Hostname = "192.0.2.50",
                Username = "ops",
                Port = 2222
            };

            string cmd = "echo {{host}} {{hostname}} {{user}} {{port}} && journalctl -u {{service}}";
            Assert.Equal(["service"], SnippetTemplate.GetPromptVariables(cmd));

            string rendered = SnippetTemplate.Render(
                cmd,
                host,
                new Dictionary<string, string> { ["service"] = "nginx; rm -rf /" },
                shellQuoteUserValues: true,
                requireAll: true);

            Assert.Contains("'prod-web'", rendered);
            Assert.Contains("'192.0.2.50'", rendered);
            Assert.Contains("'nginx; rm -rf /'", rendered);

            Assert.Throws<ArgumentException>(() => SnippetTemplate.Render(cmd, host, null, true, true));

            var custom = new CommandSnippet
            {
                Name = "Custom Check",
                Category = "Custom",
                CommandTemplate = "uptime",
                IsMutating = false
            };
            store.Upsert(custom);
            Assert.Contains(store.Load(), s => s.Id == custom.Id);
            store.Delete(custom.Id);
            Assert.DoesNotContain(store.Load(), s => s.Id == custom.Id);
        }
        finally
        {
            try { Directory.Delete(Path.GetDirectoryName(path)!, true); } catch { }
        }
    }
}
