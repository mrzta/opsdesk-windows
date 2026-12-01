using OpsDesk.Core.Ai;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class AiAndTransferTests
{
    [Fact]
    public void ExtractShellCommands_ParsesFencedBashBlocks()
    {
        const string reply = """
            Check disk usage first:
            ```bash
            docker system df
            ```
            Then prune dangling images:
            ```sh
            docker image prune -f
            ```
            """;

        List<string> cmds = OpenAiCompatibleAiClient.ExtractShellCommands(reply);
        Assert.Equal(2, cmds.Count);
        Assert.Equal("docker system df", cmds[0]);
        Assert.Equal("docker image prune -f", cmds[1]);
    }

    [Fact]
    public async Task JsonAiConfigStore_AndStorageProfileStore_RoundTripAotSafe()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"opsdesk-ai-test-{Guid.NewGuid():N}");
        try
        {
            CancellationToken ct = TestContext.Current.CancellationToken;

            JsonAiConfigStore aiStore = new(Path.Combine(dir, "ai.json"));
            AiConfig cfg = new()
            {
                Preset = AiProviderPreset.Ollama,
                BaseUrl = "http://localhost:11434/v1",
                Model = "llama3.2",
                Temperature = 0.3,
                IncludeDockerDetails = false
            };
            await aiStore.SaveAsync(cfg, ct);
            AiConfig loadedAi = await aiStore.LoadAsync(ct);
            Assert.Equal(AiProviderPreset.Ollama, loadedAi.Preset);
            Assert.Equal("llama3.2", loadedAi.Model);
            Assert.False(loadedAi.IncludeDockerDetails);

            JsonStorageProfileStore spStore = new(Path.Combine(dir, "storage.json"));
            StorageProfilesDocument doc = new()
            {
                FtpProfiles = [new FtpProfile { Name = "Backup FTP", Protocol = FileTransferProtocol.FtpsExplicit, Host = "ftp.example.com", Port = 21 }],
                S3Profiles = [new S3Profile { Name = "RustFS", EndpointUrl = "http://192.0.2.20:9000", Region = "us-east-1", ForcePathStyle = true }]
            };
            await spStore.SaveAsync(doc, ct);
            StorageProfilesDocument loadedSp = await spStore.LoadAsync(ct);
            Assert.Single(loadedSp.FtpProfiles);
            Assert.Single(loadedSp.S3Profiles);
            Assert.Equal("RustFS", loadedSp.S3Profiles[0].Name);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void PathHelpers_NormalizeRemoteAndS3Paths()
    {
        Assert.Equal(".", UnifiedFileTransferService.NormalizePath("."));
        Assert.Equal(".", UnifiedFileTransferService.NormalizePath("~"));
        Assert.Equal("/root/docker", UnifiedFileTransferService.NormalizePath(@"root\docker/"));
        Assert.Equal("/root", UnifiedFileTransferService.GetParentPath("/root/docker"));
        Assert.Equal("/", UnifiedFileTransferService.GetParentPath("/root"));
        Assert.Equal("/", UnifiedFileTransferService.GetParentPath("."));
        Assert.Equal("/home/user/test.txt", UnifiedFileTransferService.CombineRemotePath("/home/user", "test.txt"));
        Assert.Equal("backups/2026/", AwsS3ClientService.NormalizePrefix("/backups/2026"));
        Assert.Equal("backups/", AwsS3ClientService.GetParentPrefix("backups/2026/"));
        Assert.Equal(string.Empty, AwsS3ClientService.GetParentPrefix("backups/"));
    }

    [Fact]
    public void SshAuthAndContainerHelpers_HandleKeyboardInteractiveAndStartStopLabels()
    {
        var authMethods = OpsDesk.Core.Connectors.SshHostConnector.BuildPasswordAndKeyboardAuth("fileszta", "s3cr3t");
        Assert.Equal(2, authMethods.Length);

        var running = new OpsDesk.Core.Models.DockerContainerInfo("gitea", "gitea:latest", "Up 2 days", "3000/tcp");
        var exited = new OpsDesk.Core.Models.DockerContainerInfo("old", "alpine", "Exited (0)", "");
        Assert.Equal("Stop", running.StartStopLabel);
        Assert.Equal("Start", exited.StartStopLabel);

        var profile = FtpProfile.FromHostConfig(new OpsDesk.Core.Models.HostConfig { Name = "US", Hostname = "server.example.com", Port = 2222 });
        Assert.Equal(".", profile.InitialPath);
    }

    [Fact]
    public void HybridAiClient_BuildHermesCommand_UsesSafeBase64StdinAndFlags()
    {
        AiConfig cfg = new()
        {
            Preset = AiProviderPreset.HermesSsh,
            HermesBinaryPath = "/root/.local/bin/hermes",
            HermesReasoningLevel = "high",
            HermesSafeMode = true,
            Model = "anthropic/claude-sonnet-4"
        };

        string cmd = HybridAiClient.BuildHermesCommand(cfg, "Check `uptime` & $(whoami)");
        Assert.Contains("base64 -d | '/root/.local/bin/hermes' chat --query-file - --oneshot -Q --format stream-json", cmd);
        Assert.Contains("--reasoning 'high'", cmd);
        Assert.Contains("--safe-mode", cmd);
        Assert.Contains("-m 'anthropic/claude-sonnet-4'", cmd);
        Assert.DoesNotContain("$(whoami)", cmd);
    }

    [Fact]
    public void HybridAiClient_TryParseHermesStreamLine_ParsesTextAndResultEvents()
    {
        var textEv = HybridAiClient.TryParseHermesStreamLine("""{"type": "text", "text": "Hello ", "timestamp": 123}""");
        Assert.NotNull(textEv);
        Assert.Equal("text", textEv.Type);
        Assert.Equal("Hello ", textEv.Text);

        var resEv = HybridAiClient.TryParseHermesStreamLine("""{"type": "result", "exit_code": 0, "text": "Hello world", "tokens": {"input": 100, "output": 20}, "duration_ms": 1500}""");
        Assert.NotNull(resEv);
        Assert.Equal("result", resEv.Type);
        Assert.Equal(100, resEv.InputTokens);
        Assert.Equal(20, resEv.OutputTokens);
        Assert.Equal(1500, resEv.DurationMs);
    }
}
