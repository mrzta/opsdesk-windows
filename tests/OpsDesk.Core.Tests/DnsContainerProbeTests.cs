using System.Diagnostics;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DnsContainerProbeTests
{
    [Fact]
    public void Command_IsReadOnlyLfOnlyAndHasNoElevationOrSecretSources()
    {
        string command = DnsContainerProbe.DockerCommand("dns1", "www.example.com", "A");

        Assert.DoesNotContain("\r", command);
        Assert.Contains("docker exec 'dns1' sh -c", command);
        Assert.Contains("</dev/null 2>&1", command);
        Assert.Contains("timeout 3s awk", command);
        Assert.Contains("timeout 6s \"$@\"", command);
        Assert.Contains("getent ahosts", command);
        Assert.Contains("resolvectl query", command);
        Assert.Contains("www.example.com", command);
        Assert.Contains("/etc/resolv.conf", command);
        Assert.Contains("nameserver", command);
        Assert.Contains("search", command);
        Assert.Contains("options", command);
        Assert.Contains("@@DNSCON|", command);
        Assert.DoesNotContain("sudo", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("doas", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pkexec", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("docker inspect", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("podman inspect", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("docker restart", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("podman restart", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cat /etc/resolv.conf", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/etc/hosts", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/proc/", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("env ", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password=", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token=", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret=", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("authorization=", command, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Commands_NormalizeNameAndTypeAndWrapDockerOrPodman()
    {
        string docker = DnsContainerProbe.DockerCommand("dns1", " WWW.Example.COM. ", "a");
        string podman = DnsContainerProbe.PodmanCommand("dns2", "api.example.com", "aaaa");

        Assert.Contains("docker exec 'dns1' sh -c", docker);
        Assert.Contains("@@DNSCON|META|docker|dns1|www.example.com|A", docker);
        Assert.Contains("podman exec 'dns2' sh -c", podman);
        Assert.Contains("@@DNSCON|META|podman|dns2|api.example.com|AAAA", podman);
        Assert.DoesNotContain("\r", podman);
    }

    [Fact]
    public void Commands_RejectInvalidRuntimeContainerNameAndType()
    {
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.Command(DnsResolverRuntime.Native, "dns1", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.Command((DnsResolverRuntime)99, "dns1", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("-dns1", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1;reboot", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns 1", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1\nreboot", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("../dns1", "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "192.0.2.10", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "localhost", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "bad_name.example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "example.com;reboot", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "example.com", "MX"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "example.com", "CNAME"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.DockerCommand("dns1", "example.com", "ANY"));
    }

    [Fact]
    public void TargetOverloads_RequireAContainerTarget()
    {
        var host = new DnsResolverTarget("host-test", DnsResolverKind.Unbound, "unbound",
            DnsResolverSourceKind.Host, DnsResolverRuntime.Native, Endpoint: "local:53");
        var nativeContainer = new DnsResolverTarget("container-test", DnsResolverKind.Unbound, "dns1",
            DnsResolverSourceKind.Container, DnsResolverRuntime.Native, ContainerId: "dns1");
        var container = new DnsResolverTarget("container-test", DnsResolverKind.Unbound, "unbound",
            DnsResolverSourceKind.Container, DnsResolverRuntime.Docker, ContainerId: "dns1");

        Assert.Throws<ArgumentException>(() => DnsContainerProbe.Command(host, "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.Command(nativeContainer, "example.com", "A"));
        Assert.Throws<ArgumentException>(() => DnsContainerProbe.Parse("", host, "example.com", "A"));
        Assert.Contains("docker exec 'dns1' sh -c", DnsContainerProbe.Command(container, "example.com", "A"));
    }

    [Theory]
    [InlineData("A", "192.0.2.10", "2001:db8::10")]
    [InlineData("AAAA", "2001:db8::10", "192.0.2.10")]
    public void Parse_FiltersGetentAndResolvectlAnswersByRequestedType(string type, string retained, string filtered)
    {
        string output = $$"""
            @@DNSCON|META|docker|dns1|example.com|{{type}}
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|RESOLVCONF|nameserver|127.0.0.11
            @@DNSCON|RESOLVCONF|nameserver|2001:db8::53
            @@DNSCON|RESOLVCONF|search|example.com corp.example.com
            @@DNSCON|RESOLVCONF|options|ndots:2 timeout:3 attempts:2 rotate
            @@DNSCON|TOOL|getent|ok|
            @@DNSCON|GETENT|192.0.2.10 STREAM dns1
            @@DNSCON|GETENT|192.0.2.10 DGRAM dns1
            @@DNSCON|GETENT|2001:db8::10 STREAM dns1
            @@DNSCON|TOOL|resolvectl|ok|
            @@DNSCON|RESOLVECTL|example.com IN A 192.0.2.10
            @@DNSCON|RESOLVECTL|example.com IN AAAA 2001:db8::10
            @@DNSCON|RESOLVECTL|example.com: 192.0.2.10 -- link: eth0
            @@DNSCON|STATUS|done|
            """;

        DnsContainerProbeResult result = DnsContainerProbe.Parse(output, DnsResolverRuntime.Docker, "dns1", "example.com", type);

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Null(result.Error);
        Assert.Equal(DnsResolverRuntime.Docker, result.Runtime);
        Assert.Equal("dns1", result.Container);
        Assert.Equal("example.com", result.Name);
        Assert.Equal(type, result.Type);
        Assert.Equal(["127.0.0.11", "2001:db8::53"], result.Nameservers);
        Assert.Equal(["example.com", "corp.example.com"], result.SearchDomains);
        Assert.Equal(["ndots:2", "timeout:3", "attempts:2", "rotate"], result.Options);
        Assert.Equal(new DnsContainerAddress(retained, type), Assert.Single(result.GetentAnswers));
        Assert.Equal(new DnsContainerAddress(retained, type), Assert.Single(result.ResolvectlAnswers));
        Assert.Equal(2, result.Answers.Count);
        Assert.All(result.Answers, answer => Assert.False(string.Equals(filtered, answer.Address, StringComparison.OrdinalIgnoreCase)));
        Assert.Equal(DnsContainerToolState.Ok, result.ResolvConf.State);
        Assert.Equal(DnsContainerToolState.Ok, result.Getent.State);
        Assert.Equal(DnsContainerToolState.Ok, result.Resolvectl.State);
    }

    [Theory]
    [InlineData("error.example.com")]
    [InlineData("timeout.example.com")]
    public void Parse_DoesNotMistakeValidNamesForToolErrors(string name)
    {
        string output = $$"""
            @@DNSCON|META|docker|dns1|{{name}}|A
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|TOOL|getent|ok|
            @@DNSCON|GETENT|192.0.2.10 STREAM {{name}}
            @@DNSCON|TOOL|resolvectl|ok|
            @@DNSCON|RESOLVECTL|{{name}} IN A 192.0.2.10
            @@DNSCON|STATUS|done|
            """;

        DnsContainerProbeResult result = DnsContainerProbe.Parse(output, DnsResolverRuntime.Docker, "dns1", name, "A");

        Assert.Equal(DnsResolverStatus.Healthy, result.Status);
        Assert.Single(result.GetentAnswers);
        Assert.Single(result.ResolvectlAnswers);
    }

    [Fact]
    public void Parse_ProjectsOnlyValidatedResolvValuesAndDoesNotRetainCredentialLikeNoise()
    {
        const string output = """
            @@DNSCON|META|docker|dns1|example.com|A
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|RESOLVCONF|nameserver|192.0.2.53
            @@DNSCON|RESOLVCONF|nameserver|password=fake-secret
            @@DNSCON|RESOLVCONF|nameserver|192.0.2.53 192.0.2.54
            @@DNSCON|RESOLVCONF|search|example.com bad_domain singlelabel
            @@DNSCON|RESOLVCONF|options|token=fake-token token:fake-token api-key:fake-key debug ndots:2
            @@DNSCON|RESOLVCONF|comment|not-retained
            @@DNSCON|TOOL|getent|ok|
            @@DNSCON|TOOL|resolvectl|ok|
            @@DNSCON|STATUS|done|
            """;

        DnsContainerProbeResult result = DnsContainerProbe.Parse(output, DnsResolverRuntime.Docker, "dns1", "example.com", "A");

        Assert.Equal(["192.0.2.53"], result.Nameservers);
        Assert.Equal(["example.com", "singlelabel"], result.SearchDomains);
        Assert.Equal(["debug", "ndots:2"], result.Options);
        Assert.DoesNotContain("fake-secret", result.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fake-token", result.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("not-retained", result.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_MissingToolsDegradeAReadableConfigurationWithoutInventingAnswers()
    {
        const string output = """
            @@DNSCON|META|podman|dns2|example.com|AAAA
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|RESOLVCONF|nameserver|192.0.2.53
            @@DNSCON|TOOL|getent|missing|getent was not found
            @@DNSCON|TOOL|resolvectl|missing|resolvectl was not found
            @@DNSCON|STATUS|done|
            """;

        DnsContainerProbeResult result = DnsContainerProbe.Parse(output, DnsResolverRuntime.Podman, "dns2", "example.com", "AAAA");

        Assert.Equal(DnsResolverStatus.Degraded, result.Status);
        Assert.Equal(DnsContainerToolState.Missing, result.Getent.State);
        Assert.Equal(DnsContainerToolState.Missing, result.Resolvectl.State);
        Assert.Empty(result.GetentAnswers);
        Assert.Empty(result.ResolvectlAnswers);
        Assert.Contains("getent was not found", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_PermissionDeniedIsDegradedAndKeepsOnlySuccessfulToolAnswers()
    {
        const string output = """
            @@DNSCON|META|docker|dns1|example.com|A
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|RESOLVCONF|nameserver|127.0.0.11
            @@DNSCON|TOOL|getent|failed|getent exited with status 1
            @@DNSCON|GETENT|getent: Permission denied
            @@DNSCON|TOOL|resolvectl|ok|
            @@DNSCON|RESOLVECTL|example.com IN A 192.0.2.10
            @@DNSCON|STATUS|done|
            """;

        DnsContainerProbeResult result = DnsContainerProbe.Parse(output, DnsResolverRuntime.Docker, "dns1", "example.com", "A");

        Assert.Equal(DnsResolverStatus.Degraded, result.Status);
        Assert.Equal(DnsContainerToolState.PermissionDenied, result.Getent.State);
        Assert.Empty(result.GetentAnswers);
        Assert.Equal(new DnsContainerAddress("192.0.2.10", "A"), Assert.Single(result.ResolvectlAnswers));
        Assert.Contains("access was denied", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_RuntimePermissionFailureWithoutMetadataStaysUnknown()
    {
        DnsContainerProbeResult result = DnsContainerProbe.Parse(
            "Error: permission denied while trying to connect to the Docker daemon",
            DnsResolverRuntime.Docker, "dns1", "example.com", "A");

        Assert.Equal(DnsResolverStatus.Unknown, result.Status);
        Assert.Equal(DnsContainerToolState.Unknown, result.Getent.State);
        Assert.Empty(result.Answers);
        Assert.Equal("Container runtime access was denied.", result.Error);
    }

    [Fact]
    public void Parse_NoiseMalformedRowsAndMismatchedMetadataStayUnknown()
    {
        DnsContainerProbeResult noise = DnsContainerProbe.Parse("nothing useful", DnsResolverRuntime.Docker, "dns1", "example.com", "A");
        DnsContainerProbeResult malformed = DnsContainerProbe.Parse("@@DNSCON|META|only|three", DnsResolverRuntime.Docker, "dns1", "example.com", "A");
        DnsContainerProbeResult mismatch = DnsContainerProbe.Parse("""
            @@DNSCON|META|docker|other|example.com|A
            @@DNSCON|TOOL|resolv|ok|
            @@DNSCON|RESOLVCONF|nameserver|192.0.2.53
            @@DNSCON|STATUS|done|
            """, DnsResolverRuntime.Docker, "dns1", "example.com", "A");
        DnsContainerProbeResult incomplete = DnsContainerProbe.Parse("""
            @@DNSCON|META|docker|dns1|example.com|A
            @@DNSCON|ERROR|timeout was not found; probe was not run
            @@DNSCON|STATUS|incomplete|
            """, DnsResolverRuntime.Docker, "dns1", "example.com", "A");

        Assert.Equal(DnsResolverStatus.Unknown, noise.Status);
        Assert.Null(noise.Error);
        Assert.Equal(DnsResolverStatus.Unknown, malformed.Status);
        Assert.Equal(DnsResolverStatus.Unknown, mismatch.Status);
        Assert.Empty(mismatch.Nameservers);
        Assert.Equal(DnsResolverStatus.Unknown, incomplete.Status);
        Assert.Contains("timeout was not found", incomplete.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GeneratedCommands_PassBashSyntaxCheckWithoutRunningContainers()
    {
        string? bash = FindBash();
        if (bash is null) return;

        string[] commands =
        [
            DnsContainerProbe.DockerCommand("dns1", "example.com", "A"),
            DnsContainerProbe.PodmanCommand("dns2", "example.com", "AAAA")
        ];
        foreach (string command in commands)
        {
            Assert.DoesNotContain("\r", command);
            (bool ok, string error) = await BashSyntaxAsync(bash, command);
            Assert.True(ok, error);
        }
    }

    private static string? FindBash()
    {
        string[] candidates =
        [
            @"C:\Program Files\Git\bin\bash.exe",
            @"C:\Program Files\Git\usr\bin\bash.exe",
            "bash", // after Git's: on Windows this can be the Linux subsystem, which knows no C:\ paths
            "/bin/bash"
        ];
        foreach (string candidate in candidates)
        {
            try
            {
                using Process? process = Process.Start(new ProcessStartInfo(candidate, "-c \"exit 0\"")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                if (process is null) continue;
                process.WaitForExit(5000);
                if (process.ExitCode == 0) return candidate;
            }
            catch (Exception)
            {
            }
        }
        return null;
    }

    private static async Task<(bool Ok, string Error)> BashSyntaxAsync(string bash, string script)
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "dns-container-bash-syntax");
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".sh");
        await File.WriteAllTextAsync(file, script.Replace("\r\n", "\n"), TestContext.Current.CancellationToken);
        try
        {
            var info = new ProcessStartInfo(bash)
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            info.ArgumentList.Add("-n");
            info.ArgumentList.Add(file.Replace('\\', '/'));
            using Process process = Process.Start(info)!;
            string error = await process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
            await process.WaitForExitAsync(TestContext.Current.CancellationToken);
            return (process.ExitCode == 0, error);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
