using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DnsPropagationTests
{
    private sealed class FakeQuery(Func<string, string, string?, DnsQueryResult> answer) : IDnsQueryClient
    {
        public Task<DnsQueryResult> QueryAsync(string name, string type, string? resolver = null, CancellationToken ct = default) =>
            Task.FromResult(answer(name, type, resolver));
    }

    private static DnsQueryResult Ok(string name, string type, params string[] values) =>
        new(name, type, 0, false, false, values.Select(v => new DnsAnswer(name, type, 300, v)).ToArray(), []);

    [Fact]
    public async Task ComparePublic_marks_consistent_answers()
    {
        var client = new FakeQuery((n, t, _) => Ok(n, t, "192.0.2.10"));
        DnsPropagationReport report = await DnsPropagation.ComparePublicAsync(client, "app.example.com", "A", TestContext.Current.CancellationToken, includeSystemResolver: false);
        Assert.True(report.Consistent);
        Assert.Equal(3, report.Observations.Count);
        Assert.All(report.Observations, o => Assert.True(o.Result.Success));
    }

    [Fact]
    public async Task ComparePublic_flags_different_answers_and_failures()
    {
        var client = new FakeQuery((n, t, resolver) => resolver == "9.9.9.9"
            ? new DnsQueryResult(n, t, 2, false, false, [], [], "SERVFAIL")
            : Ok(n, t, resolver == "8.8.8.8" ? "192.0.2.11" : "192.0.2.10"));
        DnsPropagationReport report = await DnsPropagation.ComparePublicAsync(client, "app.example.com", "A", TestContext.Current.CancellationToken, includeSystemResolver: false);
        Assert.False(report.Consistent);
        Assert.Contains(report.Differences, d => d.Contains("different", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Differences, d => d.Contains("failed", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void HostProbe_parses_authoritative_answers_and_errors()
    {
        const string output = """
            @@DNS|NS|ns1.example.com|192.0.2.53
            @@DNS|ANS|ns1.example.com|192.0.2.10
            @@DNS|END|ns1.example.com
            @@DNS|NS|ns2.example.com|192.0.2.54
            @@DNS|ERROR|Could not resolve NS ns2.example.com
            @@DNS|SYS|getent|192.0.2.99
            @@DNS|SYS|resolvectl|192.0.2.99
            """;
        IReadOnlyList<DnsObservation> observations = DnsPropagation.ParseHostProbe(output, "app.example.com", "A");
        Assert.Contains(observations, o => o.Result.Success && o.Result.Answers.Any(a => a.Data == "192.0.2.10"));
        Assert.Contains(observations, o => !o.Result.Success && o.Result.Error!.Contains("ns2", StringComparison.Ordinal));
        Assert.Contains(observations, o => o.Role == "system" && o.Result.Answers.Any(a => a.Data == "192.0.2.99"));
    }

    [Fact]
    public void CompareWithPublic_flags_split_horizon()
    {
        DnsPropagationReport publicReport = new("app.example.com", "A",
            [new DnsObservation("Cloudflare", "public", Ok("app.example.com", "A", "192.0.2.10"))], true, []);
        IReadOnlyList<DnsObservation> host =
            [new DnsObservation("ns1.example.com (192.0.2.53)", "authoritative", Ok("app.example.com", "A", "192.0.2.99"))];
        IReadOnlyList<string> differences = DnsPropagation.CompareWithPublic(publicReport, host);
        Assert.Contains(differences, d => d.Contains("split-horizon", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void HostProbe_is_read_only_and_quotes_values()
    {
        string script = DnsPropagation.BuildHostProbe("app.example.com", "A");
        Assert.Contains("dig +short", script, StringComparison.Ordinal);
        Assert.DoesNotContain("update", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("nsupdate", script, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => DnsPropagation.BuildHostProbe("bad domain", "A"));
        Assert.Throws<ArgumentException>(() => DnsPropagation.ValidateType("ANY"));
    }
}
