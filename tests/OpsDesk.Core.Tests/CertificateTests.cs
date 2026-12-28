using System.Net;
using System.Text;
using OpsDesk.Core.Certificates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class CertificateTests
{

    private sealed class Stub(string body, HttpStatusCode code = HttpStatusCode.OK) : HttpMessageHandler
    {
        public HttpRequestMessage? Last { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Last = request;
            return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    [Theory]
    [InlineData(40, null, CertState.Ok)]
    [InlineData(10, null, CertState.Warning)]
    [InlineData(3, null, CertState.Critical)]
    [InlineData(-2, null, CertState.Expired)]
    [InlineData(40, "RemoteCertificateNameMismatch", CertState.Invalid)]
    public void State_ClassifiesByDaysLeft(int days, string? problem, CertState expected)
    {
        var info = new CertInfo("h", 443, "s", "i", DateTimeOffset.UtcNow.AddDays(days).AddHours(1), [], problem, true, 5);
        Assert.Equal(expected, info.State(21));
    }

    [Fact]
    public void State_Unreachable() =>
        Assert.Equal(CertState.Unreachable, new CertInfo("h", 443, "", "", null, [], "refused", false, 1).State(21));

    [Fact]
    public async Task Probe_UnreachablePortReportsFailure()
    {
        CertInfo info = await CertProbe.ProbeAsync("127.0.0.1", 1, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.False(info.Reachable);
    }

    [Fact]
    public void Store_RoundTrips()
    {
        string path = Path.Combine(Path.GetTempPath(), "certs-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new CertSettingsStore(path);
            store.Save(new CertSettings { Targets = [new CertTarget { Host = "a.uk" }], WarnDays = 30, ProtectedCloudflareToken = "enc" });
            CertSettings loaded = store.Load();
            Assert.Equal("a.uk", loaded.Targets[0].Host);
            Assert.Equal(30, loaded.WarnDays);
            Assert.Equal("enc", loaded.ProtectedCloudflareToken);
        }
        finally { File.Delete(path); }
    }
}
