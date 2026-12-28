using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Certificates;

public sealed class CertTarget
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
}

public sealed class CertSettings
{
    public List<CertTarget> Targets { get; set; } = [];
    public int WarnDays { get; set; } = 21;

    /// <summary>Cloudflare API token (DNS read permission), DPAPI-protected.</summary>
    public string? ProtectedCloudflareToken { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(CertSettings))]
internal sealed partial class CertJsonContext : JsonSerializerContext;

public sealed class CertSettingsStore
{
    private readonly string _path;

    public CertSettingsStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("certs.json");

    public CertSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), CertJsonContext.Default.CertSettings) ?? new CertSettings();
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new CertSettings();
    }

    public void Save(CertSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, CertJsonContext.Default.CertSettings));
    }

    public static string? Protect(ISecretProtector protector, string? token) =>
        string.IsNullOrWhiteSpace(token) ? null : protector.Protect(token.Trim());
}

public enum CertState
{
    Ok,
    Warning,
    Critical,
    Expired,
    Invalid,
    Unreachable
}

public sealed record CertInfo(
    string Host,
    int Port,
    string Subject,
    string Issuer,
    DateTimeOffset? NotAfter,
    IReadOnlyList<string> Names,
    string? Problem,
    bool Reachable,
    int LatencyMs)
{
    public int? DaysLeft => NotAfter is { } n ? (int)Math.Floor((n - DateTimeOffset.UtcNow).TotalDays) : null;

    public CertState State(int warnDays)
    {
        if (!Reachable) return CertState.Unreachable;
        if (DaysLeft is not { } d) return CertState.Invalid;
        if (d < 0) return CertState.Expired;
        if (Problem is not null) return CertState.Invalid;
        if (d < 7) return CertState.Critical;
        return d < warnDays ? CertState.Warning : CertState.Ok;
    }
}

public static class CertProbe
{
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359:Do not disable certificate validation", Justification = "Certificate probe captures SslPolicyErrors and returns them rather than trusting the endpoint for HTTP traffic.")]
    public static async Task<CertInfo> ProbeAsync(string host, int port = 443, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535)
            return new CertInfo(host ?? "", port, "", "", null, [], "Invalid host or port", false, 0);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(10));
        X509Certificate2? cert = null;
        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(host, port, cts.Token);
            SslPolicyErrors errors = SslPolicyErrors.None;
            await using SslStream ssl = new(client.GetStream(), false, (_, c, _, e) =>
            {
                if (c is not null)
                {
                    X509Certificate2 copy = new(c);
                    cert?.Dispose();
                    cert = copy;
                }
                errors = e;
                return true;
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token);
            int ms = (int)sw.ElapsedMilliseconds;
            if (cert is null) return new CertInfo(host, port, "", "", null, [], "No certificate presented", true, ms);

            string? problem = errors == SslPolicyErrors.None ? null : errors.ToString();
            return new CertInfo(host, port, cert.GetNameInfo(X509NameType.SimpleName, false), cert.GetNameInfo(X509NameType.SimpleName, true),
                new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero), SubjectAltNames(cert), problem, true, ms);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or IOException or System.Security.Authentication.AuthenticationException or OperationCanceledException)
        {
            string msg = ex is OperationCanceledException ? "Timed out" : ex.InnerException?.Message ?? ex.Message;
            return new CertInfo(host, port, "", "", null, [], msg, false, (int)sw.ElapsedMilliseconds);
        }
        finally
        {
            cert?.Dispose();
        }
    }

    private static IReadOnlyList<string> SubjectAltNames(X509Certificate2 cert)
    {
        foreach (X509Extension ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension san)
                return san.EnumerateDnsNames().ToList();
        }

        return [];
    }
}
