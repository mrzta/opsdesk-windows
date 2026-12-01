using System.Diagnostics;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Ai;

public interface IAiClient
{
    Task<AiChatResponse> SendChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        CancellationToken ct = default);

    IAsyncEnumerable<AiStreamChunk> StreamChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        CancellationToken ct = default);

    Task<IReadOnlyList<string>> ListModelsAsync(AiConfig config, CancellationToken ct = default);
    Task<(bool Success, string Message)> TestConnectionAsync(AiConfig config, CancellationToken ct = default);
}

public sealed partial class OpenAiCompatibleAiClient(ISecretProtector secretProtector, HttpClient? httpClient = null) : IAiClient
{
    private readonly HttpClient _http = httpClient ?? OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(90));

    public async Task<AiChatResponse> SendChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            if (string.IsNullOrWhiteSpace(config.BaseUrl))
                return Fail("AI Base URL is not configured.", sw.ElapsedMilliseconds);
            if (string.IsNullOrWhiteSpace(config.Model))
                return Fail("AI Model name is required.", sw.ElapsedMilliseconds);

            string baseUrl = AiProviderCatalog.NormalizeBaseUrl(config.BaseUrl, config.Preset);
            if (CheckTransport(baseUrl, config) is { } transportError)
                return Fail(transportError, sw.ElapsedMilliseconds);
            string endpoint = baseUrl + "/chat/completions";
            string payload = BuildChatRequestJson(config, history, infrastructureContext, redact: IsCloudEndpoint(baseUrl));

            using HttpRequestMessage req = new(HttpMethod.Post, endpoint)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            ApplyAuthAndHeaders(req, config);

            using HttpResponseMessage resp = await _http.SendAsync(req, ct);
            string body = await resp.Content.ReadAsStringAsync(ct);
            sw.Stop();

            if (!resp.IsSuccessStatusCode)
            {
                string snippet = body.Length > 400 ? body[..400] + "…" : body;
                return Fail($"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}): {snippet}", sw.ElapsedMilliseconds);
            }

            using JsonDocument doc = JsonDocument.Parse(body);
            JsonElement root = doc.RootElement;

            string reply = string.Empty;
            if (root.TryGetProperty("choices", out JsonElement choices) && choices.GetArrayLength() > 0)
            {
                JsonElement first = choices[0];
                if (first.TryGetProperty("message", out JsonElement msg) && msg.TryGetProperty("content", out JsonElement contentEl))
                    reply = contentEl.GetString() ?? string.Empty;
            }

            string modelUsed = root.TryGetProperty("model", out JsonElement modelEl)
                ? (modelEl.GetString() ?? config.Model)
                : config.Model;

            int promptTokens = 0;
            int completionTokens = 0;
            if (root.TryGetProperty("usage", out JsonElement usage))
            {
                if (usage.TryGetProperty("prompt_tokens", out JsonElement pt) && pt.TryGetInt32(out int ptv)) promptTokens = ptv;
                if (usage.TryGetProperty("completion_tokens", out JsonElement ctEl) && ctEl.TryGetInt32(out int ctv)) completionTokens = ctv;
            }

            List<string> commands = ExtractShellCommands(reply);
            return new AiChatResponse(true, reply, null, modelUsed, promptTokens, completionTokens, sw.ElapsedMilliseconds, commands);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Fail(ex.Message, sw.ElapsedMilliseconds);
        }
    }

    public async IAsyncEnumerable<AiStreamChunk> StreamChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        if (string.IsNullOrWhiteSpace(config.BaseUrl))
        {
            yield return new AiStreamChunk(null, null, true, Fail("AI Base URL is not configured.", 0));
            yield break;
        }
        if (string.IsNullOrWhiteSpace(config.Model))
        {
            yield return new AiStreamChunk(null, null, true, Fail("AI Model name is required.", 0));
            yield break;
        }

        string baseUrl = AiProviderCatalog.NormalizeBaseUrl(config.BaseUrl, config.Preset);
        if (CheckTransport(baseUrl, config) is { } streamTransportError)
        {
            yield return new AiStreamChunk(null, null, true, Fail(streamTransportError, 0));
            yield break;
        }
        string endpoint = baseUrl + "/chat/completions";
        string payload = BuildChatRequestJson(config, history, infrastructureContext, stream: true, redact: IsCloudEndpoint(baseUrl));

        using HttpRequestMessage req = new(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        ApplyAuthAndHeaders(req, config);

        HttpResponseMessage? resp = null;
        string? connectError = null;
        try
        {
            resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { connectError = ex.Message; }

        if (connectError is not null || resp is null)
        {
            sw.Stop();
            yield return new AiStreamChunk(null, null, true, Fail(connectError ?? "Request failed", sw.ElapsedMilliseconds));
            yield break;
        }

        using (resp)
        {
            if (!resp.IsSuccessStatusCode)
            {
                string errBody = await resp.Content.ReadAsStringAsync(ct);
                sw.Stop();
                string snippet = errBody.Length > 400 ? errBody[..400] + "…" : errBody;
                yield return new AiStreamChunk(null, null, true, Fail($"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}): {snippet}", sw.ElapsedMilliseconds));
                yield break;
            }

            await using Stream stream = await resp.Content.ReadAsStreamAsync(ct);
            using StreamReader reader = new(stream, Encoding.UTF8);

            StringBuilder full = new();
            string modelUsed = config.Model;
            int promptTokens = 0;
            int completionTokens = 0;

            string? streamError = null;

            while (!ct.IsCancellationRequested)
            {
                (string? line, string? readError) = await ReadSseLineAsync(reader, SseIdleTimeout, ct);
                if (readError is not null) { streamError = readError; break; }
                if (line is null) break;
                if (!line.StartsWith("data:", StringComparison.OrdinalIgnoreCase)) continue;

                string data = line[5..].Trim();
                if (data == "[DONE]") break;
                if (string.IsNullOrEmpty(data)) continue;

                string? deltaText = null;
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(data);
                    JsonElement root = doc.RootElement;
                    if (root.TryGetProperty("model", out JsonElement mEl) && mEl.ValueKind == JsonValueKind.String)
                        modelUsed = mEl.GetString() ?? modelUsed;
                    if (root.TryGetProperty("usage", out JsonElement uEl) && uEl.ValueKind == JsonValueKind.Object)
                    {
                        if (uEl.TryGetProperty("prompt_tokens", out JsonElement pt) && pt.TryGetInt32(out int ptv)) promptTokens = ptv;
                        if (uEl.TryGetProperty("completion_tokens", out JsonElement ctEl) && ctEl.TryGetInt32(out int ctv)) completionTokens = ctv;
                    }
                    if (root.TryGetProperty("choices", out JsonElement choices) && choices.GetArrayLength() > 0)
                    {
                        JsonElement first = choices[0];
                        if (first.TryGetProperty("delta", out JsonElement delta) && delta.TryGetProperty("content", out JsonElement contentEl))
                            deltaText = contentEl.GetString();
                    }
                }
                catch { }

                if (!string.IsNullOrEmpty(deltaText))
                {
                    full.Append(deltaText);
                    yield return new AiStreamChunk(deltaText, null, false, null);
                }
            }

            sw.Stop();
            string text = full.ToString();
            List<string> cmds = ExtractShellCommands(text);
            if (streamError is not null)
            {
                yield return new AiStreamChunk(
                    null, null, true,
                    new AiChatResponse(false, text, streamError, modelUsed, promptTokens, completionTokens, sw.ElapsedMilliseconds, cmds));
                yield break;
            }

            yield return new AiStreamChunk(
                null,
                null,
                true,
                new AiChatResponse(true, text, null, modelUsed, promptTokens, completionTokens, sw.ElapsedMilliseconds, cmds));
        }
    }

    private static readonly TimeSpan SseIdleTimeout = TimeSpan.FromSeconds(120);

    /// <summary>Reads one SSE line; a stalled or dropped connection becomes an error string instead of an exception.</summary>
    internal static async Task<(string? Line, string? Error)> ReadSseLineAsync(StreamReader reader, TimeSpan idleTimeout, CancellationToken ct)
    {
        using CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        idle.CancelAfter(idleTimeout);
        try
        {
            return (await reader.ReadLineAsync(idle.Token), null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, $"AI stream stalled (no data for {(int)idleTimeout.TotalSeconds}s).");
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or ObjectDisposedException)
        {
            return (null, $"AI stream interrupted: {ex.Message}");
        }
    }

    public async Task<IReadOnlyList<string>> ListModelsAsync(AiConfig config, CancellationToken ct = default)
    {
        string baseUrl = AiProviderCatalog.NormalizeBaseUrl(config.BaseUrl, config.Preset);
        if (string.IsNullOrWhiteSpace(baseUrl))
            return [];

        string endpoint = baseUrl + "/models";
        if (CheckTransport(baseUrl, config) is { } transportError)
            throw new InvalidOperationException(transportError);
        using HttpRequestMessage req = new(HttpMethod.Get, endpoint);
        ApplyAuthAndHeaders(req, config);

        using HttpResponseMessage resp = await _http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        string body = await resp.Content.ReadAsStringAsync(ct);

        List<string> models = [];
        using JsonDocument doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("data", out JsonElement data) && data.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in data.EnumerateArray())
            {
                if (item.TryGetProperty("id", out JsonElement idEl))
                {
                    string? id = idEl.GetString();
                    if (!string.IsNullOrWhiteSpace(id))
                        models.Add(id);
                }
            }
        }

        models.Sort(StringComparer.OrdinalIgnoreCase);
        return models;
    }

    public async Task<(bool Success, string Message)> TestConnectionAsync(AiConfig config, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            IReadOnlyList<string> models = await ListModelsAsync(config, ct);
            sw.Stop();
            return (true, $"Connected ({sw.ElapsedMilliseconds} ms) · {models.Count} model(s) discovered.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, $"Connection failed ({sw.ElapsedMilliseconds} ms): {ex.Message}");
        }
    }

    public static List<string> ExtractShellCommands(string markdown)
    {
        List<string> results = [];
        if (string.IsNullOrWhiteSpace(markdown)) return results;

        foreach (Match m in BashBlockRegex().Matches(markdown))
        {
            string block = m.Groups[1].Value.Trim();
            if (!string.IsNullOrWhiteSpace(block))
                results.Add(block);
        }

        return results;
    }

    private static string BuildChatRequestJson(AiConfig config, IReadOnlyList<AiChatMessage> history, string? context, bool stream = false, bool redact = false)
    {
        static string Clean(string text, bool redact) => redact ? OpsDesk.Core.Logging.LogRedactor.Redact(text) : text;
        using MemoryStream ms = new();
        using (Utf8JsonWriter writer = new(ms))
        {
            writer.WriteStartObject();
            writer.WriteString("model", config.Model.Trim());
            writer.WriteNumber("temperature", Math.Clamp(config.Temperature, 0.0, 2.0));
            if (config.MaxTokens > 0)
                writer.WriteNumber("max_tokens", config.MaxTokens);
            if (stream)
                writer.WriteBoolean("stream", true);

            writer.WriteStartArray("messages");

            string systemText = string.IsNullOrWhiteSpace(config.SystemPrompt)
                ? AiConfig.DefaultSystemPrompt
                : config.SystemPrompt.Trim();

            if (!string.IsNullOrWhiteSpace(context))
            {
                systemText += "\n\n--- LIVE INFRASTRUCTURE CONTEXT ---\n" + Clean(context, redact);
            }

            writer.WriteStartObject();
            writer.WriteString("role", "system");
            writer.WriteString("content", systemText);
            writer.WriteEndObject();

            foreach (AiChatMessage msg in history)
            {
                writer.WriteStartObject();
                writer.WriteString("role", msg.Role);
                writer.WriteString("content", Clean(msg.Content, redact));
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static bool IsCloudEndpoint(string baseUrl) =>
        !(Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri? u) && OpsDesk.Core.Transfers.TransferPaths.IsLocalOrPrivateHost(u.Host));

    // The API key and custom headers must not travel over plain http to a non-local host.
    private string? CheckTransport(string baseUrl, AiConfig config)
    {
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri? u)) return null;
        bool hasCredentials = !string.IsNullOrWhiteSpace(secretProtector.Unprotect(config.ProtectedApiKey)) || !string.IsNullOrWhiteSpace(config.CustomHeaders);
        if (hasCredentials && u.Scheme == Uri.UriSchemeHttp && !OpsDesk.Core.Transfers.TransferPaths.IsLocalOrPrivateHost(u.Host))
            return "Refusing to send credentials over plain http:// to a non-local host. Use https://.";
        return null;
    }

    private void ApplyAuthAndHeaders(HttpRequestMessage req, AiConfig config)
    {
        string? apiKey = secretProtector.Unprotect(config.ProtectedApiKey);
        if (!string.IsNullOrWhiteSpace(apiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey.Trim());

        if (!string.IsNullOrWhiteSpace(config.CustomHeaders))
        {
            foreach (string rawLine in config.CustomHeaders.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                int colon = rawLine.IndexOf(':');
                if (colon <= 0) continue;
                string name = rawLine[..colon].Trim();
                string value = rawLine[(colon + 1)..].Trim();
                if (!string.IsNullOrEmpty(name) && !name.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                    req.Headers.TryAddWithoutValidation(name, value);
            }
        }
    }

    private static AiChatResponse Fail(string error, long ms) =>
        new(false, string.Empty, error, string.Empty, 0, 0, ms, []);

    [GeneratedRegex(@"```(?:bash|sh|shell|zsh)\s*\r?\n([\s\S]*?)```", RegexOptions.IgnoreCase)]
    private static partial Regex BashBlockRegex();
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(AiConfig))]
internal sealed partial class AiConfigJsonContext : JsonSerializerContext;

public sealed class JsonAiConfigStore
{
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    public string StoragePath { get; }

    private const string EncryptedHeadersPrefix = "enc:v1:";
    private readonly ISecretProtector? _protector;

    public JsonAiConfigStore(string? customPath = null, ISecretProtector? protector = null)
    {
        StoragePath = !string.IsNullOrWhiteSpace(customPath)
            ? customPath
            : AppDataPaths.Combine("ai-config.json");
        _protector = protector;
    }

    public bool HasSavedConfig => File.Exists(StoragePath);

    // Custom headers may carry tokens: stored encrypted; legacy plain values still load.
    private AiConfig RevealHeaders(AiConfig config)
    {
        if (!string.IsNullOrEmpty(config.CustomHeaders) && config.CustomHeaders.StartsWith(EncryptedHeadersPrefix, StringComparison.Ordinal))
        {
            string? plain = null;
            try { plain = _protector?.Unprotect(config.CustomHeaders[EncryptedHeadersPrefix.Length..]); } catch { }
            config.CustomHeaders = plain ?? string.Empty;
        }
        return config;
    }

    private AiConfig HideHeaders(AiConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.CustomHeaders)) return config;
        string? enc = _protector?.Protect(config.CustomHeaders);
        if (string.IsNullOrEmpty(enc)) throw new InvalidOperationException("Secret protection is unavailable; refusing to store AI custom headers as plain text.");
        AiConfig copy = config.Clone();
        copy.CustomHeaders = EncryptedHeadersPrefix + enc;
        return copy;
    }

    // Set when an existing file could not be read, so a later save cannot overwrite (and lose) its protected secrets.
    private volatile bool _loadFailed;

    private AiConfig ReadExisting()
    {
        try
        {
            string json = OpsDesk.Core.Storage.AtomicFile.ReadAllText(StoragePath);
            AiConfig loaded = RevealHeaders(JsonSerializer.Deserialize(json, AiConfigJsonContext.Default.AiConfig) ?? new AiConfig());
            _loadFailed = false;
            return loaded;
        }
        catch (JsonException)
        {
            try { File.Move(StoragePath, StoragePath + ".corrupt", overwrite: true); _loadFailed = false; }
            catch { _loadFailed = true; }
            return new AiConfig();
        }
        catch
        {
            _loadFailed = true;
            return new AiConfig();
        }
    }

    public AiConfig LoadSnapshot()
    {
        try
        {
            if (!File.Exists(StoragePath)) return new AiConfig();
            return ReadExisting();
        }
        catch
        {
            return new AiConfig();
        }
    }

    public async Task<AiConfig> LoadAsync(CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            if (!File.Exists(StoragePath)) return new AiConfig();
            return ReadExisting();
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task SaveAsync(AiConfig config, CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            if (_loadFailed && File.Exists(StoragePath))
                throw new InvalidOperationException("The existing AI config could not be read; refusing to overwrite it.");
            string? dir = Path.GetDirectoryName(StoragePath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(StoragePath, JsonSerializer.Serialize(HideHeaders(config), AiConfigJsonContext.Default.AiConfig));
        }
        finally
        {
            _ioLock.Release();
        }
    }
}
