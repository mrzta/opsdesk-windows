using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Ai;

/// <summary>
/// Routes AI requests to either a remote Hermes Agent over SSH (with live stream-json streaming)
/// or a direct OpenAI-compatible HTTP endpoint (with live SSE streaming).
/// </summary>
public sealed partial class HybridAiClient(
    IHostStore hostStore,
    HostConnectorRegistry connectorRegistry,
    OpenAiCompatibleAiClient httpAiClient) : IAiClient
{
    private static readonly TimeSpan HermesTimeout = TimeSpan.FromMinutes(10);
    public async Task<AiChatResponse> SendChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        CancellationToken ct = default)
    {
        AiChatResponse? final = null;
        await foreach (AiStreamChunk chunk in StreamChatAsync(config, history, infrastructureContext, ct))
        {
            if (chunk.IsComplete && chunk.FinalResponse is not null)
                final = chunk.FinalResponse;
        }

        return final ?? Fail("No response received.", 0);
    }

    public async IAsyncEnumerable<AiStreamChunk> StreamChatAsync(
        AiConfig config,
        IReadOnlyList<AiChatMessage> history,
        string? infrastructureContext,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (config.Preset != AiProviderPreset.HermesSsh)
        {
            await foreach (AiStreamChunk chunk in httpAiClient.StreamChatAsync(config, history, infrastructureContext, ct))
                yield return chunk;
            yield break;
        }

        Stopwatch sw = Stopwatch.StartNew();
        HostConfig? hermesHost = await ResolveHermesHostAsync(config, ct);
        if (hermesHost is null)
        {
            yield return new AiStreamChunk(null, null, true, Fail("Choose the SSH host that runs Hermes in the AI Ops settings (add a host first if you have none).", 0));
            yield break;
        }

        yield return new AiStreamChunk(null, $"Connecting to Hermes on {hermesHost.Name}…", false, null);

        string composedPrompt = BuildHermesPrompt(config, history, infrastructureContext);
        string command = BuildHermesCommand(config, composedPrompt, streamJson: true);

        StringBuilder streamedText = new();
        StringBuilder rawFallback = new();
        string? resultText = null;
        int inputTokens = 0;
        int outputTokens = 0;
        long reportedDurationMs = 0;
        int exitCode = 0;
        string? streamError = null;

        // The prompt travels in a staged script uploaded over stdin (private temp file), never on a command line.
        // Hermes must not inherit the host's sudo/doas elevation, so run on a copy with elevation off.
        HostConfig runHost = hermesHost.Clone();
        runHost.ElevationMode = PrivilegeEscalationMode.None;

        IAsyncEnumerable<string> lines;
        SshHostConnector.StreamStatus status = new();
        if (connectorRegistry.Resolve(runHost.ConnectionMode) is SshHostConnector ssh)
        {
            lines = ssh.StreamStagedCommandLinesAsync(runHost, command, HermesTimeout, status, ct);
        }
        else
        {
            CommandExecutionResult run = await connectorRegistry.ExecuteCommandAsync(runHost, command, HermesTimeout, ct);
            status.ExitCode = run.ExitCode;
            status.StdErr = run.StdErr;
            lines = SplitLines(run.StdOut);
        }

        bool producedResult = false;
        await foreach (string line in Guard(lines, status, ct))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;

            HermesStreamEvent? ev = TryParseHermesStreamLine(line);
            if (ev is null)
            {
                string clean = StripAnsi(line).Trim();
                if (!clean.StartsWith("Session:", StringComparison.OrdinalIgnoreCase)
                    && !clean.StartsWith("session_id:", StringComparison.OrdinalIgnoreCase))
                {
                    rawFallback.AppendLine(clean);
                }
                continue;
            }

            if (ev.Type.Equals("text", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(ev.Text))
            {
                streamedText.Append(ev.Text);
                yield return new AiStreamChunk(ev.Text, null, false, null);
            }
            else if (ev.Type.Equals("system", StringComparison.OrdinalIgnoreCase))
            {
                yield return new AiStreamChunk(null, $"Hermes session active on {hermesHost.Name}…", false, null);
            }
            else if (ev.Type.Contains("tool", StringComparison.OrdinalIgnoreCase))
            {
                string toolNote = string.IsNullOrWhiteSpace(ev.ToolName)
                    ? "Hermes running tool…"
                    : $"Hermes running tool: {ev.ToolName}…";
                yield return new AiStreamChunk(null, toolNote, false, null);
            }
            else if (ev.Type.Equals("error", StringComparison.OrdinalIgnoreCase))
            {
                streamError = ev.Text ?? "Hermes reported an error.";
            }
            else if (ev.Type.Equals("result", StringComparison.OrdinalIgnoreCase))
            {
                producedResult = true;
                resultText = ev.Text;
                inputTokens = ev.InputTokens;
                outputTokens = ev.OutputTokens;
                reportedDurationMs = ev.DurationMs;
                exitCode = ev.ExitCode;
            }
        }

        if (status.TimedOut)
            streamError ??= $"Hermes did not finish within {HermesTimeout.TotalMinutes:0} minutes.";
        else if (status.ExitCode != 0 && !producedResult && streamedText.Length == 0)
            streamError ??= HermesFailureMessage(status.ExitCode, status.StdErr, rawFallback.ToString());

        sw.Stop();
        long elapsedMs = reportedDurationMs > 0 ? reportedDurationMs : sw.ElapsedMilliseconds;

        if (!string.IsNullOrEmpty(streamError) && streamedText.Length == 0 && string.IsNullOrWhiteSpace(resultText))
        {
            yield return new AiStreamChunk(null, null, true, Fail(streamError, elapsedMs));
            yield break;
        }

        string finalContent = streamedText.Length > 0
            ? streamedText.ToString()
            : (!string.IsNullOrWhiteSpace(resultText) ? resultText : rawFallback.ToString().Trim());

        finalContent = StripHermesSessionFooter(StripAnsi(finalContent));

        if (string.IsNullOrWhiteSpace(finalContent) && exitCode != 0)
        {
            yield return new AiStreamChunk(null, null, true, Fail($"Hermes exited with code {exitCode}.", elapsedMs));
            yield break;
        }

        if (string.IsNullOrWhiteSpace(finalContent))
        {
            yield return new AiStreamChunk(null, null, true, Fail("Hermes returned an empty response.", elapsedMs));
            yield break;
        }

        // If Hermes didn't emit incremental text chunks (only final result), emit it once now
        if (streamedText.Length == 0)
        {
            yield return new AiStreamChunk(finalContent, null, false, null);
        }

        List<string> commands = OpenAiCompatibleAiClient.ExtractShellCommands(finalContent);
        string modelLabel = string.IsNullOrWhiteSpace(config.Model)
            ? $"Hermes ({hermesHost.Name})"
            : $"Hermes / {config.Model} ({hermesHost.Name})";

        bool timedOut = status.TimedOut;
        yield return new AiStreamChunk(
            null,
            null,
            true,
            new AiChatResponse(!timedOut, finalContent, timedOut ? streamError : null, modelLabel, inputTokens, outputTokens, elapsedMs, commands));
    }

    public async Task<IReadOnlyList<string>> ListModelsAsync(AiConfig config, CancellationToken ct = default)
    {
        if (config.Preset != AiProviderPreset.HermesSsh)
            return await httpAiClient.ListModelsAsync(config, ct);

        return ["(Hermes default model)"];
    }

    public async Task<(bool Success, string Message)> TestConnectionAsync(AiConfig config, CancellationToken ct = default)
    {
        if (config.Preset != AiProviderPreset.HermesSsh)
            return await httpAiClient.TestConnectionAsync(config, ct);

        HostConfig? hermesHost = await ResolveHermesHostAsync(config, ct);
        if (hermesHost is null)
            return (false, "Choose the SSH host that runs Hermes first.");

        string bin = string.IsNullOrWhiteSpace(config.HermesBinaryPath) ? "hermes" : config.HermesBinaryPath.Trim();
        string cmd = $"export PATH=\"$HOME/.local/bin:$PATH\"; {RemoteActionCommands.ShellQuote(bin)} --version 2>&1";
        CommandExecutionResult res = await connectorRegistry.ExecuteCommandAsync(hermesHost, cmd, TimeSpan.FromSeconds(25), ct);
        string text = StripAnsi(res.CombinedOutput).Trim();
        string firstLine = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "Hermes responded";
        return res.Success
            ? (true, $"Hermes ready on {hermesHost.Name} ({res.DurationMs} ms): {firstLine}")
            : (false, $"Hermes check failed on {hermesHost.Name}: {firstLine}");
    }

    public static string BuildHermesCommand(AiConfig config, string fullPrompt, bool streamJson = true)
    {
        string bin = string.IsNullOrWhiteSpace(config.HermesBinaryPath) ? "hermes" : config.HermesBinaryPath.Trim();
        string b64Prompt = Convert.ToBase64String(Encoding.UTF8.GetBytes(fullPrompt));

        List<string> args =
        [
            RemoteActionCommands.ShellQuote(bin),
            "chat",
            "--query-file", "-",
            "--oneshot",
            "-Q"
        ];

        if (streamJson)
        {
            args.Add("--format");
            args.Add("stream-json");
        }

        if (!string.IsNullOrWhiteSpace(config.Model) && !config.Model.StartsWith("(Hermes", StringComparison.OrdinalIgnoreCase))
        {
            args.Add("-m");
            args.Add(RemoteActionCommands.ShellQuote(config.Model.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(config.HermesReasoningLevel) && !config.HermesReasoningLevel.Equals("default", StringComparison.OrdinalIgnoreCase))
        {
            args.Add("--reasoning");
            args.Add(RemoteActionCommands.ShellQuote(config.HermesReasoningLevel.Trim()));
        }

        if (config.HermesSafeMode)
        {
            args.Add("--safe-mode");
        }

        return PrivilegeElevation.WrapStaged(
            $"export PATH=\"$HOME/.local/bin:$PATH\"; printf '%s' '{b64Prompt}' | base64 -d | {string.Join(' ', args)} 2>&1\n",
            PrivilegeEscalationMode.None);
    }

    public sealed record HermesStreamEvent(
        string Type,
        string? Text,
        string? ToolName,
        int InputTokens,
        int OutputTokens,
        long DurationMs,
        int ExitCode);

    public static HermesStreamEvent? TryParseHermesStreamLine(string line)
    {
        string trimmed = line.Trim();
        if (!trimmed.StartsWith('{') || !trimmed.EndsWith('}'))
            return null;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("type", out JsonElement typeEl) || typeEl.ValueKind != JsonValueKind.String)
                return null;

            string type = typeEl.GetString() ?? string.Empty;
            string? text = root.TryGetProperty("text", out JsonElement tEl) && tEl.ValueKind == JsonValueKind.String
                ? tEl.GetString()
                : (root.TryGetProperty("message", out JsonElement mEl) && mEl.ValueKind == JsonValueKind.String ? mEl.GetString() : null);

            string? toolName = root.TryGetProperty("tool", out JsonElement toolEl) && toolEl.ValueKind == JsonValueKind.String
                ? toolEl.GetString()
                : (root.TryGetProperty("name", out JsonElement nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : null);

            int inTok = 0;
            int outTok = 0;
            if (root.TryGetProperty("tokens", out JsonElement tokEl) && tokEl.ValueKind == JsonValueKind.Object)
            {
                if (tokEl.TryGetProperty("input", out JsonElement iEl) && iEl.TryGetInt32(out int inV)) inTok = inV;
                if (tokEl.TryGetProperty("output", out JsonElement oEl) && oEl.TryGetInt32(out int outV)) outTok = outV;
            }

            long durationMs = root.TryGetProperty("duration_ms", out JsonElement dEl) && dEl.TryGetInt64(out long d) ? d : 0;
            int exitCode = root.TryGetProperty("exit_code", out JsonElement eEl) && eEl.TryGetInt32(out int ec) ? ec : 0;

            return new HermesStreamEvent(type, text, toolName, inTok, outTok, durationMs, exitCode);
        }
        catch
        {
            return null;
        }
    }

    private static string BuildHermesPrompt(AiConfig config, IReadOnlyList<AiChatMessage> history, string? context)
    {
        StringBuilder sb = new();
        if (!string.IsNullOrWhiteSpace(config.SystemPrompt))
        {
            sb.AppendLine("[INSTRUCTIONS]");
            sb.AppendLine(config.SystemPrompt.Trim());
            sb.AppendLine();
        }

        if (!string.IsNullOrWhiteSpace(context))
        {
            sb.AppendLine("[LIVE INFRASTRUCTURE CONTEXT FROM OPSDESK]");
            sb.AppendLine(context.Trim());
            sb.AppendLine();
        }

        if (history.Count > 1)
        {
            sb.AppendLine("[CONVERSATION HISTORY]");
            foreach (AiChatMessage msg in history.Take(history.Count - 1))
            {
                sb.AppendLine($"{msg.RoleDisplay}: {msg.Content}");
            }
            sb.AppendLine();
        }

        AiChatMessage? latest = history.LastOrDefault();
        if (latest is not null)
        {
            sb.AppendLine("[USER REQUEST]");
            sb.AppendLine(latest.Content);
        }

        return sb.ToString();
    }

    private async Task<HostConfig?> ResolveHermesHostAsync(AiConfig config, CancellationToken ct)
    {
        List<HostConfig> hosts = await hostStore.LoadAsync(ct);
        if (config.HermesHostId.HasValue)
        {
            HostConfig? match = hosts.FirstOrDefault(h => h.Id == config.HermesHostId.Value);
            if (match is not null) return match;
        }

        // Never silently pick a host: Hermes runs commands there, so the user must choose it.
        return null;
    }

    private static IEnumerable<string> SplitLinesCore(string text) =>
        text.Replace("\r\n", "\n").Split('\n');

    private static async IAsyncEnumerable<string> SplitLines(string text)
    {
        foreach (string l in SplitLinesCore(text)) yield return l;
        await Task.CompletedTask;
    }

    /// <summary>Turns transport failures into a failed status instead of throwing, matching ExecuteCommandAsync semantics.</summary>
    private static async IAsyncEnumerable<string> Guard(
        IAsyncEnumerable<string> source,
        SshHostConnector.StreamStatus status,
        [EnumeratorCancellation] CancellationToken ct)
    {
        await using IAsyncEnumerator<string> e = source.GetAsyncEnumerator(ct);
        while (true)
        {
            string line;
            try
            {
                if (!await e.MoveNextAsync()) yield break;
                line = e.Current;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                status.ExitCode = -1;
                status.StdErr = ex.Message;
                yield break;
            }

            yield return line;
        }
    }

    public static string HermesFailureMessage(int exitCode, string? stdErr, string? output)
    {
        if (!string.IsNullOrWhiteSpace(stdErr)) return stdErr.Trim();
        if (!string.IsNullOrWhiteSpace(output)) return StripAnsi(output).Trim();
        return $"Hermes exited with code {exitCode}.";
    }

    private static string StripAnsi(string input) => AnsiRegex().Replace(input, string.Empty);

    private static string StripHermesSessionFooter(string input) =>
        SessionFooterRegex().Replace(input, string.Empty).Trim();

    private static AiChatResponse Fail(string error, long ms) =>
        new(false, string.Empty, error, string.Empty, 0, 0, ms, []);

    [GeneratedRegex(@"\x1B\[[0-9;]*[A-Za-z]")]
    private static partial Regex AnsiRegex();

    [GeneratedRegex(@"\r?\n\s*session_id:\s+\S+\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex SessionFooterRegex();
}
