using System.Text.Json;

namespace OpsDesk.Core.Ai;

public sealed record AiProviderDescriptor(
    AiProviderPreset Preset,
    string DisplayName,
    string Tagline,
    string DefaultBaseUrl,
    string DefaultModel,
    bool RequiresApiKey,
    bool RequiresSshHost,
    string ApiKeyHint,
    string? DocsUrl,
    string[] EnvVarNames);

/// <summary>
/// Provider metadata, URL normalization, environment API key detection, and readiness evaluation
/// modeled on OpenCode / Open WebUI / OpenAI-compatible setup flows.
/// </summary>
public static class AiProviderCatalog
{
    public static IReadOnlyList<AiProviderDescriptor> All { get; } =
    [
        new(AiProviderPreset.OpenAI,
            "OpenAI API",
            "Official OpenAI Chat Completions API (GPT-4.1, o3, etc.).",
            "https://api.openai.com/v1",
            "gpt-4.1-mini",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Paste your OpenAI secret key (sk-...). Encrypted at rest via Windows DPAPI.",
            DocsUrl: "https://platform.openai.com/api-keys",
            EnvVarNames: ["OPENAI_API_KEY"]),

        new(AiProviderPreset.OpenRouter,
            "OpenRouter",
            "Unified API gateway to Claude, GPT, Gemini, DeepSeek, and open-weight models.",
            "https://openrouter.ai/api/v1",
            "anthropic/claude-sonnet-4",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Paste your OpenRouter API key (sk-or-...). Encrypted at rest via Windows DPAPI.",
            DocsUrl: "https://openrouter.ai/keys",
            EnvVarNames: ["OPENROUTER_API_KEY"]),

        new(AiProviderPreset.Gemini,
            "Google Gemini (OpenAI-compat)",
            "Google Gemini API using the OpenAI-compatible endpoint.",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "gemini-2.5-flash",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Paste a Google AI Studio Gemini API key. Encrypted at rest via Windows DPAPI.",
            DocsUrl: "https://aistudio.google.com/apikey",
            EnvVarNames: ["GEMINI_API_KEY", "GOOGLE_API_KEY"]),

        new(AiProviderPreset.OpenWebUi,
            "Open WebUI (Self-hosted)",
            "Connect to your own Open WebUI instance (/api/chat/completions & /api/models).",
            "http://localhost:3000/api",
            "llama3.2",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Open WebUI → Settings → Account → API Keys. Pair with an SSH Tunnel if bound to 127.0.0.1.",
            DocsUrl: "https://docs.openwebui.com/",
            EnvVarNames: ["OPENWEBUI_API_KEY"]),

        new(AiProviderPreset.OpenCode,
            "OpenCode / Zen",
            "OpenCode OpenAI-compatible gateway / endpoint.",
            "https://opencode.ai/zen/v1",
            "claude-sonnet-4-5",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Paste your OpenCode API key. Encrypted at rest via Windows DPAPI.",
            DocsUrl: "https://opencode.ai/docs",
            EnvVarNames: ["OPENCODE_API_KEY"]),

        new(AiProviderPreset.Groq,
            "Groq Cloud",
            "Ultra-fast open-weight inference over OpenAI-compatible HTTP.",
            "https://api.groq.com/openai/v1",
            "llama-3.3-70b-versatile",
            RequiresApiKey: true,
            RequiresSshHost: false,
            ApiKeyHint: "Paste your Groq Console API key (gsk_...). Encrypted at rest via Windows DPAPI.",
            DocsUrl: "https://console.groq.com/keys",
            EnvVarNames: ["GROQ_API_KEY"]),

        new(AiProviderPreset.Ollama,
            "Ollama (Local / LAN)",
            "Run local models with zero API key needed (or tunnel to a GPU host via SSH).",
            "http://localhost:11434/v1",
            "llama3.2",
            RequiresApiKey: false,
            RequiresSshHost: false,
            ApiKeyHint: "No API key required for local Ollama unless fronted by an auth proxy.",
            DocsUrl: "https://ollama.com",
            EnvVarNames: []),

        new(AiProviderPreset.LmStudio,
            "LM Studio (Local)",
            "Local OpenAI-compatible server bundled with LM Studio.",
            "http://localhost:1234/v1",
            "local-model",
            RequiresApiKey: false,
            RequiresSshHost: false,
            ApiKeyHint: "No API key required by default in LM Studio.",
            DocsUrl: "https://lmstudio.ai",
            EnvVarNames: []),

        new(AiProviderPreset.Custom,
            "Custom OpenAI-Compatible Endpoint",
            "Any vLLM, LiteLLM, LocalAI, llama.cpp, or internal OpenAI-compatible gateway.",
            "https://api.openai.com/v1",
            "gpt-4.1-mini",
            RequiresApiKey: false,
            RequiresSshHost: false,
            ApiKeyHint: "Optional Bearer token depending on your gateway.",
            DocsUrl: null,
            EnvVarNames: ["OPENAI_API_KEY"]),

        new(AiProviderPreset.HermesSsh,
            "Hermes Agent (SSH on Host)",
            "Invoke an existing Hermes CLI agent already installed on a managed Linux SSH server.",
            string.Empty,
            string.Empty,
            RequiresApiKey: false,
            RequiresSshHost: true,
            ApiKeyHint: "Uses the Linux host's configured SSH connection instead of a local API key.",
            DocsUrl: null,
            EnvVarNames: [])
    ];

    public static AiProviderDescriptor Get(AiProviderPreset preset) =>
        All.FirstOrDefault(d => d.Preset == preset)
        ?? All.First(d => d.Preset == AiProviderPreset.Custom);

    public static string NormalizeBaseUrl(string? rawUrl, AiProviderPreset preset)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return string.Empty;
        string url = rawUrl.Trim().TrimEnd('/');

        if (url.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase))
            url = url[..^"/chat/completions".Length].TrimEnd('/');
        else if (url.EndsWith("/models", StringComparison.OrdinalIgnoreCase))
            url = url[..^"/models".Length].TrimEnd('/');

        if (Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && string.IsNullOrEmpty(uri.AbsolutePath.Trim('/')))
        {
            if (preset == AiProviderPreset.OpenWebUi)
                return url + "/api";
            if (preset is AiProviderPreset.Ollama or AiProviderPreset.LmStudio)
                return url + "/v1";
        }

        return url;
    }

    public static (string EnvVar, string Value)? DetectEnvironmentApiKey(
        AiProviderPreset preset,
        Func<string, string?>? getEnv = null)
    {
        AiProviderDescriptor descriptor = Get(preset);
        if (descriptor.EnvVarNames.Length == 0) return null;

        Func<string, string?> reader = getEnv ?? Environment.GetEnvironmentVariable;
        foreach (string name in descriptor.EnvVarNames)
        {
            string? val = reader(name);
            if (!string.IsNullOrWhiteSpace(val))
                return (name, val.Trim());
        }

        return null;
    }

    public static bool IsConfigured(AiConfig? config, int savedHostCount)
    {
        if (config is null) return false;
        if (config.Preset == AiProviderPreset.HermesSsh)
            return savedHostCount > 0 && config.HermesHostId is { } hid && hid != Guid.Empty;

        AiProviderDescriptor desc = Get(config.Preset);
        string normalized = NormalizeBaseUrl(config.BaseUrl, config.Preset);
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out Uri? uri)
            || uri.Scheme is not ("http" or "https"))
            return false;

        if (string.IsNullOrWhiteSpace(config.Model))
            return false;

        return !desc.RequiresApiKey || !string.IsNullOrWhiteSpace(config.ProtectedApiKey);
    }
}
