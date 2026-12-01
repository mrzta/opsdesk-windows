namespace OpsDesk.Core.Ai;

public enum AiProviderPreset
{
    HermesSsh = 0,
    OpenAI = 1,
    Ollama = 2,
    OpenRouter = 3,
    Gemini = 4,
    Custom = 5,
    OpenWebUi = 6,
    LmStudio = 7,
    Groq = 8,
    OpenCode = 9
}

public sealed class AiConfig
{
    public const string DefaultSystemPrompt =
        "You are OpsDesk AI, an expert Linux infrastructure and DevOps assistant. " +
        "Analyze the supplied live host telemetry and deep audit context concisely and accurately. " +
        "When recommending shell commands, wrap each runnable Linux command in a ```bash code block and briefly explain its impact.";

    public AiProviderPreset Preset { get; set; } = AiProviderPreset.OpenAI;

    // Hermes over SSH settings (plug-and-play using existing hermes install on a managed host)
    public Guid? HermesHostId { get; set; }
    public string HermesBinaryPath { get; set; } = "hermes";
    public string HermesReasoningLevel { get; set; } = "default";
    public bool HermesSafeMode { get; set; } = true;

    // Direct OpenAI-compatible HTTP API settings
    public string BaseUrl { get; set; } = "https://api.openai.com/v1";
    public string Model { get; set; } = string.Empty;
    public string? ProtectedApiKey { get; set; }
    public string SystemPrompt { get; set; } = DefaultSystemPrompt;
    public double Temperature { get; set; } = 0.2;
    public int MaxTokens { get; set; } = 2048;

    // Granular context controls so the user decides exactly what telemetry is shared
    public bool IncludeLiveMetrics { get; set; } = true;
    public bool IncludeAuditOverview { get; set; } = true;
    public bool IncludeDockerDetails { get; set; } = true;
    public bool IncludeBackupDetails { get; set; } = true;
    public bool IncludeServicesAndCron { get; set; } = true;

    public string CustomHeaders { get; set; } = string.Empty;

    public static (string BaseUrl, string DefaultModel) GetPresetDefaults(AiProviderPreset preset)
    {
        AiProviderDescriptor d = AiProviderCatalog.Get(preset);
        return (d.DefaultBaseUrl, d.DefaultModel);
    }

    public AiConfig Clone() => new()
    {
        Preset = Preset,
        HermesHostId = HermesHostId,
        HermesBinaryPath = HermesBinaryPath,
        HermesReasoningLevel = HermesReasoningLevel,
        HermesSafeMode = HermesSafeMode,
        BaseUrl = BaseUrl,
        Model = Model,
        ProtectedApiKey = ProtectedApiKey,
        SystemPrompt = SystemPrompt,
        Temperature = Temperature,
        MaxTokens = MaxTokens,
        IncludeLiveMetrics = IncludeLiveMetrics,
        IncludeAuditOverview = IncludeAuditOverview,
        IncludeDockerDetails = IncludeDockerDetails,
        IncludeBackupDetails = IncludeBackupDetails,
        IncludeServicesAndCron = IncludeServicesAndCron,
        CustomHeaders = CustomHeaders
    };
}

public sealed record AiChatMessage(
    string Role,
    string Content,
    DateTimeOffset TimestampUtc)
{
    public bool IsUser => Role.Equals("user", StringComparison.OrdinalIgnoreCase);
    public string RoleDisplay => IsUser ? "You" : "OpsDesk AI";
    public string TimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
}

public sealed record AiChatResponse(
    bool Success,
    string Content,
    string? ErrorMessage,
    string ModelUsed,
    int PromptTokens,
    int CompletionTokens,
    long DurationMs,
    IReadOnlyList<string> SuggestedCommands);

public sealed record AiStreamChunk(
    string? TextDelta,
    string? StatusNote,
    bool IsComplete,
    AiChatResponse? FinalResponse);
