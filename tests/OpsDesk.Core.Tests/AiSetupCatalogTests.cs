using OpsDesk.Core.Ai;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AiSetupCatalogTests
{
    [Fact]
    public void AiProviderCatalog_covers_every_preset_with_valid_defaults()
    {
        foreach (AiProviderPreset preset in Enum.GetValues<AiProviderPreset>())
        {
            AiProviderDescriptor desc = AiProviderCatalog.Get(preset);
            Assert.Equal(preset, desc.Preset);
            Assert.False(string.IsNullOrWhiteSpace(desc.DisplayName));
            Assert.False(string.IsNullOrWhiteSpace(desc.Tagline));

            (string url, string model) = AiConfig.GetPresetDefaults(preset);
            Assert.Equal(desc.DefaultBaseUrl, url);
            Assert.Equal(desc.DefaultModel, model);
        }
    }

    [Fact]
    public void NormalizeBaseUrl_handles_openwebui_ollama_and_pasted_endpoints()
    {
        Assert.Equal("http://192.0.2.10:3000/api",
            AiProviderCatalog.NormalizeBaseUrl("http://192.0.2.10:3000", AiProviderPreset.OpenWebUi));
        Assert.Equal("http://192.0.2.10:3000/api",
            AiProviderCatalog.NormalizeBaseUrl("http://192.0.2.10:3000/api/chat/completions", AiProviderPreset.OpenWebUi));
        Assert.Equal("http://192.0.2.10:3000/api",
            AiProviderCatalog.NormalizeBaseUrl("http://192.0.2.10:3000/api/models/", AiProviderPreset.OpenWebUi));

        Assert.Equal("http://localhost:11434/v1",
            AiProviderCatalog.NormalizeBaseUrl("http://localhost:11434/", AiProviderPreset.Ollama));
        Assert.Equal("https://opencode.ai/zen/v1",
            AiProviderCatalog.NormalizeBaseUrl("https://opencode.ai/zen/v1/chat/completions", AiProviderPreset.OpenCode));
        Assert.Equal("https://api.openai.com/v1",
            AiProviderCatalog.NormalizeBaseUrl("https://api.openai.com/v1/", AiProviderPreset.OpenAI));
    }

    [Fact]
    public void DetectEnvironmentApiKey_picks_first_present_variable()
    {
        var env = new Dictionary<string, string?> { ["GOOGLE_API_KEY"] = "  gem-secret-123  " };
        (string EnvVar, string Value)? found = AiProviderCatalog.DetectEnvironmentApiKey(
            AiProviderPreset.Gemini,
            k => env.GetValueOrDefault(k));

        Assert.NotNull(found);
        Assert.Equal("GOOGLE_API_KEY", found!.Value.EnvVar);
        Assert.Equal("gem-secret-123", found.Value.Value);

        Assert.Null(AiProviderCatalog.DetectEnvironmentApiKey(AiProviderPreset.Ollama, _ => "ignored"));
    }

    [Fact]
    public void IsConfigured_distinguishes_key_required_local_and_hermes()
    {
        Assert.False(AiProviderCatalog.IsConfigured(null, 0));

        // Default Hermes without hosts is unconfigured
        Assert.False(AiProviderCatalog.IsConfigured(new AiConfig { Preset = AiProviderPreset.HermesSsh }, savedHostCount: 0));
        Assert.True(AiProviderCatalog.IsConfigured(
            new AiConfig { Preset = AiProviderPreset.HermesSsh, HermesHostId = Guid.NewGuid() },
            savedHostCount: 1));

        // Key-required presets require ProtectedApiKey
        var openCodeNoKey = new AiConfig
        {
            Preset = AiProviderPreset.OpenCode,
            BaseUrl = "https://opencode.ai/zen/v1",
            Model = "claude-sonnet-4-5"
        };
        Assert.False(AiProviderCatalog.IsConfigured(openCodeNoKey, 0));

        openCodeNoKey.ProtectedApiKey = "encrypted-blob";
        Assert.True(AiProviderCatalog.IsConfigured(openCodeNoKey, 0));

        // Local Ollama works without any API key or hosts
        var ollama = new AiConfig
        {
            Preset = AiProviderPreset.Ollama,
            BaseUrl = "http://localhost:11434",
            Model = "llama3.2"
        };
        Assert.True(AiProviderCatalog.IsConfigured(ollama, 0));
    }
}
