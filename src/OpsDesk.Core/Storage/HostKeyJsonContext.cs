using System.Text.Json.Serialization;

namespace OpsDesk.Core.Storage;

internal sealed class SecuritySettings
{
    public bool VerifyHostKeys { get; set; } = true;
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(Dictionary<string, KnownHostEntry>))]
[JsonSerializable(typeof(SecuritySettings))]
internal sealed partial class HostKeyJsonContext : JsonSerializerContext;
