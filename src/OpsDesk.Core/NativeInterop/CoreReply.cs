using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace OpsDesk.Core.NativeInterop;

/// <summary>Reads what the Rust core answers: a value, a rejected argument or a failed operation.</summary>
internal static class CoreReply
{
    internal static T? Read<T>(string? reply, JsonTypeInfo<T> type, Func<string, Exception> failed)
    {
        if (reply is null) throw failed("The core did not answer.");
        using JsonDocument document = JsonDocument.Parse(reply);
        JsonElement root = document.RootElement;
        if (root.TryGetProperty("ok", out JsonElement value))
            return value.ValueKind == JsonValueKind.Null ? default : value.Deserialize(type);
        string message = root.GetProperty("error").GetString() ?? "";
        if (root.GetProperty("param").GetString() is not { } parameter) throw failed(message);
        throw root.TryGetProperty("range", out _)
            ? new ArgumentOutOfRangeException(parameter, message)
            : new ArgumentException(message, parameter);
    }

    internal static JsonNode? Node<T>(T value, JsonTypeInfo<T> type) => JsonSerializer.SerializeToNode(value, type);
}
