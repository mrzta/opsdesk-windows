using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

/// <summary>Calls the security logic in the Rust core. C# only holds the data types and runs the commands.</summary>
internal static class SecurityCore
{
    internal static T? Call<T>(string operation, JsonObject args, JsonTypeInfo<T> type) =>
        CoreReply.Read(RustCore.SecurityCall(operation, args.ToJsonString()), type, message => new InvalidOperationException(message));

    internal static T Get<T>(string operation, JsonObject args, JsonTypeInfo<T> type) where T : class =>
        Call(operation, args, type) ?? throw new InvalidOperationException("The security core returned nothing.");

    internal static string Text(string operation, JsonObject args) => Get(operation, args, SecurityCoreJson.Default.String);

    internal static string Command(string operation, PrivilegeEscalationMode elevation, JsonObject? args = null)
    {
        args ??= [];
        args["elevation"] = (int)elevation;
        return Text(operation, args);
    }

    internal static string Time(DateTimeOffset value) => value.ToString("O");
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(SecurityReport))]
[JsonSerializable(typeof(SecuritySummary))]
[JsonSerializable(typeof(SecurityView))]
[JsonSerializable(typeof(LookupResult))]
[JsonSerializable(typeof(IReadOnlyList<SecurityIssue>))]
internal sealed partial class SecurityCoreJson : JsonSerializerContext;
