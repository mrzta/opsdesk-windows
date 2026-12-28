using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.History;

public sealed record MetricSample(DateTimeOffset T, double Cpu, double Mem, double Disk, double Rx, double Tx, double Load1, bool Online);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(MetricSample))]
internal sealed partial class HistoryJsonContext : JsonSerializerContext;
