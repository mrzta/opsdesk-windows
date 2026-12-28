using System.Text.Json;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupVerificationTreeTests
{

    private static string Node(string type, string path, long size = 1, string? mtime = "2026-11-29T01:02:03Z") =>
        JsonSerializer.Serialize(new { struct_type = "node", type, path, size, mtime });
}
