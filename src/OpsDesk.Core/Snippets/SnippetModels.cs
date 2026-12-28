using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Logging;

namespace OpsDesk.Core.Snippets;

public sealed class CommandSnippet
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "General";
    public string CommandTemplate { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public bool IsMutating { get; set; }
    public bool UseElevation { get; set; }

    /// <summary>Declared mutating flag or a destructive-looking command; use this (not <see cref="IsMutating"/>) to decide whether to confirm.</summary>
    [JsonIgnore]
    public bool EffectiveMutating => IsMutating || SnippetTemplate.LooksDestructive(CommandTemplate);

    public CommandSnippet Clone() => new()
    {
        Id = Id,
        Name = Name,
        Category = Category,
        CommandTemplate = CommandTemplate,
        Description = Description,
        IsMutating = IsMutating,
        UseElevation = UseElevation
    };
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(List<CommandSnippet>))]
internal sealed partial class SnippetJsonContext : JsonSerializerContext;

public sealed class SnippetStore
{
    private readonly string _path;
    private readonly Lock _gate = new();

    public SnippetStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("snippets.json");
    }

    public List<CommandSnippet> Load()
    {
        lock (_gate)
        {
            try
            {
                if (!File.Exists(_path))
                {
                    List<CommandSnippet> defaults = CreateDefaults();
                    Save(defaults);
                    return defaults;
                }

                string json = OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path);
                List<CommandSnippet> loaded;
                try
                {
                    loaded = JsonSerializer.Deserialize(json, SnippetJsonContext.Default.ListCommandSnippet) ?? [];
                }
                catch (JsonException)
                {
                    OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
                    throw;
                }

                // An edited/imported snippet cannot dodge confirmation by claiming to be read-only.
                foreach (CommandSnippet s in loaded)
                    if (!s.IsMutating && SnippetTemplate.LooksDestructive(s.CommandTemplate))
                        s.IsMutating = true;
                return loaded;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Snippets", LogEvents.ActionFailed, $"Failed reading snippets.json: {ex.Message}");
                return CreateDefaults();
            }
        }
    }

    public void Save(IEnumerable<CommandSnippet> snippets)
    {
        lock (_gate)
        {
            List<CommandSnippet> snapshot = snippets.Select(s => s.Clone()).ToList();
            string? dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(snapshot, SnippetJsonContext.Default.ListCommandSnippet);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, json);
        }
    }

    public void Upsert(CommandSnippet snippet)
    {
        lock (_gate)
        {
            List<CommandSnippet> all = Load();
            int idx = all.FindIndex(s => s.Id == snippet.Id);
            CommandSnippet copy = snippet.Clone();
            if (idx >= 0) all[idx] = copy;
            else all.Add(copy);
            Save(all);
        }
    }

    public void Delete(Guid snippetId)
    {
        lock (_gate)
        {
            List<CommandSnippet> all = Load();
            all.RemoveAll(s => s.Id == snippetId);
            Save(all);
        }
    }

    public List<CommandSnippet> ResetDefaults()
    {
        lock (_gate)
        {
            List<CommandSnippet> defaults = CreateDefaults();
            Save(defaults);
            return defaults;
        }
    }

    public static List<CommandSnippet> CreateDefaults() =>
    [
        new()
        {
            Name = "Failed systemd units",
            Category = "Diagnostics",
            Description = "List any failed systemd units on {{host}}.",
            CommandTemplate = "systemctl --failed --no-pager",
            IsMutating = false,
            UseElevation = false
        },
        new()
        {
            Name = "Top disk usage in path",
            Category = "Storage",
            Description = "Largest 20 directories under the given path.",
            CommandTemplate = "du -xhd 1 -- {{path}} 2>/dev/null | sort -hr | head -n 20",
            IsMutating = false,
            UseElevation = false
        },
        new()
        {
            Name = "Listening sockets",
            Category = "Network",
            Description = "Show listening TCP and UDP ports.",
            CommandTemplate = "ss -tulnp",
            IsMutating = false,
            UseElevation = false
        },
        new()
        {
            Name = "Journal tail for service",
            Category = "Logs",
            Description = "Show the last 80 journal lines for a unit.",
            CommandTemplate = "journalctl -n 80 --no-pager -u {{service}}",
            IsMutating = false,
            UseElevation = true
        },
        new()
        {
            Name = "Docker container summary",
            Category = "Docker",
            Description = "Compact running container names, status, and ports.",
            CommandTemplate = "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'",
            IsMutating = false,
            UseElevation = false
        },
        new()
        {
            Name = "Restart systemd service",
            Category = "Systemd",
            Description = "Restart a systemd service and print its latest status.",
            CommandTemplate = "systemctl restart -- {{service}} && systemctl status --no-pager -n 10 -- {{service}}",
            IsMutating = true,
            UseElevation = true
        },
        new()
        {
            Name = "Restart Docker container",
            Category = "Docker",
            Description = "Restart a Docker container by name.",
            CommandTemplate = "docker restart -- {{container}}",
            IsMutating = true,
            UseElevation = false
        },
        new()
        {
            Name = "Test & reload Nginx",
            Category = "Web",
            Description = "Validate Nginx config syntax before reloading.",
            CommandTemplate = "nginx -t && systemctl reload nginx",
            IsMutating = true,
            UseElevation = true
        }
    ];
}
