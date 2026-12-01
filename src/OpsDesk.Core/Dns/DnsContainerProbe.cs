using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Dns;

public enum DnsContainerTool
{
    ResolvConf,
    Getent,
    Resolvectl
}

public enum DnsContainerToolState
{
    Unknown,
    Ok,
    Missing,
    PermissionDenied,
    Failed,
    TimedOut
}

/// <summary>One address returned by a container-local resolver tool.</summary>
public sealed record DnsContainerAddress(string Address, string Type);

/// <summary>Availability of one read-only input. Missing and denied never become empty success.</summary>
public sealed record DnsContainerToolProbe(DnsContainerTool Tool, DnsContainerToolState State, string? Error = null);

/// <summary>The DNS viewpoint inside one Docker or Podman container.</summary>
public sealed record DnsContainerProbeResult(
    DnsResolverRuntime Runtime,
    string Container,
    string Name,
    string Type,
    IReadOnlyList<string> Nameservers,
    IReadOnlyList<string> SearchDomains,
    IReadOnlyList<string> Options,
    IReadOnlyList<DnsContainerAddress> GetentAnswers,
    IReadOnlyList<DnsContainerAddress> ResolvectlAnswers,
    DnsContainerToolProbe ResolvConf,
    DnsContainerToolProbe Getent,
    DnsContainerToolProbe Resolvectl,
    DnsResolverStatus Status,
    string? Error = null)
{
    public IReadOnlyList<DnsContainerAddress> Answers => GetentAnswers.Concat(ResolvectlAnswers).ToArray();
}

/// <summary>
/// Bounded, read-only DNS inspection inside a selected container. Only nameserver, search and
/// options directives are projected from <c>/etc/resolv.conf</c>; the file and process environment
/// are never dumped. No elevation or mutating container operation is exposed.
/// </summary>
public static class DnsContainerProbe
{
    private const string TagPrefix = "@@DNSCON|";

    private static readonly Regex OptionRx = new(
        "^[a-z0-9][a-z0-9_-]*(?::[a-z0-9][a-z0-9_.-]*)?$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static string ValidateType(string? type)
    {
        string value = (type ?? "").Trim().ToUpperInvariant();
        if (value is not ("A" or "AAAA"))
            throw new ArgumentException("Container DNS probes support only A and AAAA.", nameof(type));
        return value;
    }

    public static string Command(DnsResolverTarget target, string name, string type)
    {
        ArgumentNullException.ThrowIfNull(target);
        DnsResolverTargets.Validate(target);
        if (target.Source != DnsResolverSourceKind.Container)
            throw new ArgumentException("Container DNS probes require a container target.", nameof(target));
        return Command(target.Runtime, target.ContainerId ?? target.Name, name, type);
    }

    public static string Command(DnsResolverRuntime runtime, string container, string name, string type)
    {
        string runtimeName = RequireRuntime(runtime);
        string validContainer = DnsResolverTargets.ValidateContainer(container);
        string validName = DnsNames.ValidateDomain(name, "DNS name");
        string validType = ValidateType(type);
        string body = BuildScript(runtimeName, validContainer, validName, validType);
        string command = $"{runtimeName} exec {DnsResolverText.Q(validContainer)} sh -c {DnsResolverText.Q(body)} </dev/null 2>&1";
        return DnsResolverText.Lf(command);
    }

    public static string DockerCommand(string container, string name, string type) =>
        Command(DnsResolverRuntime.Docker, container, name, type);

    public static string PodmanCommand(string container, string name, string type) =>
        Command(DnsResolverRuntime.Podman, container, name, type);

    public static DnsContainerProbeResult Parse(string? output, DnsResolverTarget target, string name, string type)
    {
        ArgumentNullException.ThrowIfNull(target);
        DnsResolverTargets.Validate(target);
        if (target.Source != DnsResolverSourceKind.Container)
            throw new ArgumentException("Container DNS probes require a container target.", nameof(target));
        return Parse(output, target.Runtime, target.ContainerId ?? target.Name, name, type);
    }

    public static DnsContainerProbeResult Parse(string? output, DnsResolverRuntime runtime, string container, string name, string type)
    {
        _ = RequireRuntime(runtime);
        string validContainer = DnsResolverTargets.ValidateContainer(container);
        string validName = DnsNames.ValidateDomain(name, "DNS name");
        string validType = ValidateType(type);
        try
        {
            return ParseCore(output, runtime, validContainer, validName, validType);
        }
        catch
        {
            return UnknownResult(runtime, validContainer, validName, validType,
                "Container probe output could not be parsed.");
        }
    }

    private static DnsContainerProbeResult ParseCore(
        string? output,
        DnsResolverRuntime runtime,
        string container,
        string name,
        string type)
    {
        var nameservers = new List<string>();
        var searchDomains = new List<string>();
        var options = new List<string>();
        var getentAnswers = new List<DnsContainerAddress>();
        var resolvectlAnswers = new List<DnsContainerAddress>();
        var nameserverSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var searchSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var optionSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var getentSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var resolvectlSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var states = new Dictionary<DnsContainerTool, DnsContainerToolState>
        {
            [DnsContainerTool.ResolvConf] = DnsContainerToolState.Unknown,
            [DnsContainerTool.Getent] = DnsContainerToolState.Unknown,
            [DnsContainerTool.Resolvectl] = DnsContainerToolState.Unknown
        };
        var errors = new List<(DnsContainerTool? Tool, string Message)>();
        bool metaSeen = false;
        bool metaMatches = false;
        bool completed = false;
        bool sawTag = false;
        bool outerPermission = false;
        bool outerMissing = false;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            if (!line.StartsWith(TagPrefix, StringComparison.Ordinal))
            {
                if (!metaSeen && IsPermissionText(line)) outerPermission = true;
                if (!metaSeen && IsMissingText(line)) outerMissing = true;
                continue;
            }

            sawTag = true;
            string[] fields = line[TagPrefix.Length..].Split('|');
            if (fields.Length == 0) continue;
            if (fields[0] == "META")
            {
                if (fields.Length != 5) continue;
                metaSeen = true;
                metaMatches = TryParseRuntime(fields[1]) == runtime
                    && string.Equals(fields[2], container, StringComparison.Ordinal)
                    && string.Equals(fields[3], name, StringComparison.Ordinal)
                    && string.Equals(fields[4], type, StringComparison.Ordinal);
                continue;
            }

            if (!metaSeen || !metaMatches) continue;
            switch (fields[0])
            {
                case "TOOL" when fields.Length == 4:
                    if (TryParseTool(fields[1], out DnsContainerTool tool) && TryParseState(fields[2], out DnsContainerToolState state))
                    {
                        states[tool] = state;
                        if (fields[3].Length > 0) AddError(errors, tool, fields[3]);
                    }
                    break;

                case "ERROR" when fields.Length >= 2:
                    AddError(errors, null, string.Join('|', fields[1..]));
                    break;

                case "RESOLVCONF" when fields.Length == 3:
                    ParseResolvConf(fields[1], fields[2], nameservers, searchDomains, options,
                        nameserverSet, searchSet, optionSet);
                    break;

                case "GETENT" when fields.Length >= 2:
                    string getentText = string.Join('|', fields[1..]);
                    ObserveToolOutput(DnsContainerTool.Getent, getentText, states, errors);
                    ParseGetentAnswer(getentText, type, getentAnswers, getentSet);
                    break;

                case "RESOLVECTL" when fields.Length >= 2:
                    string resolvectlText = string.Join('|', fields[1..]);
                    ObserveToolOutput(DnsContainerTool.Resolvectl, resolvectlText, states, errors);
                    ParseResolvectlAnswers(resolvectlText, type, resolvectlAnswers, resolvectlSet);
                    break;

                case "STATUS" when (fields.Length == 2 || fields.Length == 3) && fields[1] == "done":
                    completed = true;
                    break;
            }
        }

        if (!metaSeen)
        {
            if (outerPermission) AddError(errors, null, "Container runtime access was denied.");
            if (outerMissing) AddError(errors, null, "Container runtime was not found.");
            if (sawTag && !outerPermission && !outerMissing)
                AddError(errors, null, "Container probe metadata was missing or invalid.");
        }
        else if (!metaMatches)
        {
            AddError(errors, null, "Tagged output belongs to a different container probe.");
        }
        else if (!completed)
        {
            AddError(errors, null, "Container probe did not complete.");
        }

        if (states[DnsContainerTool.Getent] != DnsContainerToolState.Ok) getentAnswers.Clear();
        if (states[DnsContainerTool.Resolvectl] != DnsContainerToolState.Ok) resolvectlAnswers.Clear();

        bool hasData = nameservers.Count > 0 || searchDomains.Count > 0 || options.Count > 0
            || getentAnswers.Count > 0 || resolvectlAnswers.Count > 0;
        bool hasToolEvidence = states.Values.Any(state => state != DnsContainerToolState.Unknown);
        DnsResolverStatus status;
        if (metaSeen && metaMatches && completed
            && states[DnsContainerTool.ResolvConf] == DnsContainerToolState.Ok
            && states[DnsContainerTool.Getent] == DnsContainerToolState.Ok
            && states[DnsContainerTool.Resolvectl] == DnsContainerToolState.Ok)
        {
            status = DnsResolverStatus.Healthy;
        }
        else if (metaSeen && metaMatches && (hasData || hasToolEvidence))
        {
            status = DnsResolverStatus.Degraded;
        }
        else
        {
            status = DnsResolverStatus.Unknown;
        }

        DnsContainerToolProbe resolvConf = ToolResult(DnsContainerTool.ResolvConf, states, errors);
        DnsContainerToolProbe getent = ToolResult(DnsContainerTool.Getent, states, errors);
        DnsContainerToolProbe resolvectl = ToolResult(DnsContainerTool.Resolvectl, states, errors);
        string? error = FirstError(errors, null) ?? resolvConf.Error ?? getent.Error ?? resolvectl.Error;
        if (status == DnsResolverStatus.Healthy) error = null;

        return new DnsContainerProbeResult(
            runtime, container, name, type,
            nameservers.ToArray(), searchDomains.ToArray(), options.ToArray(),
            getentAnswers.ToArray(), resolvectlAnswers.ToArray(),
            resolvConf, getent, resolvectl, status, error);
    }

    private static string BuildScript(string runtimeName, string container, string name, string type) => $$"""
        printf '@@DNSCON|META|{{runtimeName}}|{{container}}|{{name}}|{{type}}\n'
        for required in timeout awk head sed; do
          if ! command -v "$required" >/dev/null 2>&1; then
            printf '@@DNSCON|ERROR|%s was not found; probe was not run\n' "$required"
            printf '@@DNSCON|STATUS|incomplete|\n'
            exit 0
          fi
        done

        if [ ! -e /etc/resolv.conf ]; then
          printf '@@DNSCON|TOOL|resolv|missing|/etc/resolv.conf was not found\n'
        elif [ ! -r /etc/resolv.conf ]; then
          printf '@@DNSCON|TOOL|resolv|permission|/etc/resolv.conf is not readable\n'
        else
          resolv=$(timeout 3s awk '
            {
              if (emitted >= 64) exit
              sub(/[[:space:]]*[#;].*$/, "", $0)
              sub(/^[[:space:]]+/, "", $0)
              sub(/[[:space:]]+$/, "", $0)
              if ($0 == "") next
              count=split($0, part, /[[:space:]]+/)
              key=tolower(part[1])
              if (key != "nameserver" && key != "search" && key != "options") next
              value=""
              for (i=2; i<=count && i<=34; i++) {
                item=substr(part[i], 1, 160)
                if (item ~ /[|[:cntrl:]]/) continue
                if (key == "nameserver" && item !~ /^[0-9A-Fa-f:.%_-]+$/) continue
                if (key == "search" && item !~ /^[A-Za-z0-9_.-]+$/) continue
                if (key == "options") {
                  if (item !~ /^[A-Za-z0-9_:-]+$/) continue
                  split(item, optionPart, ":")
                  optionName=tolower(optionPart[1])
                  if (optionName == "password" || optionName == "passwd" || optionName == "token" || optionName == "secret" || optionName == "authorization" || optionName ~ /^api[_-]?key$/) continue
                }
                value=value (value == "" ? "" : " ") item
              }
              if (value != "") {
                printf "@@DNSCON|RESOLVCONF|%s|%s\n", key, value
                emitted++
              }
            }
          ' /etc/resolv.conf </dev/null 2>/dev/null)
          rc=$?
          if [ "$rc" -eq 0 ]; then
            printf '@@DNSCON|TOOL|resolv|ok|\n'
            printf '%s\n' "$resolv" | head -n 64
          elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            printf '@@DNSCON|TOOL|resolv|timedout|resolv.conf projection timed out\n'
          elif [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
            printf '@@DNSCON|TOOL|resolv|missing|resolv.conf projection is unavailable\n'
          else
            printf '@@DNSCON|TOOL|resolv|failed|resolv.conf projection failed\n'
          fi
        fi

        query_tool() {
          tool=$1
          tag=$2
          shift 2
          if ! command -v "$tool" >/dev/null 2>&1; then
            printf '@@DNSCON|TOOL|%s|missing|%s was not found\n' "$tool" "$tool"
            return
          fi
          result=$(timeout 6s "$@" </dev/null 2>&1)
          rc=$?
          case "$rc" in
            0) printf '@@DNSCON|TOOL|%s|ok|\n' "$tool" ;;
            124|137) printf '@@DNSCON|TOOL|%s|timedout|%s timed out\n' "$tool" "$tool" ;;
            126|127) printf '@@DNSCON|TOOL|%s|missing|%s is unavailable\n' "$tool" "$tool" ;;
            *) printf '@@DNSCON|TOOL|%s|failed|%s exited with status %s\n' "$tool" "$tool" "$rc" ;;
          esac
          printf '%s\n' "$result" | head -n 64 | sed "s/^/@@DNSCON|$tag|/"
        }

        query_tool getent GETENT getent ahosts {{DnsResolverText.Q(name)}}
        query_tool resolvectl RESOLVECTL resolvectl query {{DnsResolverText.Q(name)}}
        printf '@@DNSCON|STATUS|done|\n'
        """;

    private static void ParseResolvConf(
        string key,
        string value,
        List<string> nameservers,
        List<string> searchDomains,
        List<string> options,
        HashSet<string> nameserverSet,
        HashSet<string> searchSet,
        HashSet<string> optionSet)
    {
        string[] tokens = value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || tokens.Length > 34) return;
        switch (key.Trim().ToLowerInvariant())
        {
            case "nameserver" when tokens.Length == 1:
                if (ParseAddress(tokens[0]) is { } address)
                    AddUnique(nameservers, nameserverSet, address.Address, 16);
                break;

            case "search":
                foreach (string token in tokens)
                {
                    string? domain = NormalizeSearchDomain(token);
                    if (domain is not null) AddUnique(searchDomains, searchSet, domain, 32);
                }
                break;

            case "options":
                foreach (string token in tokens)
                {
                    string option = token.Trim().ToLowerInvariant();
                    if (OptionRx.IsMatch(option) && !IsCredentialOption(option))
                        AddUnique(options, optionSet, option, 32);
                }
                break;
        }
    }

    private static void ParseGetentAnswer(
        string text,
        string type,
        List<DnsContainerAddress> answers,
        HashSet<string> seen)
    {
        string[] tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || ParseAddress(tokens[0]) is not { } address || address.Type != type) return;
        AddAnswer(answers, seen, address.Address, address.Type, 64);
    }

    private static void ParseResolvectlAnswers(
        string text,
        string type,
        List<DnsContainerAddress> answers,
        HashSet<string> seen)
    {
        string[] tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        bool hasA = tokens.Any(token => string.Equals(token, "A", StringComparison.OrdinalIgnoreCase));
        bool hasAaaa = tokens.Any(token => string.Equals(token, "AAAA", StringComparison.OrdinalIgnoreCase));
        foreach (string token in tokens)
        {
            if (ParseAddress(token) is not { } address || address.Type != type) continue;
            if (hasA && !hasAaaa && address.Type != "A") continue;
            if (hasAaaa && !hasA && address.Type != "AAAA") continue;
            AddAnswer(answers, seen, address.Address, address.Type, 64);
        }
    }

    private static (string Address, string Type)? ParseAddress(string token)
    {
        string text = token.Trim().Trim('(', ')', '[', ']', ',', ';').TrimEnd('.');
        if (text.Length is 0 or > 255) return null;
        int scopeIndex = text.IndexOf('%');
        string addressText = scopeIndex >= 0 ? text[..scopeIndex] : text;
        string? scope = scopeIndex >= 0 ? text[(scopeIndex + 1)..] : null;
        if (!IPAddress.TryParse(addressText, out IPAddress? address)) return null;
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return null;
        if (scope is not null)
        {
            if (address.AddressFamily != AddressFamily.InterNetworkV6 || scope.Length is 0 or > 64
                || !scope.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
                return null;
        }

        string normalized = address.ToString();
        if (scope is not null) normalized += "%" + scope;
        string recordType = address.AddressFamily == AddressFamily.InterNetwork ? "A" : "AAAA";
        return (normalized, recordType);
    }

    private static bool IsCredentialOption(string option)
    {
        int colon = option.IndexOf(':');
        string name = colon >= 0 ? option[..colon] : option;
        if (name is "password" or "passwd" or "token" or "secret" or "authorization") return true;
        if (!name.StartsWith("api", StringComparison.Ordinal)) return false;
        string suffix = name[3..];
        if (suffix.StartsWith('-') || suffix.StartsWith('_')) suffix = suffix[1..];
        return suffix == "key";
    }

    private static string? NormalizeSearchDomain(string token)
    {
        string domain = token.Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length is 0 or > 253 || IPAddress.TryParse(domain, out _)) return null;
        foreach (string label in domain.Split('.'))
        {
            if (label.Length is 0 or > 63 || !char.IsAsciiLetterOrDigit(label[0])
                || !char.IsAsciiLetterOrDigit(label[^1]))
                return null;
            if (!label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return null;
        }
        return domain;
    }

    private static void ObserveToolOutput(
        DnsContainerTool tool,
        string text,
        Dictionary<DnsContainerTool, DnsContainerToolState> states,
        List<(DnsContainerTool? Tool, string Message)> errors)
    {
        if (text.Length == 0) return;
        DnsContainerToolState current = states[tool];
        if (IsPermissionText(text))
        {
            if (current != DnsContainerToolState.TimedOut) states[tool] = DnsContainerToolState.PermissionDenied;
            AddError(errors, tool, $"{ToolName(tool)} access was denied.");
            return;
        }
        if (IsMissingText(text))
        {
            if (current is not (DnsContainerToolState.TimedOut or DnsContainerToolState.PermissionDenied))
                states[tool] = DnsContainerToolState.Missing;
            AddError(errors, tool, $"{ToolName(tool)} is not available.");
            return;
        }
        if (LooksLikeError(text))
        {
            if (current is DnsContainerToolState.Unknown or DnsContainerToolState.Ok)
                states[tool] = DnsContainerToolState.Failed;
            AddError(errors, tool, text);
        }
    }

    private static DnsContainerToolProbe ToolResult(
        DnsContainerTool tool,
        IReadOnlyDictionary<DnsContainerTool, DnsContainerToolState> states,
        List<(DnsContainerTool? Tool, string Message)> errors)
    {
        string? error = FirstError(errors, tool);
        if (states[tool] == DnsContainerToolState.PermissionDenied)
            error = errors.FirstOrDefault(item => item.Tool == tool
                && item.Message.Contains("access was denied", StringComparison.OrdinalIgnoreCase)).Message ?? error;
        return new DnsContainerToolProbe(tool, states[tool], error);
    }

    private static string? FirstError(
        List<(DnsContainerTool? Tool, string Message)> errors,
        DnsContainerTool? tool) =>
        errors.Where(error => error.Tool == tool).Select(error => error.Message).FirstOrDefault();

    private static void AddError(List<(DnsContainerTool? Tool, string Message)> errors, DnsContainerTool? tool, string message)
    {
        string safe = DnsResolverText.Limit(DnsResolverText.Redact(message ?? ""), 500);
        if (safe.Length == 0 || errors.Count >= 12) return;
        if (errors.Any(error => error.Tool == tool && string.Equals(error.Message, safe, StringComparison.Ordinal))) return;
        errors.Add((tool, safe));
    }

    private static void AddUnique(List<string> values, HashSet<string> seen, string value, int maximum)
    {
        if (values.Count >= maximum || !seen.Add(value)) return;
        values.Add(value);
    }

    private static void AddAnswer(
        List<DnsContainerAddress> answers,
        HashSet<string> seen,
        string address,
        string type,
        int maximum)
    {
        string key = type + "|" + address;
        if (answers.Count >= maximum || !seen.Add(key)) return;
        answers.Add(new DnsContainerAddress(address, type));
    }

    private static bool IsPermissionText(string value)
    {
        string lower = value.ToLowerInvariant();
        return lower.Contains("permission denied", StringComparison.Ordinal)
            || lower.Contains("access denied", StringComparison.Ordinal)
            || lower.Contains("operation not permitted", StringComparison.Ordinal)
            || lower.Contains("not authorized", StringComparison.Ordinal)
            || lower.Contains("authentication failed", StringComparison.Ordinal);
    }

    private static bool IsMissingText(string value)
    {
        string lower = value.ToLowerInvariant();
        return lower.Contains("command not found", StringComparison.Ordinal)
            || lower.Contains("not found", StringComparison.Ordinal)
            || lower.Contains("no such file", StringComparison.Ordinal);
    }

    private static bool LooksLikeError(string value)
    {
        string lower = value.TrimStart().ToLowerInvariant();
        return lower.StartsWith("error:", StringComparison.Ordinal)
            || lower.StartsWith("error ", StringComparison.Ordinal)
            || lower.Contains(": error", StringComparison.Ordinal)
            || lower.Contains("failed to ", StringComparison.Ordinal)
            || lower.Contains("command failed", StringComparison.Ordinal)
            || lower.Contains("unable to ", StringComparison.Ordinal)
            || lower.Contains("could not resolve", StringComparison.Ordinal)
            || lower.Contains("name or service not known", StringComparison.Ordinal)
            || lower.Contains("temporary failure in name resolution", StringComparison.Ordinal)
            || lower.Contains("timed out", StringComparison.Ordinal)
            || lower.StartsWith("timeout:", StringComparison.Ordinal);
    }

    private static string RequireRuntime(DnsResolverRuntime runtime) => runtime switch
    {
        DnsResolverRuntime.Docker => "docker",
        DnsResolverRuntime.Podman => "podman",
        _ => throw new ArgumentException("Container DNS probes require Docker or Podman.", nameof(runtime))
    };

    private static DnsResolverRuntime? TryParseRuntime(string value) => value.Trim().ToLowerInvariant() switch
    {
        "docker" => DnsResolverRuntime.Docker,
        "podman" => DnsResolverRuntime.Podman,
        _ => null
    };

    private static bool TryParseTool(string value, out DnsContainerTool tool)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "resolv": tool = DnsContainerTool.ResolvConf; return true;
            case "getent": tool = DnsContainerTool.Getent; return true;
            case "resolvectl": tool = DnsContainerTool.Resolvectl; return true;
            default: tool = default; return false;
        }
    }

    private static bool TryParseState(string value, out DnsContainerToolState state)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "unknown": state = DnsContainerToolState.Unknown; return true;
            case "ok": state = DnsContainerToolState.Ok; return true;
            case "missing": state = DnsContainerToolState.Missing; return true;
            case "permission": state = DnsContainerToolState.PermissionDenied; return true;
            case "failed": state = DnsContainerToolState.Failed; return true;
            case "timedout": state = DnsContainerToolState.TimedOut; return true;
            default: state = default; return false;
        }
    }

    private static string ToolName(DnsContainerTool tool) => tool switch
    {
        DnsContainerTool.ResolvConf => "resolv.conf",
        DnsContainerTool.Getent => "getent",
        DnsContainerTool.Resolvectl => "resolvectl",
        _ => "container tool"
    };

    private static DnsContainerProbeResult UnknownResult(
        DnsResolverRuntime runtime,
        string container,
        string name,
        string type,
        string? error) =>
        new(runtime, container, name, type, [], [], [], [], [],
            new(DnsContainerTool.ResolvConf, DnsContainerToolState.Unknown),
            new(DnsContainerTool.Getent, DnsContainerToolState.Unknown),
            new(DnsContainerTool.Resolvectl, DnsContainerToolState.Unknown),
            DnsResolverStatus.Unknown, error);
}
