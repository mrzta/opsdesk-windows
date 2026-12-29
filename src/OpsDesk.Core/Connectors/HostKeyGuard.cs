using System.Collections.Concurrent;
using System.Text.Json;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Storage;
using Renci.SshNet;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;

namespace OpsDesk.Core.Connectors;

/// <summary>
/// Trust-on-first-use SSH host key pinning shared by every SSH/SFTP client. The first key seen for host:port is pinned;
/// a different key later is refused (possible man-in-the-middle) until the user forgets the pin or turns verification off.
/// </summary>
public static class HostKeyGuard
{
    private static readonly object Gate = new();
    private static IKnownHostsStore? _store;
    private static bool? _enabled;

    public static IKnownHostsStore Store
    {
        get { lock (Gate) return _store ??= new JsonKnownHostsStore(); }
        set { lock (Gate) _store = value; }
    }

    public static string SettingsPath => AppDataPaths.Combine("security.json");

    public static bool Enabled
    {
        get
        {
            lock (Gate)
            {
                if (_enabled is { } known) return known;
                bool value = true;
                try
                {
                    if (File.Exists(SettingsPath))
                        value = JsonSerializer.Deserialize(AtomicFile.ReadAllText(SettingsPath), HostKeyJsonContext.Default.SecuritySettings)?.VerifyHostKeys ?? true;
                }
                catch { /* unreadable settings: stay secure */ }
                return (_enabled = value).Value;
            }
        }
        set
        {
            lock (Gate)
            {
                _enabled = value;
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
                    AtomicFile.WriteAllText(SettingsPath, JsonSerializer.Serialize(new SecuritySettings { VerifyHostKeys = value }, HostKeyJsonContext.Default.SecuritySettings));
                }
                catch { /* best effort */ }
            }
        }
    }

    public static void Attach(BaseClient client, string? expectedHost = null, int? expectedPort = null)
    {
        client.HostKeyReceived += (_, e) =>
        {
            if (!Enabled) return;

            string host = string.IsNullOrWhiteSpace(expectedHost) ? client.ConnectionInfo.Host : expectedHost.Trim();
            int port = expectedPort is > 0 ? expectedPort.Value : client.ConnectionInfo.Port;
            IKnownHostsStore store = Store;
            if (store.Verify(host, port, e.HostKeyName, e.FingerPrintSHA256) != HostKeyDecision.Mismatch) return;

            var change = new HostKeyChange(host, port, e.HostKeyName, store.GetFingerprint(host, port) ?? "?", e.FingerPrintSHA256);
            if (ConfirmChange is not null && AskUser(change)) return;

            e.CanTrust = false;
            throw new SshConnectionException(
                $"The host key for {host}:{port} changed (now {e.HostKeyName} SHA256:{e.FingerPrintSHA256}). This can mean a man-in-the-middle attack, " +
                "or the server was reinstalled. The connection was refused; reconnect and choose \"Trust new key\" when you are sure.",
                DisconnectReason.HostKeyNotVerifiable);
        };
    }

    /// <summary>Raised (once per host and key) when a pinned key changed; <see cref="HostKeyPrompt.Trusted"/> re-pins the new key.</summary>
    public static Func<HostKeyChange, CancellationToken, Task<HostKeyPrompt>>? ConfirmChange { get; set; }

    private static readonly ConcurrentDictionary<string, Task<bool>> Pending = new();
    private static readonly ConcurrentDictionary<string, DateTime> Declined = new();
    private static readonly ConcurrentDictionary<string, (DateTime When, HashSet<string> Fingerprints)> DeclinedHosts = new();
    private static readonly ConcurrentDictionary<string, DateTime> UnavailableAt = new();
    internal static TimeSpan PromptTimeout { get; set; } = TimeSpan.FromMinutes(3);
    /// <summary>Extra time the synchronous wait allows beyond <see cref="PromptTimeout"/>; SSH handshake timeouts must cover both.</summary>
    internal static readonly TimeSpan AskGrace = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan UnavailableBackoff = TimeSpan.FromSeconds(20);

    /// <summary>Clears remembered "Don't connect" answers so the next connection prompts again.</summary>
    public static void ResetDeclined() { Declined.Clear(); DeclinedHosts.Clear(); UnavailableAt.Clear(); }

    private static void RememberDecline(string hostKey, string fingerprint)
    {
        var entry = DeclinedHosts.AddOrUpdate(hostKey,
            _ => (DateTime.UtcNow, [fingerprint]),
            (_, old) => { lock (old.Fingerprints) old.Fingerprints.Add(fingerprint); return (DateTime.UtcNow, old.Fingerprints); });
        int distinct;
        lock (entry.Fingerprints) distinct = entry.Fingerprints.Count;
        if (distinct >= 3)
            Logging.AppLog.Warn("Security", Logging.LogEvents.ActionFailed, $"{hostKey} presented {distinct} different host keys that were all refused (rotating keys can indicate an active man-in-the-middle).");
    }

    // Streams reconnect every few seconds, so share one prompt per changed key and remember an explicit "no" for a while.
    /// <summary>Synchronous because SSH.NET raises HostKeyReceived on its own worker thread. Never call from the UI thread; the wait is bounded by <c>PromptTimeout</c>.</summary>
    internal static bool AskUser(HostKeyChange c)
    {
        string key = $"{c.Host.ToLowerInvariant()}:{c.Port}:{c.NewFingerprint}";
        string hostKey = $"{c.Host.ToLowerInvariant()}:{c.Port}";
        if (Declined.TryGetValue(key, out DateTime when) && DateTime.UtcNow - when < TimeSpan.FromMinutes(10)) return false;
        // A refusal also covers other keys for the same endpoint, so a rotating-key attacker cannot re-prompt forever.
        if (DeclinedHosts.TryGetValue(hostKey, out var declinedHost) && DateTime.UtcNow - declinedHost.When < TimeSpan.FromMinutes(10))
        {
            RememberDecline(hostKey, c.NewFingerprint);
            return false;
        }
        // Brief backoff when the prompt couldn't be shown, so reconnect loops don't keep re-raising the window.
        if (UnavailableAt.TryGetValue(key, out DateTime unavailable) && DateTime.UtcNow - unavailable < UnavailableBackoff) return false;

        if (Pending.TryGetValue(key, out Task<bool>? answered) && answered.IsCompleted) Pending.TryRemove(new(key, answered));
        Task<bool> ask = Pending.GetOrAdd(key, k => Task.Run(async () =>
        {
            using var cts = new CancellationTokenSource(PromptTimeout);
            try
            {
                HostKeyPrompt answer = await ConfirmChange!(c, cts.Token).WaitAsync(cts.Token).ConfigureAwait(false);
                if (answer == HostKeyPrompt.Trusted) Store.Pin(c.Host, c.Port, c.Algorithm, c.NewFingerprint);
                else if (answer == HostKeyPrompt.Declined) { Declined[key] = DateTime.UtcNow; RememberDecline(hostKey, c.NewFingerprint); }
                else UnavailableAt[key] = DateTime.UtcNow;
                return answer == HostKeyPrompt.Trusted;
            }
            catch (OperationCanceledException) { UnavailableAt[key] = DateTime.UtcNow; return false; } // timed out; the app hides its dialog via the token
            catch
            {
                UnavailableAt[key] = DateTime.UtcNow;
                return false;
            }
        }));

        try
        {
            // Bounded wait: ConfirmChange shows UI and resolves via DialogGate/PromptWindow.
            // SSH.NET raises this on its own worker thread (never the UI thread), so blocking here
            // is by design — but cap it so a hung prompt can't stall the pool forever.
            if (!ask.Wait(PromptTimeout + AskGrace)) return false;
            return ask.GetAwaiter().GetResult();
        }
        catch { return false; }
        finally
        {
            // Not inside the task: one that is answered at once would try to remove itself before it is in the list, and stay there.
            if (ask.IsCompleted) Pending.TryRemove(new(key, ask));
        }
    }
}

public enum HostKeyPrompt
{
    Trusted,
    Declined,
    /// <summary>The prompt could not be shown; treated as a refusal for this attempt only.</summary>
    Unavailable
}

public sealed record HostKeyChange(string Host, int Port, string Algorithm, string OldFingerprint, string NewFingerprint);
