using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Ai;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Application-lifetime AI session ViewModel so active streams, elapsed timers, and chat history
/// survive any page/tab navigation without interruption.
/// </summary>
public sealed partial class AiSessionViewModel : ObservableObject
{
    private CancellationTokenSource? _chatCts;
    private DispatcherQueue? _dispatcher;

    public ObservableCollection<AiChatBubbleViewModel> Messages { get; } = [];
    public ObservableCollection<string> SuggestedCommands { get; } = [];

    [ObservableProperty]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    public partial string BusyLabel { get; set; } = "Thinking…";

    [ObservableProperty]
    public partial string MetaText { get; set; } = "";

    public const string ReadyText = "Ready. Enter sends, Shift+Enter starts a new line.";

    [ObservableProperty]
    public partial bool IsConfigOpen { get; set; }

    public Visibility BusyVisibility => IsBusy ? Visibility.Visible : Visibility.Collapsed;
    public Visibility CommandsVisibility => SuggestedCommands.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility EmptyChatVisibility => Messages.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

    public event Action? ScrollRequested;

    public void AttachDispatcher(DispatcherQueue dispatcher) => _dispatcher ??= dispatcher;

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(BusyVisibility));

    public void CancelActiveRequest() => _chatCts?.Cancel();

    public void ClearChat()
    {
        CancelActiveRequest();
        Messages.Clear();
        SuggestedCommands.Clear();
        OnPropertyChanged(nameof(CommandsVisibility));
        OnPropertyChanged(nameof(EmptyChatVisibility));
        MetaText = "Chat cleared";
    }

    public async Task SendPromptAsync(string promptText, AiConfig config, string? infrastructureContext)
    {
        string text = promptText.Trim();
        if (string.IsNullOrWhiteSpace(text) || IsBusy) return;

        await App.AiConfigStore.SaveAsync(config);

        Messages.Add(new AiChatBubbleViewModel("user", text, DateTimeOffset.UtcNow));
        List<AiChatMessage> historySnapshot = Messages.Select(m => m.ToMessage()).ToList();

        AiChatBubbleViewModel assistantBubble = new("assistant", "…", DateTimeOffset.UtcNow);
        Messages.Add(assistantBubble);
        OnPropertyChanged(nameof(EmptyChatVisibility));
        ScrollRequested?.Invoke();

        string backendLabel = config.Preset == AiProviderPreset.HermesSsh
            ? "Hermes Agent"
            : (string.IsNullOrWhiteSpace(config.Model) ? "AI API" : config.Model);
        string currentStatus = $"Streaming from {backendLabel}…";
        MetaText = currentStatus;
        BusyLabel = $"{currentStatus} 0s";
        IsBusy = true;
        App.ViewModel.SetActivity($"AI Ops: {currentStatus}");
        RunningTask runningTask = App.ViewModel.BeginTask("AI", $"AI Ops · {backendLabel}", currentStatus);

        _chatCts?.Cancel();
        _chatCts?.Dispose();
        _chatCts = new CancellationTokenSource();
        CancellationToken ct = _chatCts.Token;

        Stopwatch sw = Stopwatch.StartNew();
        using CancellationTokenSource tickerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _ = Task.Run(async () =>
        {
            while (!tickerCts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(1000, tickerCts.Token);
                    RunOnUi(() => BusyLabel = $"{currentStatus} {(int)sw.Elapsed.TotalSeconds}s");
                }
                catch (OperationCanceledException) { break; }
            }
        }, tickerCts.Token);

        bool receivedDelta = false;
        try
        {
            AiChatResponse? finalResponse = null;

            await foreach (AiStreamChunk chunk in App.AiClient.StreamChatAsync(config, historySnapshot, infrastructureContext, ct))
            {
                if (!string.IsNullOrEmpty(chunk.StatusNote))
                {
                    currentStatus = chunk.StatusNote;
                    App.ViewModel.UpdateTask(runningTask, detail: currentStatus);
                    RunOnUi(() =>
                    {
                        BusyLabel = $"{currentStatus} {(int)sw.Elapsed.TotalSeconds}s";
                        MetaText = currentStatus;
                    });
                }

                if (!string.IsNullOrEmpty(chunk.TextDelta))
                {
                    string delta = chunk.TextDelta;
                    RunOnUi(() =>
                    {
                        if (!receivedDelta)
                        {
                            receivedDelta = true;
                            assistantBubble.Content = delta;
                        }
                        else
                        {
                            assistantBubble.Content += delta;
                        }
                        ScrollRequested?.Invoke();
                    });
                }

                if (chunk.IsComplete)
                    finalResponse = chunk.FinalResponse;
            }

            RunOnUi(() =>
            {
                if (finalResponse is { Success: true })
                {
                    if (!receivedDelta || string.IsNullOrWhiteSpace(assistantBubble.Content))
                        assistantBubble.Content = finalResponse.Content;

                    MetaText = finalResponse.PromptTokens > 0
                        ? $"{finalResponse.ModelUsed} · {finalResponse.DurationMs / 1000.0:F1}s · {finalResponse.PromptTokens} in / {finalResponse.CompletionTokens} out tokens"
                        : $"{finalResponse.ModelUsed} · {finalResponse.DurationMs / 1000.0:F1}s";

                    SuggestedCommands.Clear();
                    foreach (string cmd in finalResponse.SuggestedCommands)
                        SuggestedCommands.Add(cmd);
                    OnPropertyChanged(nameof(CommandsVisibility));
                    App.ViewModel.SetActivity($"AI Ops reply ready ({finalResponse.DurationMs / 1000.0:F1}s)");
                }
                else if (finalResponse is not null)
                {
                    assistantBubble.Content = !receivedDelta
                        ? $"Error: {finalResponse.ErrorMessage}"
                        : assistantBubble.Content + $"\n\n[Error: {finalResponse.ErrorMessage}]";
                    MetaText = $"Request failed ({finalResponse.DurationMs} ms)";
                    App.ViewModel.SetActivity("AI Ops request failed");
                }
            });
        }
        catch (OperationCanceledException)
        {
            RunOnUi(() =>
            {
                assistantBubble.Content = !receivedDelta
                    ? "[Cancelled]"
                    : assistantBubble.Content + "\n\n[Cancelled]";
                MetaText = "Cancelled";
                App.ViewModel.SetActivity("AI Ops request cancelled");
            });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            RunOnUi(() =>
            {
                assistantBubble.Content = !receivedDelta
                    ? $"Error: {ex.Message}"
                    : assistantBubble.Content + $"\n\n[Error: {ex.Message}]";
                MetaText = "Request failed";
                App.ViewModel.SetActivity("AI Ops request failed");
            });
        }
        finally
        {
            tickerCts.Cancel();
            App.ViewModel.EndTask(runningTask);
            RunOnUi(() =>
            {
                IsBusy = false;
                ScrollRequested?.Invoke();
            });
        }
    }

    private void RunOnUi(Action action)
    {
        if (_dispatcher is null || _dispatcher.HasThreadAccess)
            action();
        else
            _dispatcher.TryEnqueue(() => action());
    }
}
