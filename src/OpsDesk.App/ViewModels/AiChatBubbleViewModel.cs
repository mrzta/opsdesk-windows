using CommunityToolkit.Mvvm.ComponentModel;
using OpsDesk.Core.Ai;

namespace OpsDesk.App.ViewModels;

public sealed partial class AiChatBubbleViewModel : ObservableObject
{
    public string Role { get; }
    public DateTimeOffset TimestampUtc { get; }

    [ObservableProperty]
    public partial string Content { get; set; }

    public AiChatBubbleViewModel(string role, string content, DateTimeOffset timestampUtc)
    {
        Role = role;
        Content = content;
        TimestampUtc = timestampUtc;
    }

    public bool IsUser => Role.Equals("user", StringComparison.OrdinalIgnoreCase);
    public string RoleDisplay => IsUser ? "You" : "OpsDesk AI";
    public string TimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");

    public AiChatMessage ToMessage() => new(Role, Content, TimestampUtc);
}
