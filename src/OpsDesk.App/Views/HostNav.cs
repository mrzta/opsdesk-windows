using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;

namespace OpsDesk.App.Views;

/// <summary>Reads a host id from a navigation parameter (Guid, or "mode:guid") and selects it in a host picker.</summary>
internal static class HostNav
{
    public static Guid? Parse(object? parameter)
    {
        switch (parameter)
        {
            case Guid g:
                return g;
            case string s:
                int colon = s.LastIndexOf(':');
                string tail = colon >= 0 ? s[(colon + 1)..] : s;
                return Guid.TryParse(tail, out Guid id) ? id : null;
            default:
                return null;
        }
    }

    public static bool Select(ComboBox box, Guid? id)
    {
        if (id is null) return false;
        for (int i = 0; i < box.Items.Count; i++)
        {
            if (box.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } && h.Id == id)
            {
                box.SelectedIndex = i;
                return true;
            }
        }
        return false;
    }
}
