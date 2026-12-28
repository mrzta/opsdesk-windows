using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace OpsDesk.App.Theming;

/// <summary>
/// Theme brushes for controls that are built in code. <c>Application.Current.Resources</c> follows Windows, not the theme chosen in OpsDesk, which gave
/// white text on white cards.
/// </summary>
internal static class ThemeBrushes
{
    public static Brush Get(string key)
    {
        if (App.MainWindowInstance?.Content is FrameworkElement root)
        {
            string[] names = root.ActualTheme == ElementTheme.Light ? ["Light"] : ["Default", "Dark"];
            foreach (string name in names)
                if (Find(Application.Current.Resources, name, key) is { } brush) return brush;
        }
        return (Brush)Application.Current.Resources[key];
    }

    private static Brush? Find(ResourceDictionary resources, string theme, string key)
    {
        if (resources.ThemeDictionaries.TryGetValue(theme, out object? found) && found is ResourceDictionary themed)
        {
            if (themed.TryGetValue(key, out object? value) && value is Brush brush) return brush;
        }
        for (int i = resources.MergedDictionaries.Count - 1; i >= 0; i--)
            if (Find(resources.MergedDictionaries[i], theme, key) is { } merged) return merged;
        return null;
    }
}
