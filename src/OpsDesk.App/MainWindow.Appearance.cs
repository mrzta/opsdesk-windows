using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Logging;
using Windows.UI.ViewManagement;

namespace OpsDesk.App;

/// <summary>Theme-dependent appearance: status colours, high contrast and the "Reduce effects" surface (Mica vs solid).</summary>
public sealed partial class MainWindow
{
    private readonly AccessibilitySettings _accessibility = new();
    private readonly UISettings _uiSystemSettings = new();

    private void InitAppearance()
    {
        RootGrid.ActualThemeChanged += (_, _) => ApplyAppearance();
        RootGrid.Loaded += (_, _) => ApplyAppearance();
        // AccessibilitySettings.HighContrastChanged throws "Element not found" (0x80070490) in unpackaged desktop processes;
        // ActualThemeChanged still fires when high contrast toggles, so a failed subscription only loses a redundant signal.
        try { _accessibility.HighContrastChanged += (_, _) => DispatcherQueue.TryEnqueue(ApplyAppearance); }
        catch (Exception ex) { AppLog.Info("Appearance", LogEvents.ActionFailed, "High-contrast change events unavailable: " + ex.Message); }
        try { _uiSystemSettings.AdvancedEffectsEnabledChanged += (_, _) => DispatcherQueue.TryEnqueue(ApplyAppearance); }
        catch (Exception ex) { AppLog.Info("Appearance", LogEvents.ActionFailed, "Transparency change events unavailable: " + ex.Message); }
        ApplyAppearance();
    }

    /// <summary>True when surfaces must be solid: the user asked for it, Windows transparency is off, or high contrast is on.</summary>
    private bool EffectsReduced()
    {
        try { return App.UiSettings.Settings.ReduceEffects || !_uiSystemSettings.AdvancedEffectsEnabled || _accessibility.HighContrast; }
        catch { return App.UiSettings.Settings.ReduceEffects; }
    }

    /// <summary>Windows draws minimise, maximise and close, and picks their colour from its own theme unless it is told.</summary>
    private void ApplyWindowButtons(bool dark)
    {
        if (!Microsoft.UI.Windowing.AppWindowTitleBar.IsCustomizationSupported()) return;
        Microsoft.UI.Windowing.AppWindowTitleBar bar = AppWindow.TitleBar;
        bool own = !_accessibility.HighContrast;
        Windows.UI.Color text = dark ? Microsoft.UI.Colors.White : Microsoft.UI.Colors.Black;
        bar.ButtonForegroundColor = bar.ButtonHoverForegroundColor = bar.ButtonPressedForegroundColor = own ? text : null;
        bar.ButtonInactiveForegroundColor = own ? Windows.UI.Color.FromArgb(255, 128, 128, 128) : null;
        bar.ButtonBackgroundColor = bar.ButtonInactiveBackgroundColor = own ? Microsoft.UI.Colors.Transparent : null;
        bar.ButtonHoverBackgroundColor = own ? Windows.UI.Color.FromArgb(24, text.R, text.G, text.B) : null;
        bar.ButtonPressedBackgroundColor = own ? Windows.UI.Color.FromArgb(48, text.R, text.G, text.B) : null;
    }

    public void ApplyAppearance()
    {
        try
        {
            Theming.StatusColors.Apply(RootGrid.ActualTheme == ElementTheme.Dark, _accessibility.HighContrast);
            Views.PageKit.ApplyStatusColors();
            ApplyWindowButtons(RootGrid.ActualTheme == ElementTheme.Dark);
            foreach (ViewModels.HostCardViewModel host in ViewModel.AllHosts.ToList()) host.RefreshTheme();

            bool solid = EffectsReduced() || !MicaController.IsSupported();
            SystemBackdrop = solid ? null : new MicaBackdrop { Kind = MicaKind.BaseAlt };
            RootGrid.Background = solid ? Theming.ThemeBrushes.Get("SolidBackgroundFillColorBaseBrush") : null;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Appearance", LogEvents.ActionFailed, "Applying appearance failed: " + ex.Message);
        }
    }
}
