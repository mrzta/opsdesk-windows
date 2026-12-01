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

    public void ApplyAppearance()
    {
        try
        {
            Theming.StatusColors.Apply(RootGrid.ActualTheme == ElementTheme.Dark, _accessibility.HighContrast);
            foreach (ViewModels.HostCardViewModel host in ViewModel.AllHosts.ToList()) host.RefreshTheme();

            bool solid = EffectsReduced() || !MicaController.IsSupported();
            SystemBackdrop = solid ? null : new MicaBackdrop { Kind = MicaKind.BaseAlt };
            RootGrid.Background = solid ? (Brush)Application.Current.Resources["SolidBackgroundFillColorBaseBrush"] : null;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Appearance", LogEvents.ActionFailed, "Applying appearance failed: " + ex.Message);
        }
    }
}
