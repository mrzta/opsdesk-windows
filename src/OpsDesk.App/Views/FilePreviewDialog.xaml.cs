using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Windows.ApplicationModel.DataTransfer;

namespace OpsDesk.App.Views;

public sealed partial class FilePreviewDialog : ContentDialog
{
    private readonly FileTextPreviewResult _preview;
    private readonly bool _allowEdit;
    private readonly Func<string, Task>? _onSaveAsync;

    private string _rawText;
    private string? _formattedJson;
    private string _activeText;
    private IReadOnlyList<PreviewDisplayLine> _allDisplayLines = [];
    private bool _showingFormattedJson;
    private bool _editMode;
    private bool _loaded;

    private readonly string? _reviewLabel;
    private bool _reviewing;

    public bool SavedToServer { get; private set; }
    public Exception? SaveException { get; private set; }

    private FilePreviewDialog(
        string title,
        FileTextPreviewResult preview,
        bool allowEdit,
        Func<string, Task>? onSaveAsync,
        string? reviewLabel)
    {
        InitializeComponent();
        _reviewLabel = reviewLabel;
        Title = title;
        _preview = preview;
        _allowEdit = allowEdit && !preview.IsBinary && !preview.IsTruncated && onSaveAsync is not null;
        _onSaveAsync = onSaveAsync;
        _rawText = preview.Text;
        _activeText = _rawText;

        // Automatically pretty-print single-line or compact JSON/.tfstate previews when valid.
        if (!preview.IsBinary
            && preview.IsJsonLike
            && !preview.IsTruncated
            && TextPreviewHelper.TryFormatJson(_rawText, out string pretty))
        {
            _formattedJson = pretty;
            if (preview.LineCount <= 5)
            {
                _showingFormattedJson = true;
                _activeText = pretty;
            }
        }

        Loaded += OnDialogLoaded;
        BindHeaderAndControls();
    }

    public static async Task<FilePreviewDialog> ShowAsync(
        XamlRoot xamlRoot,
        string title,
        FileTextPreviewResult preview,
        bool allowEdit = false,
        Func<string, Task>? onSaveAsync = null,
        string? reviewLabel = null)
    {
        FilePreviewDialog dlg = new(title, preview, allowEdit, onSaveAsync, reviewLabel) { XamlRoot = xamlRoot };
        await DialogGate.ShowAsync(dlg);
        return dlg;
    }

    private void OnDialogLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnDialogLoaded;
        _loaded = true;

        // Start in Edit mode only for compact editable files; large files open in the virtualized viewer first.
        bool startInEdit = _allowEdit && _preview.SampledBytes <= 65536 && _preview.LineCount <= 600 && !_showingFormattedJson;
        if (startInEdit)
            EnterEditMode();
        else
            RenderLines();
    }

    private void BindHeaderAndControls()
    {
        var meta = new List<string> { _preview.EncodingName };
        if (_preview.TotalBytes > 0) meta.Add(DiskMetric.FormatBytes(_preview.TotalBytes));
        if (!_preview.IsBinary && !_preview.IsEmpty) meta.Add($"{_preview.LineCount:N0} line(s)");
        MetaText.Text = string.Join(" · ", meta);

        if (_preview.IsBinary)
        {
            BadgeBorder.Visibility = Visibility.Visible;
            BadgeText.Text = "Binary";
            BadgeText.Foreground = PageKit.Warn;
        }
        else if (_preview.IsTruncated)
        {
            BadgeBorder.Visibility = Visibility.Visible;
            BadgeText.Text = $"Truncated ({DiskMetric.FormatBytes(_preview.SampledBytes)})";
            BadgeText.Foreground = PageKit.Warn;
        }
        else if (_preview.IsEmpty)
        {
            BadgeBorder.Visibility = Visibility.Visible;
            BadgeText.Text = "Empty";
            BadgeText.Foreground = PageKit.Muted;
        }

        bool canFormatJson = !_preview.IsBinary && !_preview.IsEmpty && _preview.IsJsonLike && !_preview.IsTruncated;
        FormatJsonBtn.Visibility = canFormatJson ? Visibility.Visible : Visibility.Collapsed;
        FormatJsonBtn.Content = _showingFormattedJson ? "Raw text" : "Pretty JSON";

        CopyBtn.IsEnabled = !_preview.IsEmpty && !_preview.IsBinary;
        SearchBox.IsEnabled = !_preview.IsEmpty && !_preview.IsBinary;
        WrapToggle.IsEnabled = !_preview.IsEmpty && !_preview.IsBinary;
        ModeToggleBtn.Visibility = _allowEdit ? Visibility.Visible : Visibility.Collapsed;

        UpdateDefaultFooter();
    }

    private void UpdateDefaultFooter()
    {
        if (_preview.IsTruncated)
        {
            FooterText.Text = $"Showing the first {DiskMetric.FormatBytes(_preview.SampledBytes)} of {DiskMetric.FormatBytes(_preview.TotalBytes)}. Download the file to view all bytes.";
            FooterText.Foreground = PageKit.Warn;
        }
        else if (_showingFormattedJson)
        {
            FooterText.Text = "JSON pretty-formatted for reading (original file on server is unchanged).";
            FooterText.Foreground = PageKit.Muted;
        }
        else
        {
            FooterText.Text = string.Empty;
        }
    }

    private void RenderLines()
    {
        _editMode = false;
        PrimaryButtonText = string.Empty;
        ModeToggleBtn.Content = "Edit text";
        SearchBox.IsEnabled = !_preview.IsEmpty && !_preview.IsBinary;
        FormatJsonBtn.IsEnabled = true;

        if (_preview.IsEmpty)
        {
            LinesList.Visibility = Visibility.Collapsed;
            EditorBox.Visibility = Visibility.Collapsed;
            StateBanner.Visibility = Visibility.Visible;
            StateIcon.Glyph = "\uE8A5";
            StateText.Text = "(This file is empty — 0 bytes.)";
            return;
        }

        if (_preview.IsBinary)
        {
            LinesList.Visibility = Visibility.Collapsed;
            EditorBox.Visibility = Visibility.Collapsed;
            StateBanner.Visibility = Visibility.Visible;
            StateIcon.Glyph = "\uE8B7";
            StateText.Text = _preview.Text;
            return;
        }

        StateBanner.Visibility = Visibility.Collapsed;
        EditorBox.Visibility = Visibility.Collapsed;
        LinesList.Visibility = Visibility.Visible;

        _allDisplayLines = TextPreviewHelper.SplitForVirtualDisplay(_activeText);
        ApplyLineFilter();
    }

    private void ApplyLineFilter()
    {
        if (LinesList is null) return;
        string q = SearchBox.Text.Trim();
        if (string.IsNullOrEmpty(q))
        {
            LinesList.ItemsSource = _allDisplayLines;
            UpdateDefaultFooter();
            return;
        }

        List<PreviewDisplayLine> matched = _allDisplayLines
            .Where(l => l.Text.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();
        LinesList.ItemsSource = matched;
        FooterText.Text = $"Showing {matched.Count:N0} of {_allDisplayLines.Count:N0} display lines matching '{q}'.";
        FooterText.Foreground = PageKit.Muted;
    }

    private void EnterEditMode()
    {
        if (!_allowEdit) return;
        _editMode = true;
        LinesList.Visibility = Visibility.Collapsed;
        StateBanner.Visibility = Visibility.Collapsed;
        EditorBox.Visibility = Visibility.Visible;
        EditorBox.Text = _rawText.Replace("\r\n", "\n").Replace("\n", "\r\n");
        EditorBox.TextWrapping = WrapToggle.IsChecked == true ? TextWrapping.Wrap : TextWrapping.NoWrap;
        SearchBox.IsEnabled = false;
        FormatJsonBtn.IsEnabled = false;
        ModeToggleBtn.Content = "Preview";
        PrimaryButtonText = _reviewLabel is null ? "Save to Server" : "Review changes";
        FooterText.Text = _reviewLabel is null
            ? "Editing remote file — click Save to Server to upload changes."
            : "Protected file — Review changes shows a diff first; saving keeps a .bak backup.";
        FooterText.Foreground = PageKit.Muted;
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        if (!_loaded || _editMode) return;
        ApplyLineFilter();
    }

    private void OnWrapChanged(object sender, RoutedEventArgs e)
    {
        if (LinesList is null || EditorBox is null) return;
        bool wrap = WrapToggle.IsChecked == true;
        EditorBox.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;

        string templateKey = wrap ? "WrappedLineTemplate" : "NoWrapLineTemplate";
        if (Resources.TryGetValue(templateKey, out object tplObj) && tplObj is DataTemplate tpl)
            LinesList.ItemTemplate = tpl;
    }

    private void OnFormatJsonClick(object sender, RoutedEventArgs e)
    {
        if (_showingFormattedJson)
        {
            _showingFormattedJson = false;
            _activeText = _rawText;
            FormatJsonBtn.Content = "Pretty JSON";
            RenderLines();
            return;
        }

        if (_formattedJson is null && TextPreviewHelper.TryFormatJson(_rawText, out string pretty))
            _formattedJson = pretty;

        if (_formattedJson is not null)
        {
            _showingFormattedJson = true;
            _activeText = _formattedJson;
            FormatJsonBtn.Content = "Raw text";
            RenderLines();
        }
        else
        {
            FooterText.Text = "Could not parse entire sample as JSON.";
            FooterText.Foreground = PageKit.Warn;
        }
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        string textToCopy = _editMode ? EditorBox.Text : _activeText;
        ClipboardHelper.Copy(textToCopy);
        FooterText.Text = $"Copied {DiskMetric.FormatBytes(textToCopy.Length)} to clipboard.";
        FooterText.Foreground = PageKit.Good;
    }

    private void OnModeToggleClick(object sender, RoutedEventArgs e)
    {
        if (_reviewing)
        {
            _reviewing = false;
            DiffBox.Visibility = Visibility.Collapsed;
            EditorBox.Visibility = Visibility.Visible;
            PrimaryButtonText = "Review changes";
            ModeToggleBtn.Content = "Preview";
            FooterText.Text = "Editing remote file.";
            FooterText.Foreground = PageKit.Muted;
            return;
        }

        if (_editMode)
        {
            _rawText = ToLf(EditorBox.Text);
            _formattedJson = null;
            if (!_showingFormattedJson) _activeText = _rawText;
            RenderLines();
        }
        else
        {
            EnterEditMode();
        }
    }

    // WinUI TextBox reports line breaks as lone \r, so normalise both forms.
    private static string ToLf(string? text) => (text ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n');

    private bool ShowReviewIfNeeded(ContentDialogButtonClickEventArgs args)
    {
        if (_reviewLabel is null || _reviewing) return false;
        string current = ToLf(EditorBox.Text);
        string diff = SafeConfigEdit.UnifiedDiff(_preview.Text, current, _reviewLabel);
        args.Cancel = true;
        if (diff.Length == 0)
        {
            FooterText.Text = "No changes to save.";
            FooterText.Foreground = PageKit.Muted;
            return true;
        }
        _reviewing = true;
        DiffBox.Text = diff.Replace("\n", "\r\n");
        DiffBox.Visibility = Visibility.Visible;
        EditorBox.Visibility = Visibility.Collapsed;
        PrimaryButtonText = "Confirm & install";
        ModeToggleBtn.Content = "Back to editing";
        FooterText.Text = "Review the changes. Installing keeps the previous version as <file>.bak and preserves owner/mode.";
        FooterText.Foreground = PageKit.Warn;
        return true;
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args) => UiSafe.Fire(OnPrimaryButtonClickCore(sender, args), nameof(OnPrimaryButtonClick));

    private async Task OnPrimaryButtonClickCore(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        if (!_editMode || _onSaveAsync is null || ShowReviewIfNeeded(args)) return;

        ContentDialogButtonClickDeferral deferral = args.GetDeferral();
        IsPrimaryButtonEnabled = false;
        try
        {
            string normalized = ToLf(EditorBox.Text);
            await _onSaveAsync(normalized);
            SavedToServer = true;
        }
        catch (Exception ex)
        {
            SaveException = ex;
            args.Cancel = true;
            FooterText.Text = "Save failed: " + PageKit.Why(ex);
            FooterText.Foreground = PageKit.Bad;
        }
        finally
        {
            IsPrimaryButtonEnabled = true;
            deferral.Complete();
        }
    }
}
