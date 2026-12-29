using System.Globalization;
using Microsoft.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Snippets;
using OpsDesk.Core.Terminal;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;
using Windows.UI;
using Windows.UI.Core;

namespace OpsDesk.App.Views;

public sealed partial class TerminalPage : Page
{
    internal sealed class TerminalPaneControl : IDisposable
    {
        public Guid TabId { get; } = Guid.NewGuid();
        public HostConfig Host { get; }
        public TabViewItem? TabItem { get; set; }
        public ContentControl FocusHost { get; }
        public Grid RootGrid { get; }
        private readonly RichTextBlock _richText;
        private readonly Microsoft.UI.Xaml.Controls.Primitives.ScrollBar _scrollBar;
        private readonly DispatcherTimer _resizeTimer = new() { Interval = TimeSpan.FromMilliseconds(80) };
        private readonly TaskCompletionSource _measured = new();
        private const double Edge = 12;
        private double _cellWidth = 7.8, _lineHeight = 16;
        /// <summary>How many lines above the end the view is. 0 follows the output.</summary>
        private int _back;
        private int _history;
        private bool _drawing;
        private string _find = string.Empty;
        private int _findLine = -1;
        private readonly TextBlock _statusText;
        private readonly TextBlock _dimText;
        private readonly Button _reconnectBtn;
        private readonly DispatcherTimer _renderTimer;
        private readonly Dictionary<uint, SolidColorBrush> _brushCache = new();
        private readonly Microsoft.UI.Dispatching.DispatcherQueue _dispatcher;
        private PtySession? _session;
        private bool _dirty;
        private int _lastCols = 100;
        private int _lastRows = 30;
        private CancellationTokenSource? _connectCts;
        private string _lastSelection = string.Empty;

        public const string FocusTag = "opsdesk-terminal";
        public static TerminalPaneControl? LastFocused { get; set; }

        private static readonly Color DefaultFgColor = Color.FromArgb(255, 230, 237, 243);
        private static readonly Color DefaultBgColor = Color.FromArgb(255, 13, 17, 23);

        public PtySession? Session => _session;
        public Action<TerminalPaneControl, string>? TitleUpdated { get; set; }

        public TerminalPaneControl(HostConfig host, Microsoft.UI.Dispatching.DispatcherQueue dispatcher)
        {
            Host = host.Clone();
            _dispatcher = dispatcher;

            _richText = new RichTextBlock
            {
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = App.UiSettings.Settings.TerminalFontSize,
                Foreground = new SolidColorBrush(DefaultFgColor),
                IsTextSelectionEnabled = true,
                TextWrapping = TextWrapping.NoWrap
            };

            _richText.LineStackingStrategy = LineStackingStrategy.BlockLineHeight;
            MeasureFont();
            _scrollBar = new Microsoft.UI.Xaml.Controls.Primitives.ScrollBar
            {
                Orientation = Orientation.Vertical,
                IndicatorMode = Microsoft.UI.Xaml.Controls.Primitives.ScrollingIndicatorMode.MouseIndicator,
                Visibility = Visibility.Collapsed,
                SmallChange = 1
            };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(_scrollBar, "Earlier output");
            _scrollBar.ValueChanged += (_, e) => { if (!_drawing) ScrollTo(_history - (int)Math.Round(e.NewValue)); };

            var screen = new Grid();
            screen.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            screen.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            screen.Children.Add(new Border { Padding = new Thickness(Edge, Edge, 0, Edge), Child = _richText });
            Grid.SetColumn(_scrollBar, 1);
            screen.Children.Add(_scrollBar);

            FocusHost = new ContentControl
            {
                IsTabStop = true,
                // The cursor is only drawn with the focus, so it shows where typing goes.
                UseSystemFocusVisuals = false,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Stretch,
                Content = screen
            };
            // Also when the text or a control in the tab has handled the wheel already.
            FocusHost.AddHandler(UIElement.PointerWheelChangedEvent, new PointerEventHandler(OnWheel), handledEventsToo: true);
            FocusHost.PointerPressed += (_, _) => FocusHost.Focus(FocusState.Pointer);
            FocusHost.Tag = FocusTag;
            FocusHost.PreviewKeyDown += OnPreviewKeyDown;
            FocusHost.CharacterReceived += OnCharacterReceived;
            FocusHost.SizeChanged += (_, _) =>
            {
                // The first size is used at once; while a window edge is dragged only the last one counts.
                if (_measured.Task.IsCompleted) { _resizeTimer.Stop(); _resizeTimer.Start(); }
                else FitToViewport();
            };
            _resizeTimer.Tick += (_, _) => { _resizeTimer.Stop(); FitToViewport(); };
            FocusHost.GotFocus += (_, _) =>
            {
                LastFocused = this;
                _lastSelection = string.Empty;
                _dirty = true;
            };
            // Re-rendering here would clear the RichTextBlock selection before a toolbar Copy click is processed.
            FocusHost.LostFocus += (_, _) => _lastSelection = _richText.SelectedText;

            var menu = new MenuFlyout();
            var copyItem = new MenuFlyoutItem { Text = "Copy" };
            copyItem.Click += (_, _) => CopySelectionOrScreen();
            var pasteItem = new MenuFlyoutItem { Text = "Paste" };
            pasteItem.Click += (_, _) => UiSafe.Fire(PasteFromClipboardAsync(), nameof(PasteFromClipboardAsync));
            var scrollbackItem = new MenuFlyoutItem { Text = "All output as text…" };
            scrollbackItem.Click += (_, _) => UiSafe.Fire(ShowScrollbackAsync(), nameof(ShowScrollbackAsync));
            var urlsItem = new MenuFlyoutItem { Text = "Links on screen…" };
            urlsItem.Click += (_, _) => UiSafe.Fire(ShowUrlsAsync(), nameof(ShowUrlsAsync));
            var transcriptItem = new MenuFlyoutItem { Text = "Save the output…" };
            transcriptItem.Click += (_, _) => UiSafe.Fire(SaveTranscriptAsync(), nameof(SaveTranscriptAsync));
            menu.Items.Add(copyItem);
            menu.Items.Add(pasteItem);
            menu.Items.Add(scrollbackItem);
            menu.Items.Add(urlsItem);
            menu.Items.Add(transcriptItem);
            _richText.ContextFlyout = menu;
            FocusHost.ContextFlyout = menu;

            var viewportBorder = new Border
            {
                Background = new SolidColorBrush(DefaultBgColor),
                BorderBrush = ThemeBrushes.Get("CardStrokeColorDefaultBrush"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                // The terminal is dark in the light theme too, and its scroll bar has to be visible on it.
                RequestedTheme = ElementTheme.Dark,
                Child = FocusHost
            };

            _statusText = PageKit.Text("● Connecting…", 11, true, PageKit.Warn);
            _dimText = PageKit.Text("100×30", 11, false, PageKit.Muted);
            _reconnectBtn = new Button { Content = "Reconnect", FontSize = 11, Padding = new Thickness(8, 3, 8, 3) };
            _reconnectBtn.Click += (_, _) => UiSafe.Fire(ConnectAsync(), "TerminalReconnect");

            var controlsRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            foreach ((string label, PtyKey key) in new (string, PtyKey)[]
            {
                ("Ctrl+C", PtyKey.CtrlC),
                ("Ctrl+D", PtyKey.CtrlD),
                ("Ctrl+L", PtyKey.CtrlL),
                ("Tab", PtyKey.Tab),
                ("Esc", PtyKey.Escape)
            })
            {
                PtyKey k = key;
                var b = new Button { Content = label, FontSize = 11, Padding = new Thickness(7, 3, 7, 3) };
                b.Click += (_, _) =>
                {
                    _session?.SendKey(k);
                    FocusHost.Focus(FocusState.Programmatic);
                };
                controlsRow.Children.Add(b);
            }

            var pasteBtn = new Button { Content = "Paste", FontSize = 11, Padding = new Thickness(7, 3, 7, 3) };
            pasteBtn.Click += async (_, _) => await PasteFromClipboardAsync();
            controlsRow.Children.Add(pasteBtn);

            var copyBtn = new Button { Content = "Copy", FontSize = 11, Padding = new Thickness(7, 3, 7, 3) };
            copyBtn.Click += (_, _) => CopySelectionOrScreen();
            controlsRow.Children.Add(copyBtn);
            controlsRow.Children.Add(_reconnectBtn);

            var statusLeft = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center };
            statusLeft.Children.Add(_statusText);
            statusLeft.Children.Add(_dimText);

            var barGrid = new Grid { ColumnSpacing = 8 };
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            barGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            barGrid.Children.Add(statusLeft);

            var barScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollMode = ScrollMode.Auto,
                VerticalScrollMode = ScrollMode.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                HorizontalAlignment = HorizontalAlignment.Right,
                Content = controlsRow
            };
            Grid.SetColumn(barScroll, 1);
            barGrid.Children.Add(barScroll);

            RootGrid = new Grid { RowSpacing = 8 };
            RootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            RootGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RootGrid.Children.Add(viewportBorder);
            Grid.SetRow(barGrid, 1);
            RootGrid.Children.Add(barGrid);

            _renderTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(35) };
            _renderTimer.Tick += (_, _) =>
            {
                if (_dirty && !(ReferenceEquals(LastFocused, this) && FocusHost.FocusState == FocusState.Unfocused && !string.IsNullOrEmpty(_richText.SelectedText)))
                {
                    _dirty = false;
                    RenderScreen();
                }
            };
            // Off-screen tabs are detached from the tree: only render while visible.
            RootGrid.Loaded += (_, _) =>
            {
                _dirty = true;
                _renderTimer.Start();
            };
            RootGrid.Unloaded += (_, _) => { _renderTimer.Stop(); FlushZoomSave(); };
        }

        public async Task ConnectAsync()
        {
            _connectCts?.Cancel();
            _connectCts?.Dispose();
            _connectCts = new CancellationTokenSource();
            CancellationToken ct = _connectCts.Token;

            _session?.Dispose();
            _session = null;
            _back = 0;
            SetStatus("● Connecting…", PageKit.Warn);
            ShowBannerLine($"Connecting to {Host.Username}@{Host.Hostname}…");

            try
            {
                // Connect with the real size, so the first output is not made for a window that does not exist.
                await Task.WhenAny(_measured.Task, Task.Delay(TimeSpan.FromSeconds(1), ct));
                ct.ThrowIfCancellationRequested();
                PtySession s = await PtySession.OpenAsync(Host, App.Ssh.OpenSessionAsync, _lastCols, _lastRows, ct);
                if (ct.IsCancellationRequested)
                {
                    s.Dispose();
                    return;
                }

                _session = s;
                s.Updated += () => { _dirty = true; };
                s.TitleChanged += title => _dispatcher.TryEnqueue(() => TitleUpdated?.Invoke(this, title));
                s.Closed += reason => _dispatcher.TryEnqueue(() =>
                {
                    SetStatus(string.IsNullOrEmpty(reason) ? "○ Disconnected" : "○ Disconnected · " + reason, PageKit.Bad);
                    _dirty = true;
                });

                SetStatus("● Connected", PageKit.Good);
                _dirty = true;
                FocusHost.Focus(FocusState.Programmatic);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                SetStatus("○ Not connected", PageKit.Bad);
                ShowBannerLine(PageKit.Why(ex));
            }
        }

        public void SendCommandText(string text)
        {
            ScrollTo(0);
            _session?.SendText(text);
            FocusHost.Focus(FocusState.Programmatic);
        }

        private void ShowBannerLine(string line)
        {
            _richText.Blocks.Clear();
            var p = new Paragraph();
            p.Inlines.Add(new Run { Text = line, Foreground = GetBrush(AnsiTerminalBuffer.DefaultColor) });
            _richText.Blocks.Add(p);
        }

        private void SetStatus(string text, Brush brush)
        {
            _statusText.Text = text;
            _statusText.Foreground = brush;
        }

        /// <summary>The size of one character in the font and size that are really used.</summary>
        private void MeasureFont()
        {
            const int count = 100;
            var probe = new TextBlock { FontFamily = _richText.FontFamily, FontSize = _richText.FontSize, Text = new string('M', count) };
            probe.Measure(new Windows.Foundation.Size(double.PositiveInfinity, double.PositiveInfinity));
            if (probe.DesiredSize.Width < count) return;
            _cellWidth = probe.DesiredSize.Width / count;
            _lineHeight = Math.Ceiling(probe.DesiredSize.Height);
            _richText.LineHeight = _lineHeight;
        }

        /// <summary>As many lines and columns as fit, for the screen here and for the shell on the server.</summary>
        private void FitToViewport()
        {
            if (FocusHost.ActualWidth < 1 || FocusHost.ActualHeight < 1) return;
            // The scroll bar has its own column, also while there is nothing to scroll: the width must not jump.
            int cols = Math.Clamp((int)((FocusHost.ActualWidth - Edge - 16) / _cellWidth), 20, 400);
            int rows = Math.Clamp((int)((FocusHost.ActualHeight - 2 * Edge) / _lineHeight), 4, 200);
            if (cols != _lastCols || rows != _lastRows)
            {
                _lastCols = cols;
                _lastRows = rows;
                _session?.Resize(cols, rows);
                _dirty = true;
            }
            _dimText.Text = $"{cols}×{rows}" + (Math.Abs(_richText.FontSize - OpsDesk.Core.Storage.UiSettings.DefaultTerminalFontSize) > 0.01 ? $" · {_richText.FontSize:0.#} pt" : "");
            _measured.TrySetResult();
        }

        // ---- Earlier output ----

        private void ScrollTo(int back)
        {
            back = Math.Clamp(back, 0, _session?.Buffer.HistoryLines ?? 0);
            if (back == _back) return;
            _back = back;
            RenderScreen();
        }

        private void OnWheel(object sender, PointerRoutedEventArgs e)
        {
            if (_session is not { } session) return;
            int delta = e.GetCurrentPoint(FocusHost).Properties.MouseWheelDelta;
            if (delta == 0) return;
            e.Handled = true;
            if (IsKeyDown(VirtualKey.Control)) { ZoomFont(delta > 0 ? 1 : -1); return; }
            int lines = Math.Max(1, Math.Abs(delta) * 3 / 120);
            if (session.Buffer.IsAlternateScreen)
            {
                // less, man and vim have no history here; like other terminals, the wheel moves inside the program.
                for (int i = 0; i < lines; i++) session.SendKey(delta > 0 ? PtyKey.Up : PtyKey.Down);
                return;
            }
            ScrollTo(_back + (delta > 0 ? lines : -lines));
        }

        // ---- Find ----

        /// <summary>Marks the text and shows the last match, or the next one up or down. Returns which match is shown, and of how many lines.</summary>
        public (int Shown, int Total) Find(string text, int direction)
        {
            if (_find != text) { _find = text; _findLine = -1; }
            if (_session is not { } session || text.Length == 0) { RenderScreen(); return (0, 0); }
            IReadOnlyList<int> lines = session.Buffer.Search(text).LineIndices;
            if (lines.Count == 0) { RenderScreen(); return (0, 0); }
            int index = _findLine < 0 ? lines.Count - 1
                : direction < 0 ? lines.ToList().FindLastIndex(line => line < _findLine)
                : direction > 0 ? lines.ToList().FindIndex(line => line > _findLine)
                : lines.ToList().FindIndex(line => line >= _findLine);
            if (index < 0) index = direction < 0 ? lines.Count - 1 : 0;
            _findLine = lines[index];
            // The match in the middle of the screen, as far as there is output above and below it.
            int history = session.Buffer.HistoryLines;
            _back = Math.Clamp(history - _findLine + _lastRows / 2, 0, history);
            if (_findLine >= history && _back < _lastRows / 2) _back = 0;
            RenderScreen();
            return (index + 1, lines.Count);
        }

        public Action? FindRequested { get; set; }

        private void OnPreviewKeyDown(object sender, KeyRoutedEventArgs e)
        {
            if (_session is null) return;

            bool ctrl = IsKeyDown(VirtualKey.Control);
            bool shift = IsKeyDown(VirtualKey.Shift);

            if (ctrl && shift && e.Key == VirtualKey.F)
            {
                e.Handled = true;
                FindRequested?.Invoke();
                return;
            }
            if (shift && !ctrl && e.Key is VirtualKey.PageUp or VirtualKey.PageDown && !_session.Buffer.IsAlternateScreen)
            {
                e.Handled = true;
                ScrollTo(_back + (e.Key == VirtualKey.PageUp ? _lastRows - 1 : 1 - _lastRows));
                return;
            }
            // Whoever types wants to see what happens. Copying from further up must not lose the place.
            if (!(ctrl && shift) && e.Key is not (VirtualKey.Shift or VirtualKey.Control or VirtualKey.Menu or VirtualKey.LeftWindows or VirtualKey.RightWindows)) ScrollTo(0);

            if (ctrl && shift && e.Key == VirtualKey.V)
            {
                e.Handled = true;
                UiSafe.Fire(PasteFromClipboardAsync(), "TerminalPaste");
                return;
            }
            if (ctrl && shift && e.Key == VirtualKey.C)
            {
                e.Handled = true;
                CopySelectionOrScreen();
                return;
            }

            if (ctrl && shift && e.Key is (VirtualKey)187)
            {
                e.Handled = true;
                ZoomFont(1);
                return;
            }

            if (ctrl && !shift)
            {
                // Font zoom first: Ctrl+= / Ctrl+- / Ctrl+0 never reach the remote shell.
                if (e.Key is VirtualKey.Add or (VirtualKey)187) { e.Handled = true; ZoomFont(1); return; }
                if (e.Key is VirtualKey.Subtract or (VirtualKey)189) { e.Handled = true; ZoomFont(-1); return; }
                if (e.Key is VirtualKey.Number0 or VirtualKey.NumberPad0) { e.Handled = true; ResetZoom(); return; }
                PtyKey? ctrlKey = e.Key switch
                {
                    VirtualKey.C => PtyKey.CtrlC,
                    VirtualKey.D => PtyKey.CtrlD,
                    VirtualKey.L => PtyKey.CtrlL,
                    VirtualKey.Z => PtyKey.CtrlZ,
                    _ => null
                };
                if (ctrlKey is { } ck)
                {
                    e.Handled = true;
                    _session.SendKey(ck);
                    return;
                }

                // Remaining Ctrl+letter combos (tmux prefix Ctrl+B, readline Ctrl+A/E/R, nano, vim...). AltGr is Ctrl+Alt.
                if (!IsKeyDown(VirtualKey.Menu))
                {
                    char letter = '\0';
                    if (e.Key >= VirtualKey.A && e.Key <= VirtualKey.Z && e.Key != VirtualKey.K) letter = (char)('A' + (e.Key - VirtualKey.A));
                    else if (e.Key == VirtualKey.Space) letter = ' ';
                    if (letter != '\0')
                    {
                        e.Handled = true;
                        _session.SendControl(letter);
                        return;
                    }
                }
            }

            if (shift && !ctrl && e.Key == VirtualKey.Tab)
            {
                e.Handled = true;
                _session.SendKey(PtyKey.BackTab);
                return;
            }

            if (e.Key >= VirtualKey.F1 && e.Key <= VirtualKey.F12)
            {
                e.Handled = true;
                _session.SendKey(PtyKey.F1 + (e.Key - VirtualKey.F1));
                return;
            }

            PtyKey? mapped = e.Key switch
            {
                VirtualKey.Enter => PtyKey.Enter,
                VirtualKey.Tab => PtyKey.Tab,
                VirtualKey.Back => PtyKey.Backspace,
                VirtualKey.Delete => PtyKey.Delete,
                VirtualKey.Insert => PtyKey.Insert,
                VirtualKey.Escape => PtyKey.Escape,
                VirtualKey.Up => PtyKey.Up,
                VirtualKey.Down => PtyKey.Down,
                VirtualKey.Left => PtyKey.Left,
                VirtualKey.Right => PtyKey.Right,
                VirtualKey.Home => PtyKey.Home,
                VirtualKey.End => PtyKey.End,
                VirtualKey.PageUp => PtyKey.PageUp,
                VirtualKey.PageDown => PtyKey.PageDown,
                _ => null
            };

            if (mapped is { } pk)
            {
                e.Handled = true;
                _session.SendKey(pk);
            }
        }

        private void OnCharacterReceived(UIElement sender, CharacterReceivedRoutedEventArgs args)
        {
            if (_session is null) return;
            char ch = args.Character;
            if (ch < ' ') return;
            if (IsKeyDown(VirtualKey.Control) && !IsKeyDown(VirtualKey.Menu)) return;
            args.Handled = true;
            if (IsKeyDown(VirtualKey.Menu) && !IsKeyDown(VirtualKey.Control))
                _session.SendAlt(ch.ToString());
            else
                _session.SendText(ch.ToString());
        }

        private static bool IsKeyDown(VirtualKey key) =>
            (InputKeyboardSource.GetKeyStateForCurrentThread(key) & CoreVirtualKeyStates.Down) != 0;

        private async Task PasteFromClipboardAsync()
        {
            try
            {
                DataPackageView view = Clipboard.GetContent();
                if (view.Contains(StandardDataFormats.Text))
                {
                    string text = await view.GetTextAsync();
                    if (!string.IsNullOrEmpty(text))
                        _session?.SendPaste(text);
                }
            }
            catch { }
            FocusHost.Focus(FocusState.Programmatic);
        }

        private void CopySelectionOrScreen()
        {
            string selected = _richText.SelectedText;
            if (string.IsNullOrEmpty(selected)) selected = _lastSelection;
            string payload = !string.IsNullOrEmpty(selected)
                ? selected
                : (_session?.Buffer.RenderVisibleText() ?? string.Empty);
            ClipboardHelper.Copy(payload);
            FocusHost.Focus(FocusState.Programmatic);
        }

        private async Task ShowScrollbackAsync(string? initialFilter = null)
        {
            if (_session is null || FocusHost.XamlRoot is null) return;
            AnsiTerminalBuffer buffer = _session.Buffer;

            var filter = new TextBox { PlaceholderText = "Filter lines (case-insensitive)…", Text = initialFilter ?? string.Empty };
            var output = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.NoWrap,
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 12,
                Height = 420,
                MinWidth = 560
            };
            ScrollViewer.SetHorizontalScrollBarVisibility(output, ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(output, ScrollBarVisibility.Auto);

            void Refresh()
            {
                output.Text = string.Join("\r\n", buffer.GetLinesMatching(filter.Text));
                if (string.IsNullOrEmpty(filter.Text))
                    output.Select(output.Text.Length, 0);
            }

            filter.TextChanged += (_, _) => Refresh();
            Refresh();

            var panel = new StackPanel { Spacing = 8 };
            panel.Children.Add(filter);
            panel.Children.Add(output);

            var dialog = new ContentDialog
            {
                Title = $"Output · {Host.Name}",
                Content = panel,
                PrimaryButtonText = "Copy all",
                CloseButtonText = "Close",
                XamlRoot = FocusHost.XamlRoot
            };
            if (await DialogGate.ShowAsync(dialog) == ContentDialogResult.Primary)
            {
                ClipboardHelper.Copy(output.Text);
            }
        }

        public void ShowScrollback(string? initialFilter = null) => UiSafe.Fire(ShowScrollbackAsync(initialFilter), nameof(ShowScrollback));

        private Microsoft.UI.Dispatching.DispatcherQueueTimer? _zoomSaveTimer;

        private bool _zoomDirty;

        // Scroll-wheel zoom fires per tick; persist once the zoom settles.
        private void ScheduleZoomSave()
        {
            _zoomDirty = true;
            if (_zoomSaveTimer is null)
            {
                _zoomSaveTimer = _dispatcher.CreateTimer();
                _zoomSaveTimer.Interval = TimeSpan.FromMilliseconds(500);
                _zoomSaveTimer.IsRepeating = false;
                _zoomSaveTimer.Tick += (_, _) => FlushZoomSave();
            }

            _zoomSaveTimer.Stop();
            _zoomSaveTimer.Start();
        }

        private void FlushZoomSave()
        {
            _zoomSaveTimer?.Stop();
            if (!_zoomDirty) return;
            _zoomDirty = false;
            App.UiSettings.Save();
        }

        private void ZoomFont(double delta)
        {
            SetFontSize(OpsDesk.Core.Storage.UiSettings.ClampFontSize(_richText.FontSize + delta));
        }

        private void SetFontSize(double size)
        {
            _richText.FontSize = size;
            App.UiSettings.Settings.TerminalFontSize = size;
            ScheduleZoomSave();
            MeasureFont();
            FitToViewport();
        }

        private void ResetZoom()
        {
            SetFontSize(OpsDesk.Core.Storage.UiSettings.DefaultTerminalFontSize);
        }

        public void ShowUrls() => UiSafe.Fire(ShowUrlsAsync(), nameof(ShowUrls));

        public void SaveTranscript() => UiSafe.Fire(SaveTranscriptAsync(), nameof(SaveTranscript));

        private async Task ShowUrlsAsync()
        {
            if (FocusHost.XamlRoot is null) return;
            string text = _session?.Buffer.RenderAllText() ?? string.Empty;
            IReadOnlyList<string> urls = OpsDesk.Core.Terminal.TerminalLinks.ExtractUrls(text);
            var panel = new StackPanel { Spacing = 6 };
            if (urls.Count == 0)
            {
                panel.Children.Add(PageKit.Text("There are no links in the output.", 12, fg: PageKit.Muted));
            }
            else
            {
                foreach (string u in urls)
                {
                    string url = u;
                    var btn = new Button { Content = url, HorizontalAlignment = HorizontalAlignment.Stretch };
                    ToolTipService.SetToolTip(btn, url);
                    btn.Click += (_, _) =>
                    {
                        OpsDesk.Core.Security.SafeLauncher.TryOpenBrowser(url, out _);
                    };
                    panel.Children.Add(btn);
                }
            }
            var dialog = new ContentDialog
            {
                Title = $"Links · {Host.Name}",
                Content = new ScrollViewer { Content = panel, MaxHeight = 420 },
                CloseButtonText = "Close",
                XamlRoot = FocusHost.XamlRoot
            };
            await DialogGate.ShowAsync(dialog);
        }

        private async Task SaveTranscriptAsync()
        {
            try
            {
                string text = OpsDesk.Core.Logging.LogRedactor.Redact(_session?.Buffer.RenderAllText() ?? string.Empty);
                if (string.IsNullOrEmpty(text)) { _statusText.Text = "Nothing to save yet."; return; }
                string path = OpsDesk.Core.Terminal.TerminalLinks.TranscriptPath(Host.Name, DateTimeOffset.Now);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                await File.WriteAllTextAsync(path, text.Replace("\r\n", "\n"));
                _statusText.Text = $"Transcript saved · {path}";
                OpsDesk.Core.Logging.AppLog.Info("Terminal", OpsDesk.Core.Logging.LogEvents.ActionOk, $"Saved transcript for '{Host.Name}' to {path}");
            }
            catch (Exception ex)
            {
                _statusText.Text = "Save failed: " + PageKit.Why(ex);
            }
        }

        private void RenderScreen()
        {
            if (_session is null) return;
            int history = _session.Buffer.HistoryLines;
            // New output below must not move what someone is reading further up.
            if (_back > 0 && history > _history) _back += history - _history;
            _back = Math.Clamp(_back, 0, history);
            _history = history;
            _drawing = true;
            _scrollBar.Maximum = history;
            _scrollBar.ViewportSize = _scrollBar.LargeChange = _lastRows;
            _scrollBar.Value = history - _back;
            _drawing = false;
            _scrollBar.Visibility = history > 0 ? Visibility.Visible : Visibility.Collapsed;
            IReadOnlyList<IReadOnlyList<TerminalSpan>> rows = _session.Buffer.GetVisibleRowSpans(showCursor: FocusHost.FocusState != FocusState.Unfocused, _back);

            _richText.Blocks.Clear();
            _richText.TextHighlighters.Clear();
            var highlights = new Dictionary<uint, TextHighlighter>();

            // One paragraph with LineBreaks keeps text offsets predictable for the background highlighters.
            var p = new Paragraph { Margin = new Thickness(0) };
            int offset = 0;
            TextHighlighter? found = _find.Length == 0 ? null : new TextHighlighter { Background = GetBrush(0xFACC15), Foreground = GetBrush(0x0D1117) };
            for (int i = 0; i < rows.Count; i++)
            {
                IReadOnlyList<TerminalSpan> row = rows[i];
                if (found is not null && row.Count > 0)
                {
                    string line = string.Concat(row.Select(span => span.Text));
                    for (int at = line.IndexOf(_find, StringComparison.OrdinalIgnoreCase); at >= 0; at = line.IndexOf(_find, at + _find.Length, StringComparison.OrdinalIgnoreCase))
                        found.Ranges.Add(new TextRange { StartIndex = offset + at, Length = _find.Length });
                }
                if (row.Count == 0)
                {
                    p.Inlines.Add(new Run { Text = " " });
                    offset += 1;
                }
                else
                {
                    foreach (TerminalSpan span in row)
                    {
                        uint fgRgb = span.FgRgb;
                        uint bgRgb = span.BgRgb;
                        if (span.Inverse)
                        {
                            uint swappedFg = bgRgb == AnsiTerminalBuffer.DefaultColor ? 0x0D1117u : bgRgb;
                            bgRgb = fgRgb == AnsiTerminalBuffer.DefaultColor ? 0xE6EDF3u : fgRgb;
                            fgRgb = swappedFg;
                        }

                        p.Inlines.Add(new Run
                        {
                            Text = span.Text,
                            Foreground = GetBrush(fgRgb),
                            FontWeight = span.Bold ? FontWeights.SemiBold : FontWeights.Normal
                        });

                        if (bgRgb != AnsiTerminalBuffer.DefaultColor)
                        {
                            if (!highlights.TryGetValue(bgRgb, out TextHighlighter? hl))
                            {
                                hl = new TextHighlighter { Background = GetBrush(bgRgb) };
                                highlights[bgRgb] = hl;
                            }
                            hl.Ranges.Add(new TextRange { StartIndex = offset, Length = span.Text.Length });
                        }
                        offset += span.Text.Length;
                    }
                }

                if (i < rows.Count - 1)
                {
                    p.Inlines.Add(new LineBreak());
                    offset += 1;
                }
            }
            _richText.Blocks.Add(p);

            foreach (TextHighlighter hl in highlights.Values)
                _richText.TextHighlighters.Add(hl);
            if (found is { Ranges.Count: > 0 }) _richText.TextHighlighters.Add(found);
        }

        private SolidColorBrush GetBrush(uint rgb)
        {
            if (rgb == AnsiTerminalBuffer.DefaultColor) rgb = 0xE6EDF3;
            if (!_brushCache.TryGetValue(rgb, out SolidColorBrush? brush))
            {
                byte r = (byte)((rgb >> 16) & 0xFF);
                byte g = (byte)((rgb >> 8) & 0xFF);
                byte b = (byte)(rgb & 0xFF);
                brush = new SolidColorBrush(Color.FromArgb(255, r, g, b));
                _brushCache[rgb] = brush;
            }
            return brush;
        }

        public void Dispose()
        {
            if (ReferenceEquals(LastFocused, this)) LastFocused = null;
            _renderTimer.Stop();
            _resizeTimer.Stop();
            FlushZoomSave();
            _connectCts?.Cancel();
            _connectCts?.Dispose();
            _session?.Dispose();
            _session = null;
        }
    }

    private static readonly List<TerminalPaneControl> ActiveTabs = [];
    private static TerminalPaneControl? _splitPane;
    private static Guid? _selectedTabId;

    private Guid? _requestedHostId;

    public TerminalPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    public static void DisposeAllSessions()
    {
        foreach (TerminalPaneControl tab in ActiveTabs)
            tab.Dispose();
        ActiveTabs.Clear();
        _splitPane?.Dispose();
        _splitPane = null;
        _selectedTabId = null;
    }

    /// <summary>Sends text to the live PTY tab of a host (e.g. a kubectl exec shell opened from another page). Returns false when no connected tab exists.</summary>
    public static bool TrySendToHost(Guid hostId, string text)
    {
        TerminalPaneControl? pane = ActiveTabs.FirstOrDefault(t => t.Host.Id == hostId);
        if (pane?.Session is null) return false;
        pane.SendCommandText(text);
        return true;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is Guid hostId && hostId != Guid.Empty)
            _requestedHostId = hostId;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ToolTipService.SetToolTip(
            ExternalTerminalItem,
            ExternalTerminalLauncher.IsWindowsTerminalAvailable()
                ? "Open an SSH session to the selected host in Windows Terminal"
                : "Windows Terminal not found; opens ssh.exe in a console window instead");
        PageKit.FillHostPicker(HostPicker);
        if (_requestedHostId is { } rid)
        {
            for (int i = 0; i < HostPicker.Items.Count; i++)
            {
                if (HostPicker.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } && h.Id == rid)
                {
                    HostPicker.SelectedIndex = i;
                    break;
                }
            }
        }

        RebuildTabViewFromStatic();

        if (_requestedHostId is { } requestedId)
        {
            _requestedHostId = null;
            TerminalPaneControl? existing = ActiveTabs.FirstOrDefault(t => t.Host.Id == requestedId);
            if (existing?.TabItem is not null)
            {
                TerminalTabs.SelectedItem = existing.TabItem;
            }
            else if (App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == requestedId) is { } targetHost)
            {
                OpenTabForHost(targetHost.Config);
            }
        }
        else if (ActiveTabs.Count == 0 && PageKit.SelectedHost(HostPicker) is { } defaultHost)
        {
            OpenTabForHost(defaultHost.Config);
        }

        // Only what is missing: links to other pages would take lines away from the terminal.
        ContextNavHost.Children.Clear();
        if (PageKit.BuildPrerequisiteBanner("terminal", XamlRoot, PageKit.SelectedHost(HostPicker)?.Id ?? ActivePane()?.Host.Id) is { } missing) ContextNavHost.Children.Add(missing);
        ContextNavHost.Visibility = ContextNavHost.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        RestoreSplitPane();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        foreach (TerminalPaneControl tab in ActiveTabs)
        {
            if (tab.TabItem is not null)
                tab.TabItem.Content = null;
        }
        TerminalTabs.TabItems.Clear();
        RightPaneMount.Children.Clear();
    }

    private void RebuildTabViewFromStatic()
    {
        TerminalTabs.TabItems.Clear();
        TabViewItem? toSelect = null;

        foreach (TerminalPaneControl tab in ActiveTabs)
        {
            var tvi = new TabViewItem
            {
                Header = tab.Host.Name,
                IconSource = new FontIconSource { Glyph = "\uE756" },
                Content = tab.RootGrid,
                Tag = tab
            };
            tab.TabItem = tvi;
            tab.TitleUpdated = (ctrl, title) =>
            {
                if (ctrl.TabItem is not null && !string.IsNullOrWhiteSpace(title))
                    ctrl.TabItem.Header = $"{ctrl.Host.Name} — {title}";
            };
            tab.FindRequested = OpenFind;
            TerminalTabs.TabItems.Add(tvi);
            if (_selectedTabId == tab.TabId) toSelect = tvi;
        }

        if (toSelect is not null) TerminalTabs.SelectedItem = toSelect;
        else if (TerminalTabs.TabItems.Count > 0) TerminalTabs.SelectedIndex = 0;
    }

    private void OpenTabForHost(HostConfig host)
    {
        var pane = new TerminalPaneControl(host, DispatcherQueue);
        var tvi = new TabViewItem
        {
            Header = host.Name,
            IconSource = new FontIconSource { Glyph = "\uE756" },
            Content = pane.RootGrid,
            Tag = pane
        };
        pane.TabItem = tvi;
        pane.TitleUpdated = (ctrl, title) =>
        {
            if (ctrl.TabItem is not null && !string.IsNullOrWhiteSpace(title))
                ctrl.TabItem.Header = $"{ctrl.Host.Name} — {title}";
        };
        pane.FindRequested = OpenFind;
        ActiveTabs.Add(pane);
        TerminalTabs.TabItems.Add(tvi);
        TerminalTabs.SelectedItem = tvi;
        _selectedTabId = pane.TabId;
        _ = pane.ConnectAsync();
    }

    private TerminalPaneControl? ActivePane()
    {
        // Sticky: toolbar clicks move focus away, but the user's last-focused pane (tab or split) stays the target.
        if (TerminalPaneControl.LastFocused is { } last && ReferenceEquals(last, _splitPane) && RightSplitContainer.Visibility == Visibility.Visible)
            return last;
        return (TerminalTabs.SelectedItem as TabViewItem)?.Tag as TerminalPaneControl;
    }

    public static bool IsTerminalFocused(XamlRoot? root) =>
        root is not null && FocusManager.GetFocusedElement(root) is FrameworkElement { Tag: TerminalPaneControl.FocusTag };

    private void OnNewTabClick(object sender, RoutedEventArgs e)
    {
        if (PageKit.SelectedHost(HostPicker) is not { } host)
        {
            ShowBanner("No hosts available. Add an SSH host first.", InfoBarSeverity.Warning);
            return;
        }
        OpenTabForHost(host.Config);
    }

    private void OnAddTabButtonClick(TabView sender, object args) => OnNewTabClick(sender, new RoutedEventArgs());

    private void OnTabCloseRequested(TabView sender, TabViewTabCloseRequestedEventArgs args)
    {
        if (args.Tab.Tag is TerminalPaneControl pane)
        {
            TerminalTabs.TabItems.Remove(args.Tab);
            ActiveTabs.Remove(pane);
            pane.Dispose();
            if (ActiveTabs.Count == 0) _selectedTabId = null;
        }
    }

    private void OnTabSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        TerminalPaneControl.LastFocused = null;
        _selectedTabId = ActivePane()?.TabId;
        UpdateFindMatches();
    }

    private void OnSplitToggleClick(object sender, RoutedEventArgs e)
    {
        if (SplitToggle.IsChecked == true)
        {
            HostConfig? host = PageKit.SelectedHost(HostPicker)?.Config ?? ActivePane()?.Host;
            if (host is null)
            {
                SplitToggle.IsChecked = false;
                ShowBanner("Select a host first to open a split pane.", InfoBarSeverity.Warning);
                return;
            }
            if (_splitPane is null)
            {
                _splitPane = new TerminalPaneControl(host, DispatcherQueue);
                _ = _splitPane.ConnectAsync();
            }
            RestoreSplitPane();
        }
        else
        {
            CloseSplitPane();
        }
    }

    private void RestoreSplitPane()
    {
        RightPaneMount.Children.Clear();
        if (_splitPane is not null)
        {
            _splitPane.FindRequested = OpenFind;
            RightPaneMount.Children.Add(_splitPane.RootGrid);
            SplitTitleText.Text = $"Split · {_splitPane.Host.Name}";
            RightSplitContainer.Visibility = Visibility.Visible;
            SplitColumn.Width = new GridLength(1, GridUnitType.Star);
            SplitToggle.IsChecked = true;
        }
        else
        {
            RightSplitContainer.Visibility = Visibility.Collapsed;
            SplitColumn.Width = new GridLength(0);
            SplitToggle.IsChecked = false;
        }
    }

    private void CloseSplitPane()
    {
        RightPaneMount.Children.Clear();
        _splitPane?.Dispose();
        _splitPane = null;
        RightSplitContainer.Visibility = Visibility.Collapsed;
        SplitColumn.Width = new GridLength(0);
        SplitToggle.IsChecked = false;
        TerminalPaneControl.LastFocused = null;
    }

    private void OnReconnectSplitClick(object sender, RoutedEventArgs e) => _ = _splitPane?.ConnectAsync();

    private void OnCloseSplitClick(object sender, RoutedEventArgs e) => CloseSplitPane();

    private void OnOpenExternalTerminalClick(object sender, RoutedEventArgs e)
    {
        HostConfig? host = PageKit.SelectedHost(HostPicker)?.Config ?? ActivePane()?.Host;
        if (host is null)
        {
            ShowBanner("Select a host first.", InfoBarSeverity.Warning);
            return;
        }

        (bool launched, string cmdLine, string? error) = ExternalTerminalLauncher.Launch(host);
        if (launched)
            ShowBanner($"Launched external terminal ({cmdLine}).", InfoBarSeverity.Success);
        else
            ShowBanner($"Could not launch external terminal: {error}", InfoBarSeverity.Error);
    }

    private void OnSnippetsButtonClick(object sender, RoutedEventArgs e)
    {
        var flyout = new MenuFlyout();
        List<CommandSnippet> snippets = App.Snippets.Load();
        if (snippets.Count == 0)
        {
            flyout.Items.Add(new MenuFlyoutItem { Text = "(No snippets saved)", IsEnabled = false });
        }
        else
        {
            foreach (CommandSnippet item in snippets)
            {
                CommandSnippet snippet = item;
                string label = snippet.IsMutating ? $"{snippet.Name}  [Confirm]" : snippet.Name;
                var mItem = new MenuFlyoutItem { Text = label };
                mItem.Click += (_, _) => UiSafe.Fire(RunSnippetInActivePaneAsync(snippet), "TerminalSnippet");
                flyout.Items.Add(mItem);
            }
        }
        flyout.Items.Add(new MenuFlyoutSeparator());
        var manage = new MenuFlyoutItem { Text = "Manage snippets…" };
        manage.Click += OnManageSnippetsClick;
        flyout.Items.Add(manage);
        flyout.ShowAt(SnippetsButton);
    }

    private async Task RunSnippetInActivePaneAsync(CommandSnippet snippet)
    {
        TerminalPaneControl? pane = ActivePane();
        HostCardViewModel? preferred = pane is not null
            ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == pane.Host.Id)
            : PageKit.SelectedHost(HostPicker);

        Action<string>? ptySender = pane?.Session is not null ? text => pane.SendCommandText(text) : null;
        await SnippetRunner.RunSnippetAsync(XamlRoot, snippet, preferred, ptySender);
    }

    private void OnManageSnippetsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnManageSnippetsClickCore(sender, e), nameof(OnManageSnippetsClick));

    private async Task OnManageSnippetsClickCore(object sender, RoutedEventArgs e) =>
        await SnippetRunner.ShowManageDialogAsync(XamlRoot);

    private void OpenFind()
    {
        FindToggle.IsChecked = true;
        OnFindToggleClick(FindToggle, new RoutedEventArgs());
    }

    private void OnFindToggleClick(object sender, RoutedEventArgs e)
    {
        FindBar.Visibility = FindToggle.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (FindBar.Visibility == Visibility.Visible)
        {
            FindBox.Focus(FocusState.Programmatic);
            FindBox.SelectAll();
        }
        UpdateFindMatches();
    }

    private void OnFindPreviousClick(object sender, RoutedEventArgs e) => UpdateFindMatches(-1);

    private void OnFindNextClick(object sender, RoutedEventArgs e) => UpdateFindMatches(1);

    private void OnFindKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape) { e.Handled = true; OnCloseFindClick(sender, e); }
        else if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            // The newest match is shown first, so Enter goes on to older ones.
            bool shift = (InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift) & CoreVirtualKeyStates.Down) != 0;
            UpdateFindMatches(shift ? 1 : -1);
        }
    }

    private void OnLinksClick(object sender, RoutedEventArgs e) => ActivePane()?.ShowUrls();

    private void OnSaveTranscriptClick(object sender, RoutedEventArgs e) => ActivePane()?.SaveTranscript();

    private void OnCloseFindClick(object sender, RoutedEventArgs e)
    {
        FindToggle.IsChecked = false;
        FindBar.Visibility = Visibility.Collapsed;
        ActivePane()?.Find("", 0);
        ActivePane()?.FocusHost.Focus(FocusState.Programmatic);
    }

    private void OnViewScrollbackClick(object sender, RoutedEventArgs e)
    {
        TerminalPaneControl? pane = ActivePane();
        if (pane?.Session is null)
        {
            ShowBanner("No active terminal session.", InfoBarSeverity.Warning);
            return;
        }
        pane.ShowScrollback(FindBox.Text);
    }

    private void OnFindTextChanged(object sender, TextChangedEventArgs e) => UpdateFindMatches();

    private void UpdateFindMatches(int direction = 0)
    {
        if (FindBar.Visibility != Visibility.Visible) return;
        string q = FindBox.Text;
        TerminalPaneControl? pane = ActivePane();
        if (pane is null) { FindCountText.Text = ""; return; }
        (int shown, int total) = pane.Find(q, direction);
        FindCountText.Text = q.Length == 0 ? "" : total == 0 ? "Not found" : $"Line {shown} of {total}";
    }

    private void ShowBanner(string message, InfoBarSeverity severity)
    {
        Banner.Title = "SSH Terminal";
        Banner.Message = message;
        Banner.Severity = severity;
        Banner.IsOpen = true;
    }
}
