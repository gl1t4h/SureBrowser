using System.Diagnostics;
using System.IO;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using SureBrowser.Core.App;

namespace SureBrowser.Views;

public enum ListPageMode
{
    History,
    Favorites,
    Downloads,
}

public partial class ListPageView : UserControl
{
    private readonly IBrowserShell _shell;
    private readonly ListPageMode _mode;
    private readonly DispatcherTimer _timer;
    private bool _attached;

    public ListPageView(IBrowserShell shell, ListPageMode mode)
    {
        _shell = shell;
        _mode = mode;
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _timer.Tick += (_, _) => { if (_mode == ListPageMode.Downloads) Rebuild(); };
        ConfigureStaticText();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void ConfigureStaticText()
    {
        switch (_mode)
        {
            case ListPageMode.History:
                SectionText.Text = "HISTORY";
                TitleText.Text = "Browsing history";
                SubtitleText.Text = "Pages you visited, stored encrypted on this PC with Windows DPAPI. History is never uploaded anywhere.";
                EmptyTitle.Text = "No history yet";
                EmptyHint.Text = "Pages you open will appear here. You can clear the list at any time.";
                ClearButton.Content = "Clear history";
                SearchHint.Text = "Search history";
                break;
            case ListPageMode.Favorites:
                SectionText.Text = "FAVORITES";
                TitleText.Text = "Favorites";
                SubtitleText.Text = "Pages you saved for quick access, stored encrypted on this PC. Select the star in the address bar (or press Ctrl+D) on any page to add it.";
                EmptyTitle.Text = "No favorites yet";
                EmptyHint.Text = "Open a page and select the star in the address bar to save it here.";
                ClearButton.Content = "Clear favorites";
                SearchHint.Text = "Search favorites";
                break;
            default:
                SectionText.Text = "DOWNLOADS";
                TitleText.Text = "Downloads";
                SubtitleText.Text = "Files saved to your Downloads folder. The download list is stored encrypted on this PC.";
                EmptyTitle.Text = "No downloads yet";
                EmptyHint.Text = "Files you download in Sure Browser will appear here.";
                ClearButton.Content = "Clear list";
                SearchHint.Text = "Search downloads";
                break;
        }
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _attached = true;
        _shell.Services.History.Changed += OnDataChanged;
        _shell.Services.Favorites.Changed += OnDataChanged;
        _shell.Services.Downloads.Changed += OnDataChanged;
        Rebuild();
        if (_mode == ListPageMode.Downloads) _timer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _attached = false;
        _shell.Services.History.Changed -= OnDataChanged;
        _shell.Services.Favorites.Changed -= OnDataChanged;
        _shell.Services.Downloads.Changed -= OnDataChanged;
        _timer.Stop();
    }

    private void OnDataChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(Rebuild); return; }
        Rebuild();
    }

    private Brush Res(string key) => (Brush)FindResource(key);
    private static string FormatCount(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0) return "0 B";
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:0.0} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.0} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):0.00} GB";
    }

    private static string FormatTime(long unixSeconds)
    {
        if (unixSeconds <= 0) return "";
        var local = DateTimeOffset.FromUnixTimeSeconds(unixSeconds).ToLocalTime();
        var today = DateTimeOffset.Now.Date;
        if (local.Date == today) return local.ToString("h:mm tt");
        if (local.Date == today.AddDays(-1)) return "Yesterday";
        return local.Year == DateTimeOffset.Now.Year ? local.ToString("MMM d") : local.ToString("MMM d, yyyy");
    }

    private void Rebuild()
    {
        if (!_attached) return;
        var query = SearchBox.Text.Trim();
        SearchHint.Visibility = query.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        ItemsPanel.Children.Clear();
        int total;
        int shown;

        if (_mode == ListPageMode.History)
        {
            var all = _shell.Services.History.Entries;
            total = all.Count;
            var filtered = string.IsNullOrEmpty(query)
                ? all
                : all.Where(e => e.Title.Contains(query, StringComparison.OrdinalIgnoreCase) || e.Url.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
            shown = filtered.Count;
            foreach (var entry in filtered)
            {
                var e = entry;
                var row = BuildRow(e.Title, e.Url, e.FaviconBase64, "\uE81C", FormatTime(e.VisitedAtUtc), null, false);
                if (row is null) continue;
                var actions = (StackPanel)row.Tag!;
                actions.Children.Add(MakeLink("Open", () => _shell.OpenNewTab(e.Url)));
                actions.Children.Add(MakeLink("Remove", () => _shell.Services.History.Remove(e.Id), danger: true));
                ItemsPanel.Children.Add(row);
            }
            UpdateCount(shown, total, "history entry", "history entries", query);
            EmptyHint.Text = "Pages you open will appear here. You can clear the list at any time.";
            EmptyTitle.Text = "No history yet";
        }
        else if (_mode == ListPageMode.Favorites)
        {
            var all = _shell.Services.Favorites.Entries;
            total = all.Count;
            var filtered = string.IsNullOrEmpty(query)
                ? all
                : all.Where(e => e.Title.Contains(query, StringComparison.OrdinalIgnoreCase) || e.Url.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
            shown = filtered.Count;
            foreach (var entry in filtered)
            {
                var e = entry;
                var row = BuildRow(string.IsNullOrWhiteSpace(e.Title) ? UrlNavigator.FriendlyHost(e.Url) : e.Title, e.Url, e.FaviconBase64, "\uE734", FormatTime(e.AddedAtUtc), null, false);
                if (row is null) continue;
                var actions = (StackPanel)row.Tag!;
                actions.Children.Add(MakeLink("Open", () => _shell.OpenNewTab(e.Url)));
                actions.Children.Add(MakeLink("Remove", () => _shell.Services.Favorites.Remove(e.Id), danger: true));
                ItemsPanel.Children.Add(row);
            }
            UpdateCount(shown, total, "favorite", "favorites", query);
            EmptyTitle.Text = "No favorites yet";
            EmptyHint.Text = "Open a page and select the star in the address bar to save it here.";
        }
        else
        {
            var all = _shell.Services.Downloads.Items;
            total = all.Count;
            var filtered = string.IsNullOrEmpty(query)
                ? all
                : all.Where(i => i.FileName.Contains(query, StringComparison.OrdinalIgnoreCase) || i.FilePath.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
            shown = filtered.Count;
            foreach (var item in filtered)
            {
                var d = item;
                string stateLine;
                string stateColor;
                switch (d.State)
                {
                    case "Completed":
                        stateLine = "Completed · " + FormatBytes(d.TotalBytes > 0 ? d.TotalBytes : d.ReceivedBytes);
                        stateColor = "SuccessBrush";
                        break;
                    case "Downloading":
                        var pct = d.TotalBytes > 0 ? (int)Math.Clamp(d.ReceivedBytes * 100 / d.TotalBytes, 0, 100) : 0;
                        stateLine = d.TotalBytes > 0
                            ? $"Downloading {pct}% · {FormatBytes(d.ReceivedBytes)} of {FormatBytes(d.TotalBytes)}"
                            : $"Downloading · {FormatBytes(d.ReceivedBytes)}";
                        stateColor = "AccentTextBrush";
                        break;
                    case "Failed":
                    case "Interrupted":
                        stateLine = (d.State == "Failed" ? "Failed" : "Interrupted") + (string.IsNullOrWhiteSpace(d.Error) ? "" : " · " + d.Error);
                        stateColor = "DangerBrush";
                        break;
                    default:
                        stateLine = d.State;
                        stateColor = "TextSecondaryBrush";
                        break;
                }
                var sub = d.FilePath + "\n" + stateLine;
                var row = BuildRow(d.FileName, sub, null, "\uE896", FormatTime(d.StartedAtUtc), stateColor, true);
                if (row is null) continue;
                var actions = (StackPanel)row.Tag!;
                if (d.State == "Completed" && File.Exists(d.FilePath))
                {
                    actions.Children.Add(MakeLink("Open file", () => OpenFile(d.FilePath)));
                    actions.Children.Add(MakeLink("Show in folder", () => ShowInFolder(d.FilePath)));
                }
                ItemsPanel.Children.Add(row);
            }
            UpdateCount(shown, total, "download", "downloads", query);
            EmptyTitle.Text = "No downloads yet";
            EmptyHint.Text = "Files you download in Sure Browser will appear here.";
        }

        var isEmpty = shown == 0;
        EmptyBox.Visibility = isEmpty ? Visibility.Visible : Visibility.Collapsed;
        if (isEmpty && !string.IsNullOrEmpty(query))
        {
            EmptyTitle.Text = "No matches";
            EmptyHint.Text = $"Nothing here matches \"{query}\". Try a different search.";
        }
        else if (isEmpty && _mode == ListPageMode.History)
        {
            EmptyTitle.Text = "No history yet";
            EmptyHint.Text = "Pages you open will appear here. You can clear the list at any time.";
        }
        else if (isEmpty && _mode == ListPageMode.Favorites)
        {
            EmptyTitle.Text = "No favorites yet";
            EmptyHint.Text = "Open a page and select the star in the address bar to save it here.";
        }
        else if (isEmpty)
        {
            EmptyTitle.Text = "No downloads yet";
            EmptyHint.Text = "Files you download in Sure Browser will appear here.";
        }
    }

    private void UpdateCount(int shown, int total, string singular, string plural, string query)
    {
        var unit = total == 1 ? singular : plural;
        if (string.IsNullOrEmpty(query))
            CountText.Text = total == 0 ? "" : $"{FormatCount(total)} {unit} · stored encrypted on this PC";
        else
            CountText.Text = $"{FormatCount(shown)} of {FormatCount(total)} {unit} match your search";
        ClearButton.IsEnabled = total > 0;
    }

    /// <summary>Builds one list row. Returns the Border; its Tag holds the action StackPanel.</summary>
    private Border? BuildRow(string title, string subtitle, string? faviconBase64, string glyph, string timeText, string? stateColorKey, bool multiline)
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        // Icon
        var iconHost = new Border
        {
            Width = 34, Height = 34, CornerRadius = new CornerRadius(9),
            Background = Res("SurfaceAltBrush"), Margin = new Thickness(0, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center,
        };
        var bmp = TryDecodeImage(faviconBase64);
        if (bmp is not null)
        {
            iconHost.Child = new Image { Source = bmp, Width = 18, Height = 18 };
        }
        else
        {
            iconHost.Child = new TextBlock
            {
                Text = glyph, FontFamily = (FontFamily)FindResource("IconFont"), FontSize = 13,
                Foreground = Res("AccentTextBrush"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
            };
        }
        Grid.SetColumn(iconHost, 0);
        grid.Children.Add(iconHost);

        // Text
        var textPanel = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        textPanel.Children.Add(new TextBlock
        {
            Text = title, FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = Res("TextBrush"),
            TextTrimming = TextTrimming.CharacterEllipsis,
        });
        if (multiline)
        {
            var parts = subtitle.Split('\n');
            textPanel.Children.Add(new TextBlock
            {
                Text = parts[0], FontSize = 11.5, Foreground = Res("TextTertiaryBrush"), Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
            });
            if (parts.Length > 1)
            {
                textPanel.Children.Add(new TextBlock
                {
                    Text = parts[1], FontSize = 12, Foreground = Res(stateColorKey ?? "TextSecondaryBrush"), Margin = new Thickness(0, 3, 0, 0),
                    TextWrapping = TextWrapping.Wrap,
                });
            }
        }
        else
        {
            textPanel.Children.Add(new TextBlock
            {
                Text = subtitle, FontSize = 11.5, Foreground = Res("TextTertiaryBrush"), Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis,
            });
        }
        Grid.SetColumn(textPanel, 1);
        grid.Children.Add(textPanel);

        // Actions + time
        var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
        if (!string.IsNullOrEmpty(timeText))
        {
            actions.Children.Add(new TextBlock
            {
                Text = timeText, FontSize = 11.5, Foreground = Res("TextTertiaryBrush"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0),
            });
        }
        Grid.SetColumn(actions, 2);
        grid.Children.Add(actions);

        return new Border
        {
            Style = (Style)FindResource("Card"),
            Padding = new Thickness(14, 10, 12, 10),
            Margin = new Thickness(0, 0, 0, 8),
            Child = grid,
            Tag = actions,
        };
    }

    private Button MakeLink(string text, Action action, bool danger = false)
    {
        var button = new Button
        {
            Style = (Style)FindResource("LinkButton"),
            Content = text,
            Margin = new Thickness(4, 0, 0, 0),
            Foreground = Res(danger ? "DangerBrush" : "AccentTextBrush"),
        };
        button.Click += (_, _) => action();
        return button;
    }

    private static BitmapImage? TryDecodeImage(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64)) return null;
        try
        {
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = new MemoryStream(Convert.FromBase64String(base64));
            bmp.DecodePixelWidth = 36;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    private static void OpenFile(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { }
    }

    private static void ShowInFolder(string path)
    {
        try
        {
            if (File.Exists(path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
            else
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{Path.GetDirectoryName(path)}\"") { UseShellExecute = true });
        }
        catch
        {
        }
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => Rebuild();

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        switch (_mode)
        {
            case ListPageMode.History:
                _shell.Services.History.Clear();
                break;
            case ListPageMode.Favorites:
                _shell.Services.Favorites.Clear();
                break;
            default:
                _shell.Services.Downloads.Clear();
                break;
        }
        Rebuild();
    }
}
