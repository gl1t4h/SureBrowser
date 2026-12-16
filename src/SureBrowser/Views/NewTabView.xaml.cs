using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using SureBrowser.Core.App;

namespace SureBrowser.Views;

public partial class NewTabView : UserControl
{
    private readonly IBrowserShell _shell;
    private readonly DispatcherTimer _timer;
    private bool _switchingVolunteer;

    public NewTabView(IBrowserShell shell)
    {
        _shell = shell;
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += (_, _) => RefreshStatus();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        SearchBox.GotKeyboardFocus += (_, _) => SearchBox.SelectAll();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Favorites.Changed += OnFavoritesChanged;
        RebuildQuickLinks();
        RefreshStatus();
        _timer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Favorites.Changed -= OnFavoritesChanged;
        _timer.Stop();
    }

    private void OnFavoritesChanged()
    {
        Dispatcher.BeginInvoke(RebuildQuickLinks);
    }

    private void RefreshStatus()
    {
        var now = DateTime.Now;
        GreetingText.Text = now.Hour switch
        {
            < 12 => "Good morning",
            < 18 => "Good afternoon",
            _ => "Good evening",
        };
        DateText.Text = now.ToString("dddd, MMMM d");

        var services = _shell.Services;
        var stats = services.Node.GetStats();
        var enabled = services.Settings.VolunteerDnsEnabled;
        var running = enabled && stats.Running;

        VolunteerDot.Fill = (Brush)FindResource(running ? "SuccessBrush" : "TextTertiaryBrush");
        VolunteerState.Text = running ? "Active" : enabled ? "Starting…" : "Off";
        VolunteerState.Foreground = (Brush)FindResource(running ? "SuccessBrush" : "TextSecondaryBrush");
        VolunteerToggleButton.Content = enabled ? "Turn off" : "Turn on";
        if (running)
        {
            var peers = stats.PeerCount == 1 ? "1 peer" : $"{stats.PeerCount} peers";
            VolunteerStats.Text = $"Helping {peers} · {stats.DnsAnswersServed} DNS answers served · {stats.RelayedRequests} requests relayed";
        }
        else if (enabled)
        {
            VolunteerStats.Text = "Opening the volunteer DNS node…";
        }
        else
        {
            VolunteerStats.Text = "Not hosting. You opted out, so this PC does no volunteer DNS work.";
        }

        var (total, loaded, sleeping) = _shell.GetTabSummary();
        TabSummaryText.Text = $"{total} tab{(total == 1 ? "" : "s")} open · {sleeping} sleeping · {loaded} page{(loaded == 1 ? "" : "s")} in memory";
    }

    private void RebuildQuickLinks()
    {
        QuickLinksPanel.Children.Clear();
        var services = _shell.Services;
        var tiles = new List<(string Title, string Target, bool Internal, string? IconBase64, string Glyph)>();

        foreach (var fav in services.Favorites.Entries.Take(5))
            tiles.Add((string.IsNullOrWhiteSpace(fav.Title) ? UrlNavigator.FriendlyHost(fav.Url) : fav.Title, fav.Url, false, fav.FaviconBase64, "\uE774"));

        tiles.Add(("Site Hosting", "sure://hosting", true, null, "\uE774"));
        if (tiles.Count < 5) tiles.Add(("GitHub", "https://github.com", false, null, "\uE8E5"));
        if (tiles.Count < 5) tiles.Add(("Wikipedia", "https://www.wikipedia.org", false, null, "\uE774"));
        if (tiles.Count < 5) tiles.Add(("DuckDuckGo", "https://duckduckgo.com", false, null, "\uE721"));

        foreach (var tile in tiles.Take(6))
        {
            var button = new Button { Style = (Style)FindResource("QuickTile"), ToolTip = tile.Internal ? "Claim a free domain and host your site" : tile.Target };
            var panel = new StackPanel();
            var top = new Grid { Height = 32, HorizontalAlignment = HorizontalAlignment.Left, Width = 32 };
            top.Children.Add(new Border { Width = 32, Height = 32, CornerRadius = new CornerRadius(9), Background = (Brush)FindResource(tile.Internal ? "AccentSoftBrush" : "SurfaceAltBrush") });
            var image = TryDecodeImage(tile.IconBase64);
            if (image is not null)
                top.Children.Add(new Image { Source = image, Width = 18, Height = 18, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center });
            else
                top.Children.Add(new TextBlock { Text = tile.Glyph, FontFamily = (FontFamily)FindResource("IconFont"), FontSize = 14, Foreground = (Brush)FindResource(tile.Internal ? "AccentTextBrush" : "TextSecondaryBrush"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center });
            panel.Children.Add(top);
            panel.Children.Add(new TextBlock
            {
                Text = tile.Title,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = (Brush)FindResource("TextBrush"),
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 9, 0, 0),
            });
            button.Content = panel;
            var target = tile.Target;
            var isInternal = tile.Internal;
            button.Click += (_, _) =>
            {
                if (isInternal) _shell.OpenInternal(BrowserPage.Hosting);
                else _shell.NavigateActive(target);
            };
            QuickLinksPanel.Children.Add(button);
        }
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

    private void RunSearch()
    {
        var text = SearchBox.Text.Trim();
        if (text.Length == 0) return;
        _shell.NavigateActive(text);
    }

    private void SearchBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            RunSearch();
            e.Handled = true;
        }
    }

    private void SearchButton_Click(object sender, RoutedEventArgs e) => RunSearch();

    private async void VolunteerToggleButton_Click(object sender, RoutedEventArgs e)
    {
        if (_switchingVolunteer) return;
        _switchingVolunteer = true;
        VolunteerToggleButton.IsEnabled = false;
        try
        {
            var next = !_shell.Services.Settings.VolunteerDnsEnabled;
            await _shell.Services.SetVolunteerDnsAsync(next);
            RefreshStatus();
        }
        finally
        {
            _switchingVolunteer = false;
            VolunteerToggleButton.IsEnabled = true;
        }
    }

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Settings);

    private void OpenPerformance_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Performance);

    private void SleepTabs_Click(object sender, RoutedEventArgs e)
    {
        _shell.SleepInactiveTabsNow();
        RefreshStatus();
    }
}
