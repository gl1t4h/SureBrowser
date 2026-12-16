using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace SureBrowser.Views;

public partial class SettingsView : UserControl
{
    private readonly IBrowserShell _shell;
    private readonly DispatcherTimer _timer;
    private bool _loading;
    private bool _checkingUpdate;
    private bool _installingUpdate;

    public SettingsView(IBrowserShell shell)
    {
        _shell = shell;
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _timer.Tick += (_, _) => RefreshLiveState();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.UpdateStateChanged += OnUpdateStateChanged;
        LoadFromSettings();
        _timer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.UpdateStateChanged -= OnUpdateStateChanged;
        _timer.Stop();
    }

    private void OnUpdateStateChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(RefreshUpdateState); return; }
        RefreshUpdateState();
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void LoadFromSettings()
    {
        _loading = true;
        var s = _shell.Services.Settings;
        ThemeCombo.SelectedIndex = s.Theme switch { "Light" => 1, "Dark" => 2, _ => 0 };
        SearchCombo.SelectedIndex = s.SearchEngine switch { "Bing" => 1, "Google" => 2, "Brave" => 3, _ => 0 };
        HomepageBox.Text = s.Homepage;
        RestoreCheck.IsChecked = s.RestoreTabs;
        FavBarCheck.IsChecked = s.ShowFavoritesBar;
        MemoryCombo.SelectedIndex = s.MemorySaverMode switch { "Off" => 0, "Maximum" => 2, _ => 1 };
        VolunteerToggle.IsChecked = s.VolunteerDnsEnabled;
        AutoUpdateCheck.IsChecked = s.AutoCheckUpdates;
        _loading = false;
        RefreshLiveState();
    }

    private void RefreshLiveState()
    {
        RefreshNetworkState();
        RefreshMemoryState();
        RefreshUpdateState();
    }

    private void RefreshNetworkState()
    {
        var services = _shell.Services;
        var stats = services.Node.GetStats();
        var enabled = services.Settings.VolunteerDnsEnabled;
        var running = enabled && stats.Running;
        var peers = stats.PeerCount == 1 ? "1 connected peer" : $"{stats.PeerCount} connected peers";
        var reachable = stats.ReachablePeerCount == 1 ? "1 reachable peer" : $"{stats.ReachablePeerCount} reachable peers";
        string text;
        if (!enabled)
        {
            text = "Volunteer DNS is OFF. This PC is not answering lookups, relaying traffic, or publishing hosted sites. You opted out, and you can turn it back on whenever you like.";
        }
        else if (!running)
        {
            text = "Volunteer DNS is starting. Your node is opening its encrypted listener and looking for peers.";
        }
        else
        {
            var mapping = stats.PortMapped ? "on (UPnP)" : "off (direct connections or relays still work)";
            text =
                $"Status: ACTIVE · listening on encrypted port {stats.ListenPort} · router port mapping: {mapping}\n" +
                $"Peers: {peers} ({reachable}) — shown as counts only; no IP addresses are shown or logged.\n" +
                $"Served: {stats.DnsAnswersServed} DNS answers · {stats.RelayedRequests} requests relayed · {stats.SiteRequestsForwarded} site requests forwarded\n" +
                $"Relay traffic: {FormatBytes(stats.BytesRelayed)} · Local lookups: {stats.LocalQueries}";
        }
        VolunteerStatsText.Text = text;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:0.0} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.0} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):0.00} GB";
    }

    private void RefreshMemoryState()
    {
        var mode = _shell.Services.Settings.MemorySaverMode;
        var (total, loaded, sleeping) = _shell.GetTabSummary();
        var explain = mode switch
        {
            "Off" => "Inactive tabs stay in memory until you close them (hidden tabs still pause).",
            "Maximum" => "Inactive tabs sleep after 5 minutes and release their page memory.",
            _ => "Inactive tabs sleep after 30 minutes and release their page memory.",
        };
        MemorySummaryText.Text = $"Mode: {mode} · {total} tab{(total == 1 ? "" : "s")} open, {loaded} loaded, {sleeping} sleeping. {explain}";
    }

    private void RefreshUpdateState()
    {
        var services = _shell.Services;
        UpdateTitleText.Text = $"Sure Browser v{AppServices.AppVersion}";
        if (_installingUpdate)
        {
            UpdateCheckButton.IsEnabled = false;
            UpdateInstallButton.IsEnabled = false;
            UpdateInstallButton.Visibility = Visibility.Visible;
            UpdateInstallButton.Content = "Installing…";
            UpdateProgress.Visibility = Visibility.Visible;
            UpdateProgress.Value = services.UpdateProgressPercent;
            UpdateStatusText.Text = $"Downloading and checking the update… {services.UpdateProgressPercent}%";
            UpdateStatusText.Foreground = Res("AccentTextBrush");
            UpdateNotesBox.Visibility = Visibility.Collapsed;
            return;
        }

        UpdateInstallButton.Content = "Install update";
        UpdateCheckButton.IsEnabled = !_checkingUpdate;
        UpdateCheckButton.Content = _checkingUpdate ? "Checking…" : "Check for updates";
        UpdateProgress.Visibility = Visibility.Collapsed;
        var update = services.LastUpdate?.Update;
        var error = services.LastUpdateError;
        if (update is not null)
        {
            UpdateInstallButton.Visibility = Visibility.Visible;
            UpdateInstallButton.IsEnabled = !_checkingUpdate;
            UpdateStatusText.Text = $"Version {update.Tag} is available. You have v{AppServices.AppVersion}. Select Install update to download, verify, and install it. Sure Browser will close during installation.";
            UpdateStatusText.Foreground = Res("AccentTextBrush");
            var notes = (update.Notes ?? "").Trim();
            if (notes.Length > 1200) notes = notes[..1200] + "…";
            UpdateNotesText.Text = string.IsNullOrEmpty(notes) ? "No release notes were provided." : notes;
            UpdateNotesBox.Visibility = Visibility.Visible;
        }
        else
        {
            UpdateInstallButton.Visibility = Visibility.Collapsed;
            UpdateNotesBox.Visibility = Visibility.Collapsed;
            if (!string.IsNullOrEmpty(error))
            {
                UpdateStatusText.Text = error;
                UpdateStatusText.Foreground = Res("DangerBrush");
            }
            else if (services.Settings.LastUpdateCheckUtc > 0)
            {
                var local = DateTimeOffset.FromUnixTimeSeconds(services.Settings.LastUpdateCheckUtc).ToLocalTime();
                UpdateStatusText.Text = $"Sure Browser v{AppServices.AppVersion} is up to date. Last checked {local:MMM d, h:mm tt}.";
                UpdateStatusText.Foreground = Res("SuccessBrush");
            }
            else
            {
                UpdateStatusText.Text = "Not checked yet. Select Check for updates to ask GitHub for the latest release.";
                UpdateStatusText.Foreground = Res("TextSecondaryBrush");
            }
        }
    }

    public void ScrollToUpdates()
    {
        Dispatcher.BeginInvoke(new Action(() =>
        {
            UpdatesCard.BringIntoView();
            RootScroll.ScrollToVerticalOffset(RootScroll.VerticalOffset);
        }), DispatcherPriority.Loaded);
    }

    // ---------------------------------------------------------------
    // Setting handlers
    // ---------------------------------------------------------------

    private void ThemeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        var theme = ThemeCombo.SelectedIndex switch { 1 => "Light", 2 => "Dark", _ => "System" };
        _shell.Services.UpdateSettings(s => s.Theme = theme);
    }

    private void SearchCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        var engine = SearchCombo.SelectedIndex switch { 1 => "Bing", 2 => "Google", 3 => "Brave", _ => "DuckDuckGo" };
        _shell.Services.UpdateSettings(s => s.SearchEngine = engine);
    }

    private void ApplyHomepage()
    {
        if (_loading) return;
        var value = HomepageBox.Text.Trim();
        if (value.Length == 0) value = "sure://newtab";
        HomepageBox.Text = value;
        _shell.Services.UpdateSettings(s => s.Homepage = value);
    }

    private void HomepageBox_LostFocus(object sender, RoutedEventArgs e) => ApplyHomepage();

    private void HomepageBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            ApplyHomepage();
            Keyboard.ClearFocus();
            e.Handled = true;
        }
    }

    private void RestoreCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var value = RestoreCheck.IsChecked == true;
        _shell.Services.UpdateSettings(s => s.RestoreTabs = value);
    }

    private void FavBarCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var value = FavBarCheck.IsChecked == true;
        _shell.Services.UpdateSettings(s => s.ShowFavoritesBar = value);
    }

    private void AutoUpdateCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var value = AutoUpdateCheck.IsChecked == true;
        _shell.Services.UpdateSettings(s => s.AutoCheckUpdates = value);
    }

    private void MemoryCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        var mode = MemoryCombo.SelectedIndex switch { 0 => "Off", 2 => "Maximum", _ => "Balanced" };
        _shell.Services.UpdateSettings(s => s.MemorySaverMode = mode);
        RefreshMemoryState();
    }

    private void SleepInactiveButton_Click(object sender, RoutedEventArgs e)
    {
        _shell.SleepInactiveTabsNow();
        RefreshMemoryState();
    }

    private void OpenPerformance_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Performance);

    private async void VolunteerToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var want = VolunteerToggle.IsChecked == true;
        _loading = true;
        VolunteerToggle.IsEnabled = false;
        _loading = false;
        try
        {
            await _shell.Services.SetVolunteerDnsAsync(want);
        }
        finally
        {
            _loading = true;
            VolunteerToggle.IsChecked = _shell.Services.Settings.VolunteerDnsEnabled;
            _loading = false;
            VolunteerToggle.IsEnabled = true;
            RefreshNetworkState();
        }
    }

    private void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        _shell.Services.History.Clear();
        PrivacyStatusText.Text = "Browsing history cleared from this PC.";
    }

    private void ClearFavorites_Click(object sender, RoutedEventArgs e)
    {
        _shell.Services.Favorites.Clear();
        PrivacyStatusText.Text = "Favorites cleared from this PC.";
    }

    private void ClearDownloads_Click(object sender, RoutedEventArgs e)
    {
        _shell.Services.Downloads.Clear();
        PrivacyStatusText.Text = "Download list cleared. Downloaded files stay in your Downloads folder.";
    }

    private async void UpdateCheckButton_Click(object sender, RoutedEventArgs e)
    {
        if (_checkingUpdate || _installingUpdate) return;
        _checkingUpdate = true;
        UpdateStatusText.Text = "Asking GitHub for the latest release…";
        UpdateStatusText.Foreground = Res("TextSecondaryBrush");
        UpdateNotesBox.Visibility = Visibility.Collapsed;
        UpdateInstallButton.Visibility = Visibility.Collapsed;
        RefreshUpdateState();
        try
        {
            await _shell.Services.CheckForUpdatesAsync();
        }
        finally
        {
            _checkingUpdate = false;
            RefreshUpdateState();
        }
    }

    private async void UpdateInstallButton_Click(object sender, RoutedEventArgs e)
    {
        var update = _shell.Services.LastUpdate?.Update;
        if (update is null || _installingUpdate) return;
        _installingUpdate = true;
        RefreshUpdateState();
        try
        {
            await _shell.InstallUpdateAsync(update);
        }
        catch
        {
        }
        finally
        {
            _installingUpdate = false;
            RefreshUpdateState();
        }
    }

    private void OpenGitHub_Click(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo(AppServices.UpdateRepositoryUrl) { UseShellExecute = true }); } catch { }
    }

    private void OpenDataFolder_Click(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_shell.Services.DataDir}\"") { UseShellExecute = true }); } catch { }
    }
}
