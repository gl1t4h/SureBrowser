using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using SureBrowser.Core.App;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Hosting;
using SureBrowser.Core.Security;
using SureBrowser.Views;

namespace SureBrowser;

public partial class MainWindow : Window, IBrowserShell
{
    private const string BrowserShortcutScript = """
        (() => {
          if (window.__sureShortcutKeys) return;
          window.__sureShortcutKeys = true;
          window.addEventListener('keydown', (e) => {
            const k = (e.key || '').toLowerCase();
            let cmd = null;
            if (e.ctrlKey && !e.altKey && !e.metaKey) {
              if (k === 't' && e.shiftKey) cmd = 'reopenTab';
              else if (k === 't') cmd = 'newTab';
              else if (k === 'w') cmd = 'closeTab';
              else if (k === 'l') cmd = 'focusAddress';
              else if (k === 'r') cmd = 'reload';
              else if (k === 'd') cmd = 'favorite';
              else if (k === 'h') cmd = 'history';
              else if (k === 'j') cmd = 'downloads';
              else if (k === 'tab' && e.shiftKey) cmd = 'prevTab';
              else if (k === 'tab') cmd = 'nextTab';
              else if (k === '=' || k === '+') cmd = 'zoomIn';
              else if (k === '-') cmd = 'zoomOut';
              else if (k === '0') cmd = 'zoomReset';
            } else if (e.altKey && !e.ctrlKey && !e.metaKey) {
              if (k === 'arrowleft') cmd = 'back';
              else if (k === 'arrowright') cmd = 'forward';
            } else if (k === 'f5') {
              cmd = 'reload';
            }
            if (cmd && window.chrome && window.chrome.webview) {
              e.preventDefault();
              e.stopPropagation();
              window.chrome.webview.postMessage('sure:' + cmd);
            }
          }, true);
        })();
        """;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private readonly AppServices _services;
    private readonly List<BrowserTab> _tabs = new();
    private readonly Stack<SessionTabState> _closedTabs = new();
    private readonly Dictionary<string, Task<WebView2>> _webInitTasks = new();
    private readonly DispatcherTimer _sessionSaveTimer;
    private readonly DispatcherTimer _memoryTimer;
    private readonly DispatcherTimer _toastTimer;

    private BrowserTab? _activeTab;
    private CoreWebView2Environment? _env;
    private bool _envFailed;
    private string? _envError;
    private bool _omniboxFocused;
    private bool _sessionDirty;
    private bool _closingStarted;
    private bool _cleanupDone;
    private bool _installingUpdate;
    private bool _updateBarDismissed;
    private string? _lastSeenUpdateTag;
    private UserControl? _currentView;
    private AccountDialog? _accountDialog;

    public AppServices Services => _services;

    /// <summary>Error text of the active tab, if any. Used by the UI smoke test.</summary>
    public string? ActiveErrorText => _activeTab?.ErrorText;

    /// <summary>Address of the active tab. Used by the UI smoke test.</summary>
    public string ActiveUrl => _activeTab?.Url ?? "";

    public MainWindow(AppServices services)
    {
        _services = services;
        InitializeComponent();
        ThemeManager.Apply(_services.Settings.Theme);
        try { Icon = new BitmapImage(new Uri("pack://application:,,,/Assets/sure.ico")); } catch { }

        _services.SettingsChanged += OnSettingsChanged;
        _services.NetworkChanged += OnNetworkChanged;
        _services.UpdateStateChanged += OnUpdateStateChanged;
        _services.Favorites.Changed += OnFavoritesChanged;
        _services.Accounts.Changed += OnAccountsChanged;

        _sessionSaveTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _sessionSaveTimer.Tick += (_, _) => { if (_sessionDirty) SaveSessionNow(); };
        _memoryTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _memoryTimer.Tick += (_, _) => MemorySaverTick();
        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _toastTimer.Tick += (_, _) => { _toastTimer.Stop(); ToastPopup.IsOpen = false; };

        Loaded += MainWindow_Loaded;
        StateChanged += (_, _) => UpdateWindowStateVisuals();
        Closing += MainWindow_Closing;
        PreviewKeyDown += MainWindow_PreviewKeyDown;

        MenuVersionText.Text = $"Private session · v{AppServices.AppVersion}";
        UpdateAccountBadge();
    }

    private void OnAccountsChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(OnAccountsChanged); return; }
        UpdateAccountBadge();
    }

    private void UpdateAccountBadge()
    {
        var signedIn = _services.Accounts.IsSignedIn;
        MenuAccountBadgeText.Text = signedIn ? "SIGNED IN" : "GUEST";
        MenuAccountBadgeBorder.Background = (Brush)FindResource(signedIn ? "AccentSoftBrush" : "SurfaceAltBrush");
        MenuAccountBadgeText.Foreground = (Brush)FindResource(signedIn ? "AccentTextBrush" : "TextSecondaryBrush");
    }

    // -----------------------------------------------------------------
    // Startup and shutdown
    // -----------------------------------------------------------------

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        Loaded -= MainWindow_Loaded;
        ApplyWindowTheme();
        ApplyFavoritesBarVisibility();
        UpdateWindowStateVisuals();

        await InitializeWebViewEnvironmentAsync();
        await RestoreSessionOrStartAsync();

        RefreshFavoritesBar();
        RefreshTabStrip();
        _sessionSaveTimer.Start();
        _memoryTimer.Start();
        _ = BackgroundStartupAsync();
        if (_services.Accounts.NeedsFirstRunPrompt)
            _ = Dispatcher.BeginInvoke(new Action(ShowFirstRunAccountPrompt), DispatcherPriority.ApplicationIdle);
    }

    private void ShowFirstRunAccountPrompt()
    {
        if (!_services.Accounts.NeedsFirstRunPrompt) return;
        if (_accountDialog is { IsLoaded: true })
        {
            _accountDialog.Activate();
            return;
        }
        _accountDialog = new AccountDialog(this) { Owner = this };
        _accountDialog.Closed += (_, _) => _accountDialog = null;
        _accountDialog.Show();
    }

    private async Task BackgroundStartupAsync()
    {
        await _services.StartVolunteerDnsAsync();
        await Task.Delay(TimeSpan.FromSeconds(4));
        if (!_services.Settings.AutoCheckUpdates) return;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var last = _services.Settings.LastUpdateCheckUtc;
        if (last > 0 && now - last < 6 * 3600) return;
        await _services.CheckForUpdatesAsync();
    }

    private async Task RestoreSessionOrStartAsync()
    {
        var path = Path.Combine(_services.DataDir, "session.dat");
        if (_services.Settings.RestoreTabs)
        {
            var saved = SecureStore.Load<SessionState>(path);
            if (saved?.Tabs.Count > 0)
            {
                var restored = new List<BrowserTab>();
                foreach (var state in saved.Tabs)
                {
                    var page = state.Page;
                    if (page == BrowserPage.None && state.Url.StartsWith("sure://", StringComparison.OrdinalIgnoreCase))
                        page = UrlNavigator.ParseInternal(state.Url);
                    if (page != BrowserPage.None)
                    {
                        restored.Add(new BrowserTab
                        {
                            Page = page,
                            Url = UrlNavigator.InternalUrl(page),
                            Title = UrlNavigator.InternalTitle(page),
                            NeedsLoad = false,
                        });
                    }
                    else if (UrlNavigator.IsWebUrl(state.Url))
                    {
                        restored.Add(new BrowserTab
                        {
                            Url = state.Url,
                            Title = string.IsNullOrWhiteSpace(state.Title) ? UrlNavigator.FriendlyHost(state.Url) : state.Title,
                            IsSleeping = true,
                            NeedsLoad = true,
                        });
                    }
                }

                if (restored.Count > 0)
                {
                    _tabs.AddRange(restored);
                    var index = Math.Clamp(saved.ActiveIndex, 0, _tabs.Count - 1);
                    var active = _tabs[index];
                    if (!active.IsInternal) active.IsSleeping = false;
                    RefreshTabStrip();
                    await ActivateTabAsync(active);
                    RefreshFavoritesBar();
                    return;
                }
            }
        }
        OpenNewTab();
    }

    private void MainWindow_Closing(object? sender, CancelEventArgs e)
    {
        if (_cleanupDone) return;
        e.Cancel = true;
        if (_closingStarted) return;
        _closingStarted = true;
        _ = FinishClosingAsync();
    }

    private async Task FinishClosingAsync()
    {
        try
        {
            await ShutdownAsync();
        }
        catch
        {
        }
        _cleanupDone = true;
        Close();
    }

    private async Task ShutdownAsync()
    {
        _sessionSaveTimer.Stop();
        _memoryTimer.Stop();
        _toastTimer.Stop();
        MenuPopup.IsOpen = false;
        ToastPopup.IsOpen = false;
        SaveSessionNow();
        foreach (var tab in _tabs.ToList()) DisposeTabWeb(tab);
        _tabs.Clear();
        InternalHost.Content = null;
        _currentView = null;
        _env = null;
        try { await _services.DisposeAsync(); } catch { }
        try
        {
            if (Directory.Exists(_services.WebViewDataDir)) Directory.Delete(_services.WebViewDataDir, recursive: true);
        }
        catch
        {
        }
    }

    // -----------------------------------------------------------------
    // WebView2 environment and per-tab views
    // -----------------------------------------------------------------

    private async Task InitializeWebViewEnvironmentAsync()
    {
        if (_env is not null || _envFailed) return;
        try
        {
            var args =
                $"--proxy-server=http://127.0.0.1:{_services.Proxy.Port}" +
                " --proxy-bypass-list=\"<-loopback>\" --disable-quic --dns-prefetch-disable" +
                " --force-webrtc-ip-handling-policy=disable_non_proxied_udp" +
                " --host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE 127.0.0.1\"" +
                " --process-per-site --renderer-process-limit=4 --js-flags=\"--max-old-space-size=384\"" +
                " --disk-cache-size=67108864 --media-cache-size=16777216" +
                " --disable-background-networking --disable-component-update --disable-domain-reliability --disable-sync --disable-breakpad --no-first-run" +
                " --disable-features=msEdgeTranslate,msEdgeSidebarV2,msEdgeCollections,msEdgeShoppingAssistant,msSmartScreenProtection,msEdgeHistoryClusters,msEdgeIdentityFRE,msEdgeAutofill,msEdgeFollow,msEdgeWorkspaces";
            var options = new CoreWebView2EnvironmentOptions(args, "en-US");
            _env = await CoreWebView2Environment.CreateAsync(null, _services.WebViewDataDir, options);
        }
        catch (Exception ex)
        {
            _envFailed = true;
            _envError = ex.Message;
        }
    }

    private Task<WebView2> EnsureWebViewAsync(BrowserTab tab)
    {
        if (tab.Web is { CoreWebView2: not null } existing) return Task.FromResult(existing);
        lock (_webInitTasks)
        {
            if (_webInitTasks.TryGetValue(tab.Id, out var running)) return running;
            var task = CreateWebViewAsync(tab);
            _webInitTasks[tab.Id] = task;
            _ = task.ContinueWith(t =>
            {
                if (!t.IsFaulted && !t.IsCanceled) return;
                lock (_webInitTasks)
                {
                    if (_webInitTasks.TryGetValue(tab.Id, out var current) && ReferenceEquals(current, task))
                        _webInitTasks.Remove(tab.Id);
                }
            }, TaskScheduler.Default);
            return task;
        }
    }

    private async Task<WebView2> CreateWebViewAsync(BrowserTab tab)
    {
        if (_env is null) await InitializeWebViewEnvironmentAsync();
        if (_env is null) throw new InvalidOperationException(_envError ?? "The page engine could not start. Install the Microsoft Edge WebView2 Runtime and try again.");
        if (tab.Web is { CoreWebView2: not null } already) return already;

        var web = new WebView2
        {
            Visibility = Visibility.Collapsed,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
        };
        web.DefaultBackgroundColor = ThemeManager.IsDark
            ? System.Drawing.Color.FromArgb(255, 30, 34, 39)
            : System.Drawing.Color.FromArgb(255, 255, 255, 255);
        WebHost.Children.Add(web);
        try
        {
            var options = _env.CreateCoreWebView2ControllerOptions();
            options.IsInPrivateModeEnabled = true;
            options.ProfileName = "sure-private";
            await web.EnsureCoreWebView2Async(_env, options);
            if (!_tabs.Contains(tab))
            {
                WebHost.Children.Remove(web);
                web.Dispose();
                throw new OperationCanceledException();
            }
            var core = web.CoreWebView2;
            try
            {
                core.Profile.PreferredColorScheme = ThemeManager.IsDark
                    ? CoreWebView2PreferredColorScheme.Dark
                    : CoreWebView2PreferredColorScheme.Light;
            }
            catch
            {
            }
            ConfigureWebView(core, tab, web);
            _ = core.AddScriptToExecuteOnDocumentCreatedAsync(BrowserShortcutScript);
            tab.Web = web;
            return web;
        }
        catch
        {
            try { WebHost.Children.Remove(web); } catch { }
            try { web.Dispose(); } catch { }
            throw;
        }
    }

    private void ConfigureWebView(CoreWebView2 core, BrowserTab tab, WebView2 web)
    {
        var s = core.Settings;
        s.AreDevToolsEnabled = false;
        s.AreDefaultContextMenusEnabled = true;
        s.IsStatusBarEnabled = false;
        s.AreBrowserAcceleratorKeysEnabled = true;
        s.IsBuiltInErrorPageEnabled = false;
        s.IsWebMessageEnabled = true;
        s.IsPasswordAutosaveEnabled = false;
        s.IsGeneralAutofillEnabled = false;
        s.IsSwipeNavigationEnabled = false;
        s.IsZoomControlEnabled = false;
        s.AreHostObjectsAllowed = false;

        core.NavigationStarting += (_, e) => OnNavigationStarting(tab, core, e);
        core.SourceChanged += (_, _) => OnSourceChanged(tab, core);
        core.DocumentTitleChanged += (_, _) => OnDocumentTitleChanged(tab, core);
        core.FaviconChanged += (_, _) => _ = LoadFaviconAsync(tab, core);
        core.NavigationCompleted += (_, e) => OnNavigationCompleted(tab, core, e);
        core.HistoryChanged += (_, _) =>
        {
            tab.CanGoBack = core.CanGoBack;
            tab.CanGoForward = core.CanGoForward;
            if (_activeTab == tab) UpdateNavButtons();
        };
        core.NewWindowRequested += (_, e) => OnNewWindowRequested(e);
        core.DownloadStarting += (_, e) => StartDownload(core, tab, e);
        core.PermissionRequested += (_, e) =>
        {
            e.State = e.PermissionKind == CoreWebView2PermissionKind.Autoplay
                ? CoreWebView2PermissionState.Allow
                : CoreWebView2PermissionState.Deny;
        };
        core.WebMessageReceived += (_, e) => OnWebMessageReceived(e);
        core.ProcessFailed += (_, e) => OnProcessFailed(tab, core, e);
    }

    private void OnNavigationStarting(BrowserTab tab, CoreWebView2 core, CoreWebView2NavigationStartingEventArgs e)
    {
        var uri = e.Uri ?? "";
        if (IsNotFoundError(tab))
        {
            // The not-found message owns this tab. Ignore late navigations from the old page.
            e.Cancel = true;
            return;
        }
        if (uri.StartsWith("sure://", StringComparison.OrdinalIgnoreCase))
        {
            e.Cancel = true;
            var page = UrlNavigator.ParseInternal(uri);
            if (page != BrowserPage.None) Dispatcher.BeginInvoke(() => OpenInternal(page));
            return;
        }
        if (uri.Equals("about:blank", StringComparison.OrdinalIgnoreCase)) return;
        if (!uri.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !uri.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            // Sure Browser does not open other schemes or external apps.
            e.Cancel = true;
            return;
        }
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var navUri) || !string.IsNullOrEmpty(navUri.UserInfo))
        {
            e.Cancel = true;
            Dispatcher.BeginInvoke(() => ShowUrlNotFound(uri, tab));
            return;
        }
        if (navUri.Scheme == Uri.UriSchemeHttps)
        {
            e.Cancel = true;
            if (Domains.TryParseHost(navUri.Host, out _))
            {
                // Sure sites are http inside the overlay. The proxy then checks the Sure registry only.
                var http = "http://" + uri[8..];
                Dispatcher.BeginInvoke(() => { try { core.Navigate(http); } catch { } });
            }
            else
            {
                Dispatcher.BeginInvoke(() => ShowUrlNotFound(uri, tab));
            }
            return;
        }
        if (!Domains.TryParseHost(navUri.Host, out _))
        {
            e.Cancel = true;
            Dispatcher.BeginInvoke(() => ShowUrlNotFound(uri, tab));
            return;
        }

        tab.Url = uri;
        tab.IsLoading = true;
        tab.HasError = false;
        tab.CanGoBack = core.CanGoBack;
        tab.CanGoForward = core.CanGoForward;
        if (_activeTab == tab)
        {
            if (!_omniboxFocused) Omnibox.Text = uri;
            ErrorOverlay.Visibility = Visibility.Collapsed;
            SetWebVisible(tab, true);
            UpdateChromeForActiveTab();
        }
        RefreshTabStrip();
        MarkSessionDirty();
    }

    private void OnSourceChanged(BrowserTab tab, CoreWebView2 core)
    {
        if (IsNotFoundError(tab)) return;
        string source;
        try { source = core.Source ?? ""; } catch { return; }
        if (!UrlNavigator.IsWebUrl(source)) return;
        tab.Url = source;
        if (_activeTab == tab)
        {
            if (!_omniboxFocused) Omnibox.Text = source;
            UpdateSecurityIndicator();
        }
        MarkSessionDirty();
    }

    private void OnDocumentTitleChanged(BrowserTab tab, CoreWebView2 core)
    {
        if (IsNotFoundError(tab)) return;
        string title;
        try { title = core.DocumentTitle ?? ""; } catch { return; }
        if (string.IsNullOrWhiteSpace(title)) title = UrlNavigator.FriendlyHost(tab.Url);
        if (title.Length > 100) title = title[..100];
        tab.Title = title;
        RefreshTabStrip();
        if (_activeTab == tab) Title = tab.Title + " — Sure Browser";
        if (UrlNavigator.IsWebUrl(tab.Url))
        {
            _services.History.UpdateTitleAndFavicon(tab.Url, tab.Title, null);
            _services.Favorites.UpdateMeta(tab.Url, tab.Title, null);
        }
        MarkSessionDirty();
    }

    private async Task LoadFaviconAsync(BrowserTab tab, CoreWebView2 core)
    {
        try
        {
            var urlAtRequest = core.Source;
            await using var stream = await core.GetFaviconAsync(CoreWebView2FaviconImageFormat.Png);
            if (stream is null) return;
            using var ms = new MemoryStream();
            await stream.CopyToAsync(ms);
            var bytes = ms.ToArray();
            if (bytes.Length == 0 || bytes.Length > 300_000) return;
            var image = DecodeImage(bytes);
            _ = Dispatcher.BeginInvoke(() =>
            {
                string currentSource;
                try { currentSource = core.Source; } catch { return; }
                if (!string.Equals(currentSource, urlAtRequest, StringComparison.Ordinal)) return;
                tab.FaviconBase64 = Convert.ToBase64String(bytes);
                tab.FaviconImage = image;
                RefreshTabStrip();
                RefreshFavoritesBar();
                if (_activeTab == tab) UpdateFavoriteButton();
                if (UrlNavigator.IsWebUrl(tab.Url))
                {
                    _services.History.UpdateTitleAndFavicon(tab.Url, tab.Title, tab.FaviconBase64);
                    _services.Favorites.UpdateMeta(tab.Url, tab.Title, tab.FaviconBase64);
                }
            });
        }
        catch
        {
        }
    }

    private static BitmapImage? DecodeImage(byte[] bytes)
    {
        try
        {
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = new MemoryStream(bytes);
            bmp.DecodePixelWidth = 32;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    private void OnNavigationCompleted(BrowserTab tab, CoreWebView2 core, CoreWebView2NavigationCompletedEventArgs e)
    {
        if (!ReferenceEquals(tab.Web?.CoreWebView2, core)) return;
        if (IsNotFoundError(tab)) return;
        tab.IsLoading = false;
        tab.CanGoBack = core.CanGoBack;
        tab.CanGoForward = core.CanGoForward;
        if (!e.IsSuccess)
        {
            if (e.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled)
            {
                RefreshTabStrip();
                if (_activeTab == tab) UpdateChromeForActiveTab();
                return;
            }
            ShowError(tab, DescribeError(e.WebErrorStatus));
            return;
        }
        tab.HasError = false;
        tab.ErrorText = null;
        if (UrlNavigator.IsWebUrl(tab.Url))
        {
            _services.History.Add(tab.Url, tab.Title, tab.FaviconBase64);
        }
        if (_activeTab == tab)
        {
            ErrorOverlay.Visibility = Visibility.Collapsed;
            SetWebVisible(tab, true);
            UpdateChromeForActiveTab();
        }
        RefreshTabStrip();
        MarkSessionDirty();
    }

    private static string DescribeError(CoreWebView2WebErrorStatus status) => status switch
    {
        CoreWebView2WebErrorStatus.HostNameNotResolved => "Sure Browser could not find that address. Check the spelling and try again.",
        CoreWebView2WebErrorStatus.CannotConnect => "The site refused the connection.",
        CoreWebView2WebErrorStatus.ServerUnreachable => "The server could not be reached.",
        CoreWebView2WebErrorStatus.Timeout => "The site took too long to answer.",
        CoreWebView2WebErrorStatus.ConnectionAborted or CoreWebView2WebErrorStatus.ConnectionReset or CoreWebView2WebErrorStatus.Disconnected => "The connection was interrupted.",
        CoreWebView2WebErrorStatus.CertificateCommonNameIsIncorrect or CoreWebView2WebErrorStatus.CertificateExpired or CoreWebView2WebErrorStatus.CertificateIsInvalid or CoreWebView2WebErrorStatus.CertificateRevoked => "There is a problem with this site's security certificate.",
        CoreWebView2WebErrorStatus.ErrorHttpInvalidServerResponse => "The site sent an invalid answer.",
        _ => "Something went wrong while loading this page.",
    };

    private void OnNewWindowRequested(CoreWebView2NewWindowRequestedEventArgs e)
    {
        e.Handled = true;
        var uri = e.Uri ?? "";
        if (string.IsNullOrWhiteSpace(uri) || uri.Equals("about:blank", StringComparison.OrdinalIgnoreCase)) return;
        if (uri.StartsWith("sure://", StringComparison.OrdinalIgnoreCase))
        {
            var page = UrlNavigator.ParseInternal(uri);
            if (page != BrowserPage.None) Dispatcher.BeginInvoke(() => OpenInternal(page));
            return;
        }
        if (UrlNavigator.IsWebUrl(uri)) Dispatcher.BeginInvoke(() => OpenNewTab(uri));
    }

    private void OnWebMessageReceived(CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            var message = e.TryGetWebMessageAsString();
            if (message is not null && message.StartsWith("sure:", StringComparison.Ordinal))
                Dispatcher.BeginInvoke(() => HandleBrowserCommand(message[5..]));
        }
        catch
        {
        }
    }

    private void OnProcessFailed(BrowserTab tab, CoreWebView2 core, CoreWebView2ProcessFailedEventArgs e)
    {
        if (!ReferenceEquals(tab.Web?.CoreWebView2, core)) return;
        Dispatcher.BeginInvoke(() =>
        {
            DisposeTabWeb(tab);
            ShowError(tab, "This page stopped unexpectedly. It may have used too much memory. Select Try again to reload it.");
        });
    }

    private void OnDownloadStarting(CoreWebView2DownloadStartingEventArgs e) => StartDownload(null, null, e);

    private void StartDownload(CoreWebView2? core, BrowserTab? tab, CoreWebView2DownloadStartingEventArgs e)
    {
        try
        {
            var operation = e.DownloadOperation;
            var suggested = string.IsNullOrWhiteSpace(e.ResultFilePath) ? "download" : Path.GetFileName(e.ResultFilePath);
            var safe = string.Join("_", suggested.Split(Path.GetInvalidFileNameChars())).Trim();
            if (string.IsNullOrWhiteSpace(safe)) safe = "download";
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            Directory.CreateDirectory(directory);
            var path = UniqueFilePath(directory, safe);
            e.ResultFilePath = path;
            e.Handled = true;

            var id = Guid.NewGuid().ToString("N");
            _services.Downloads.Add(new DownloadRecord
            {
                Id = id,
                FileName = Path.GetFileName(path),
                FilePath = path,
                State = "Downloading",
                TotalBytes = SafeSize(operation.TotalBytesToReceive),
            });

            operation.BytesReceivedChanged += (_, _) =>
            {
                try
                {
                    _services.Downloads.Update(id, r =>
                    {
                        r.ReceivedBytes = SafeSize(operation.BytesReceived);
                        r.TotalBytes = SafeSize(operation.TotalBytesToReceive);
                    });
                }
                catch
                {
                }
            };
            operation.StateChanged += (_, _) =>
            {
                try
                {
                    if (operation.State == CoreWebView2DownloadState.Completed)
                    {
                        _services.Downloads.Update(id, r =>
                        {
                            r.State = "Completed";
                            r.ReceivedBytes = SafeSize(operation.BytesReceived);
                            r.TotalBytes = SafeSize(operation.TotalBytesToReceive);
                            r.FilePath = path;
                        });
                        Dispatcher.BeginInvoke(() => ShowToast("Download complete", Path.GetFileName(path)));
                    }
                    else if (operation.State == CoreWebView2DownloadState.Interrupted)
                    {
                        _services.Downloads.Update(id, r =>
                        {
                            r.State = "Failed";
                            r.Error = "The download was interrupted.";
                        });
                        Dispatcher.BeginInvoke(() => ShowToast("Download failed", Path.GetFileName(path)));
                    }
                }
                catch
                {
                }
            };
            ShowToast("Download started", Path.GetFileName(path));
        }
        catch
        {
        }
    }

    private static long SafeSize(ulong? value) => value.HasValue ? (long)Math.Min(value.Value, (ulong)long.MaxValue) : 0;
    private static long SafeSize(long value) => value < 0 ? 0 : value;

    private static string UniqueFilePath(string directory, string fileName)
    {
        var stem = Path.GetFileNameWithoutExtension(fileName);
        var ext = Path.GetExtension(fileName);
        var candidate = Path.Combine(directory, fileName);
        var index = 1;
        while (File.Exists(candidate)) candidate = Path.Combine(directory, $"{stem} ({index++}){ext}");
        return candidate;
    }

    private void OnWebMessageCommand(string command) => HandleBrowserCommand(command);

    private void HandleBrowserCommand(string command)
    {
        switch (command)
        {
            case "newTab": OpenNewTab(); break;
            case "closeTab": if (_activeTab is not null) _ = CloseTabAsync(_activeTab, addToClosed: true); break;
            case "reopenTab": ReopenClosedTab(); break;
            case "focusAddress": FocusOmnibox(); break;
            case "reload": ReloadActive(); break;
            case "favorite": ToggleFavoriteForActiveTab(); break;
            case "history": OpenInternal(BrowserPage.History); break;
            case "downloads": OpenInternal(BrowserPage.Downloads); break;
            case "nextTab": CycleTabs(1); break;
            case "prevTab": CycleTabs(-1); break;
            case "zoomIn": ZoomActive(0.1); break;
            case "zoomOut": ZoomActive(-0.1); break;
            case "zoomReset": ZoomActive(0, reset: true); break;
            case "back": GoBack(); break;
            case "forward": GoForward(); break;
        }
    }

    // -----------------------------------------------------------------
    // Tab lifecycle
    // -----------------------------------------------------------------

    private async Task ActivateTabAsync(BrowserTab tab)
    {
        if (!_tabs.Contains(tab)) return;
        var previous = _activeTab;
        if (previous is not null && previous != tab)
        {
            previous.LastActiveUtc = DateTime.UtcNow;
            if (!previous.IsInternal)
            {
                SetWebVisible(previous, false);
                SuspendWebView(previous);
            }
        }
        _activeTab = tab;
        tab.LastActiveUtc = DateTime.UtcNow;
        if (MenuPopup.IsOpen) MenuPopup.IsOpen = false;

        if (tab.IsInternal)
        {
            foreach (var t in _tabs) SetWebVisible(t, false);
            ErrorOverlay.Visibility = Visibility.Collapsed;
            InternalHost.Visibility = Visibility.Visible;
            ShowInternalView(tab);
            RefreshTabStrip();
            UpdateChromeForActiveTab();
            return;
        }

        InternalHost.Visibility = Visibility.Collapsed;
        InternalHost.Content = null;
        _currentView = null;
        ErrorOverlay.Visibility = Visibility.Collapsed;
        RefreshTabStrip();
        UpdateChromeForActiveTab();

        if (tab.HasError)
        {
            ShowErrorOverlayOnly(tab);
            return;
        }

        try
        {
            var web = await EnsureWebViewAsync(tab);
            if (_activeTab != tab || !_tabs.Contains(tab))
            {
                SetWebVisible(tab, false);
                return;
            }
            if (tab.HasError)
            {
                ShowErrorOverlayOnly(tab);
                return;
            }
            tab.IsSleeping = false;
            foreach (var other in _tabs)
                if (other != tab) SetWebVisible(other, false);
            SetWebVisible(tab, true);
            web.ZoomFactor = tab.ZoomFactor;
            try { web.CoreWebView2.Resume(); } catch { }
            if (tab.NeedsLoad && UrlNavigator.IsWebUrl(tab.Url))
            {
                tab.NeedsLoad = false;
                tab.IsLoading = true;
                RefreshTabStrip();
                UpdateChromeForActiveTab();
                web.CoreWebView2.Navigate(tab.Url);
            }
            web.Focus();
            RefreshTabStrip();
            UpdateChromeForActiveTab();
        }
        catch (Exception ex)
        {
            ShowError(tab, "Sure Browser could not open this page. " + ex.Message);
        }
    }

    private async Task NavigateWebTabAsync(BrowserTab tab, string url)
    {
        try
        {
            tab.Url = url;
            tab.IsLoading = true;
            tab.HasError = false;
            tab.ErrorText = null;
            if (_activeTab == tab)
            {
                InternalHost.Visibility = Visibility.Collapsed;
                InternalHost.Content = null;
                _currentView = null;
                ErrorOverlay.Visibility = Visibility.Collapsed;
                RefreshTabStrip();
                UpdateChromeForActiveTab();
            }
            var web = await EnsureWebViewAsync(tab);
            if (_activeTab != tab || !_tabs.Contains(tab) || !ReferenceEquals(tab.Web, web)) return;
            tab.NeedsLoad = false;
            tab.IsSleeping = false;
            ErrorOverlay.Visibility = Visibility.Collapsed;
            SetWebVisible(tab, true);
            web.ZoomFactor = tab.ZoomFactor;
            try { web.CoreWebView2.Resume(); } catch { }
            web.CoreWebView2.Navigate(url);
            web.Focus();
            RefreshTabStrip();
            UpdateChromeForActiveTab();
        }
        catch (Exception ex)
        {
            ShowError(tab, "Sure Browser could not open this page. " + ex.Message);
        }
    }

    private async Task CloseTabAsync(BrowserTab tab, bool addToClosed)
    {
        var index = _tabs.IndexOf(tab);
        if (index < 0) return;
        if (addToClosed && !_closingStarted)
        {
            if (tab.IsInternal)
            {
                _closedTabs.Push(new SessionTabState { Page = tab.Page, Url = tab.Url, Title = tab.Title });
                while (_closedTabs.Count > 12) _closedTabs.TrimExcess();
            }
            else if (UrlNavigator.IsWebUrl(tab.Url))
            {
                _closedTabs.Push(new SessionTabState { Page = BrowserPage.None, Url = tab.Url, Title = tab.Title });
            }
        }
        _tabs.RemoveAt(index);
        var wasActive = ReferenceEquals(_activeTab, tab);
        DisposeTabWeb(tab);
        if (wasActive)
        {
            _activeTab = null;
            if (_tabs.Count == 0)
            {
                OpenNewTab();
            }
            else
            {
                var next = _tabs[Math.Min(index, _tabs.Count - 1)];
                await ActivateTabAsync(next);
            }
        }
        RefreshTabStrip();
        MarkSessionDirty();
    }

    private void ReopenClosedTab()
    {
        while (_closedTabs.Count > 0)
        {
            var state = _closedTabs.Pop();
            if (state.Page != BrowserPage.None)
            {
                OpenNewTab(UrlNavigator.InternalUrl(state.Page));
                return;
            }
            if (UrlNavigator.IsWebUrl(state.Url))
            {
                OpenNewTab(state.Url);
                return;
            }
        }
        ShowToast("Nothing to reopen", "Closed tabs will appear here.");
    }

    private void CycleTabs(int delta)
    {
        if (_tabs.Count < 2 || _activeTab is null) return;
        var index = _tabs.IndexOf(_activeTab);
        if (index < 0) return;
        var next = (index + delta + _tabs.Count) % _tabs.Count;
        _ = ActivateTabAsync(_tabs[next]);
    }

    private void DisposeTabWeb(BrowserTab tab)
    {
        lock (_webInitTasks) _webInitTasks.Remove(tab.Id);
        if (tab.Web is not null)
        {
            try { WebHost.Children.Remove(tab.Web); } catch { }
            try { tab.Web.Dispose(); } catch { }
            tab.Web = null;
        }
        tab.NeedsLoad = true;
    }

    private void SetWebVisible(BrowserTab tab, bool visible)
    {
        if (tab.Web is not null)
            tab.Web.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SuspendWebView(BrowserTab tab)
    {
        var web = tab.Web;
        var core = web?.CoreWebView2;
        if (web is null || core is null) return;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            try
            {
                if (!ReferenceEquals(tab.Web, web) || ReferenceEquals(tab, _activeTab)) return;
                if (web.Visibility != Visibility.Collapsed) return;
                _ = core.TrySuspendAsync();
            }
            catch
            {
            }
        }));
    }

    private void SleepTab(BrowserTab tab)
    {
        if (tab.IsInternal || tab.Web is null || ReferenceEquals(tab, _activeTab)) return;
        tab.IsSleeping = true;
        tab.IsLoading = false;
        tab.NeedsLoad = true;
        DisposeTabWeb(tab);
        RefreshTabStrip();
    }

    private void MemorySaverTick()
    {
        var mode = _services.Settings.MemorySaverMode;
        if (mode.Equals("Off", StringComparison.OrdinalIgnoreCase)) return;
        var threshold = TimeSpan.FromMinutes(mode.Equals("Maximum", StringComparison.OrdinalIgnoreCase) ? 5 : 30);
        var now = DateTime.UtcNow;
        foreach (var tab in _tabs.ToList())
        {
            if (tab.IsInternal || ReferenceEquals(tab, _activeTab) || tab.Web is null) continue;
            if (now - tab.LastActiveUtc >= threshold) SleepTab(tab);
        }
    }

    public (int Total, int WebLoaded, int Sleeping) GetTabSummary()
    {
        var total = _tabs.Count;
        var loaded = _tabs.Count(t => !t.IsInternal && t.Web?.CoreWebView2 is not null);
        var sleeping = _tabs.Count(t => !t.IsInternal && (t.IsSleeping || t.Web is null));
        return (total, loaded, sleeping);
    }

    public void SleepInactiveTabsNow()
    {
        foreach (var tab in _tabs.ToList())
        {
            if (tab.IsInternal || ReferenceEquals(tab, _activeTab)) continue;
            if (tab.Web is not null) SleepTab(tab);
            else if (!tab.IsSleeping)
            {
                tab.IsSleeping = true;
                RefreshTabStrip();
            }
        }
    }

    // -----------------------------------------------------------------
    // Tab strip and favorites bar rendering
    // -----------------------------------------------------------------

    private void RefreshTabStrip()
    {
        TabStripPanel.Children.Clear();
        foreach (var tab in _tabs) TabStripPanel.Children.Add(CreateTabElement(tab));
        var add = new Button
        {
            Style = (Style)FindResource("IconButton"),
            Width = 30,
            Height = 30,
            Content = "\uE710",
            Margin = new Thickness(3, 0, 6, 4),
            VerticalAlignment = VerticalAlignment.Bottom,
            ToolTip = "New tab (Ctrl+T)",
        };
        add.Click += (_, _) => OpenNewTab();
        TabStripPanel.Children.Add(add);
    }

    private Border CreateTabElement(BrowserTab tab)
    {
        var active = ReferenceEquals(tab, _activeTab);
        var border = new Border
        {
            Height = 36,
            MinWidth = 136,
            MaxWidth = 236,
            CornerRadius = new CornerRadius(10, 10, 0, 0),
            Padding = new Thickness(11, 0, 5, 0),
            Margin = new Thickness(0, 0, 2, 0),
            VerticalAlignment = VerticalAlignment.Bottom,
            Cursor = Cursors.Hand,
            ToolTip = tab.IsSleeping ? tab.Title + " (sleeping tab)" : tab.Title,
            Background = active ? (Brush)FindResource("TabActiveBrush") : Brushes.Transparent,
        };
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(20) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });

        if (!tab.IsSleeping && tab.FaviconImage is not null && !tab.IsInternal)
        {
            var image = new Image
            {
                Source = tab.FaviconImage,
                Width = 16,
                Height = 16,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left,
            };
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
            Grid.SetColumn(image, 0);
            grid.Children.Add(image);
        }
        else
        {
            var glyph = new TextBlock
            {
                Text = TabGlyph(tab),
                FontFamily = (FontFamily)FindResource("IconFont"),
                FontSize = 13,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left,
                Foreground = IsSureTab(tab) ? (Brush)FindResource("AccentTextBrush") : (Brush)FindResource("TextSecondaryBrush"),
            };
            Grid.SetColumn(glyph, 0);
            grid.Children.Add(glyph);
        }

        var title = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(tab.Title) ? "New tab" : tab.Title,
            FontSize = 12.5,
            FontFamily = (FontFamily)FindResource("UiFont"),
            Foreground = (Brush)FindResource("TextBrush"),
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(5, 0, 4, 0),
            Opacity = tab.IsSleeping ? 0.62 : 1.0,
        };
        Grid.SetColumn(title, 1);
        grid.Children.Add(title);

        var close = new Button
        {
            Style = (Style)FindResource("TabCloseButtonStyle"),
            Content = "\uE8BB",
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Right,
            ToolTip = "Close tab",
        };
        close.Click += (_, e) =>
        {
            e.Handled = true;
            _ = CloseTabAsync(tab, addToClosed: true);
        };
        Grid.SetColumn(close, 2);
        grid.Children.Add(close);

        border.Child = grid;
        border.MouseEnter += (_, _) => { if (!active) border.Background = (Brush)FindResource("TabHoverBrush"); };
        border.MouseLeave += (_, _) => { if (!active) border.Background = Brushes.Transparent; };
        border.MouseLeftButtonDown += (_, e) =>
        {
            if (e.ClickCount == 1)
            {
                e.Handled = true;
                _ = ActivateTabAsync(tab);
            }
        };
        border.MouseDown += (_, e) =>
        {
            if (e.ChangedButton == MouseButton.Middle)
            {
                e.Handled = true;
                _ = CloseTabAsync(tab, addToClosed: true);
            }
        };
        return border;
    }

    private string TabGlyph(BrowserTab tab)
    {
        if (tab.IsInternal)
        {
            return tab.Page switch
            {
                BrowserPage.Settings => "\uE713",
                BrowserPage.Hosting => "\uE774",
                BrowserPage.History => "\uE81C",
                BrowserPage.Favorites => "\uE734",
                BrowserPage.Downloads => "\uE896",
                BrowserPage.Performance => "\uE945",
                _ => "\uE80F",
            };
        }
        if (tab.IsLoading) return "\uE895";
        if (tab.IsSleeping) return "\uE708";
        return IsSureTab(tab) ? "\uE83D" : "\uE774";
    }

    private void RefreshFavoritesBar()
    {
        FavoritesBarPanel.Children.Clear();
        var entries = _services.Favorites.Entries;
        if (entries.Count == 0)
        {
            var hint = new TextBlock
            {
                Text = "No favorites yet. Select the star in the address bar to save a page.",
                FontSize = 12,
                Foreground = (Brush)FindResource("TextSecondaryBrush"),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(4, 0, 10, 0),
            };
            FavoritesBarPanel.Children.Add(hint);
        }
        else
        {
            foreach (var entry in entries.Take(16))
            {
                var button = new Button
                {
                    Style = (Style)FindResource("LinkButton"),
                    Foreground = (Brush)FindResource("TextBrush"),
                    Padding = new Thickness(8, 4, 8, 4),
                    Margin = new Thickness(0, 0, 2, 0),
                    ToolTip = entry.Url,
                };
                var content = new StackPanel { Orientation = Orientation.Horizontal };
                var image = TryDecodeImage(entry.FaviconBase64);
                if (image is not null)
                {
                    content.Children.Add(new Image { Source = image, Width = 16, Height = 16, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
                }
                else
                {
                    content.Children.Add(new TextBlock
                    {
                        Text = "\uE774",
                        FontFamily = (FontFamily)FindResource("IconFont"),
                        FontSize = 12,
                        Foreground = (Brush)FindResource("TextSecondaryBrush"),
                        VerticalAlignment = VerticalAlignment.Center,
                        Margin = new Thickness(0, 0, 6, 0),
                    });
                }
                content.Children.Add(new TextBlock
                {
                    Text = string.IsNullOrWhiteSpace(entry.Title) ? UrlNavigator.FriendlyHost(entry.Url) : entry.Title,
                    FontSize = 12,
                    FontWeight = FontWeights.Normal,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    MaxWidth = 150,
                    VerticalAlignment = VerticalAlignment.Center,
                });
                button.Content = content;
                var url = entry.Url;
                button.Click += (_, _) => NavigateActive(url);
                FavoritesBarPanel.Children.Add(button);
            }
        }

        var addButton = new Button
        {
            Style = (Style)FindResource("LinkButton"),
            Padding = new Thickness(8, 4, 8, 4),
            Margin = new Thickness(4, 0, 0, 0),
            ToolTip = "Add the current page to favorites",
            Content = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Children =
                {
                    new TextBlock { Text = "\uE710", FontFamily = (FontFamily)FindResource("IconFont"), FontSize = 10, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 5, 0) },
                    new TextBlock { Text = "Add favorite", FontSize = 12, VerticalAlignment = VerticalAlignment.Center },
                },
            },
        };
        addButton.Click += (_, _) => ToggleFavoriteForActiveTab();
        FavoritesBarPanel.Children.Add(addButton);
    }

    private static BitmapImage? TryDecodeImage(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64)) return null;
        try { return DecodeImage(Convert.FromBase64String(base64)); }
        catch { return null; }
    }

    // -----------------------------------------------------------------
    // Chrome state
    // -----------------------------------------------------------------

    private void RefreshChromeFromEvents()
    {
        RefreshTabStrip();
        RefreshFavoritesBar();
        UpdateChromeForActiveTab();
    }

    private void UpdateChromeForActiveTab()
    {
        var tab = _activeTab;
        UpdateNavButtons();
        UpdateSecurityIndicator();
        UpdateFavoriteButton();
        if (tab is null)
        {
            Title = "Sure Browser";
            return;
        }
        Title = (string.IsNullOrWhiteSpace(tab.Title) ? "Sure Browser" : tab.Title + " — Sure Browser");
        if (!_omniboxFocused) Omnibox.Text = tab.Url;
        ReloadButton.Content = tab.IsLoading && tab.Web?.CoreWebView2 is not null ? "\uE711" : "\uE72C";
        ReloadButton.ToolTip = tab.IsLoading && tab.Web?.CoreWebView2 is not null ? "Stop loading" : "Refresh (F5)";
    }

    private void UpdateNavButtons()
    {
        var tab = _activeTab;
        var web = tab is { IsInternal: false, Web.CoreWebView2: not null };
        BackButton.IsEnabled = web && tab!.CanGoBack;
        ForwardButton.IsEnabled = web && tab!.CanGoForward;
        ReloadButton.IsEnabled = tab is not null;
        HomeButton.IsEnabled = true;
    }

    /// <summary>True when a host is served by Sure DNS: .sure always, other TLDs only with a signed local record.</summary>
    private bool IsSureHost(string host)
    {
        if (!Domains.TryParseHost(host, out var domain)) return false;
        if (Domains.GetTld(domain) == Domains.Suffix) return true;
        return _services.Registry.GetLatest(domain) is not null;
    }

    private bool IsSureTab(BrowserTab tab)
    {
        if (tab.IsInternal || !Uri.TryCreate(tab.Url, UriKind.Absolute, out var uri)) return false;
        return IsSureHost(uri.Host);
    }

    private void UpdateSecurityIndicator()
    {
        var tab = _activeTab;
        if (tab is null) return;
        if (tab.IsInternal)
        {
            SecurityGlyph.Text = "\uE72E";
            SecurityGlyph.Foreground = (Brush)FindResource("TextSecondaryBrush");
            SecurityGlyph.ToolTip = "Built-in Sure Browser page";
        }
        else if (IsSureTab(tab))
        {
            SecurityGlyph.Text = "\uE83D";
            SecurityGlyph.Foreground = (Brush)FindResource("AccentTextBrush");
            SecurityGlyph.ToolTip = "Sure DNS: signed domain on an encrypted overlay";
        }
        else
        {
            SecurityGlyph.Text = "\uE774";
            SecurityGlyph.Foreground = (Brush)FindResource("WarningBrush");
            SecurityGlyph.ToolTip = "Not a Sure DNS site";
        }
    }

    private void UpdateFavoriteButton()
    {
        var tab = _activeTab;
        var canFavorite = tab is { IsInternal: false, HasError: false } && UrlNavigator.IsWebUrl(tab.Url);
        FavoriteButton.IsEnabled = canFavorite;
        var isFavorite = canFavorite && _services.Favorites.IsFavorite(tab!.Url);
        FavoriteButton.Content = isFavorite ? "\uE735" : "\uE734";
        FavoriteButton.Foreground = isFavorite ? (Brush)FindResource("AccentTextBrush") : (Brush)FindResource("TextSecondaryBrush");
        FavoriteButton.ToolTip = isFavorite ? "Remove from favorites (Ctrl+D)" : "Add this page to favorites (Ctrl+D)";
    }

    private void ShowError(BrowserTab tab, string detail)
    {
        tab.IsLoading = false;
        tab.HasError = true;
        tab.ErrorText = detail;
        tab.ErrorUrl = tab.Url;
        if (ReferenceEquals(_activeTab, tab))
        {
            ShowErrorOverlayOnly(tab);
            UpdateChromeForActiveTab();
        }
        RefreshTabStrip();
    }

    private void ShowErrorOverlayOnly(BrowserTab tab)
    {
        foreach (var other in _tabs) SetWebVisible(other, false);
        InternalHost.Visibility = Visibility.Collapsed;
        InternalHost.Content = null;
        _currentView = null;
        var notFound = string.Equals(tab.ErrorText, UrlNavigator.NotFoundMessage, StringComparison.Ordinal);
        ErrorTitle.Text = notFound ? UrlNavigator.NotFoundMessage : "This page can't be reached";
        ErrorUrlText.Text = Truncate(tab.ErrorUrl ?? tab.Url, 110);
        ErrorDetail.Text = notFound
            ? "Sure Browser only opens sites hosted on Sure DNS. Open the menu, choose Site Hosting, claim a domain, and start hosting your site."
            : tab.ErrorText ?? "Something went wrong while loading this page.";
        ErrorOverlay.Visibility = Visibility.Visible;
    }

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    private void ApplyFavoritesBarVisibility()
    {
        FavoritesBarBorder.Visibility = _services.Settings.ShowFavoritesBar ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateWindowStateVisuals()
    {
        MaxButton.Content = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";
    }

    private void ApplyWindowTheme()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            var round = 2;
            _ = DwmSetWindowAttribute(hwnd, 33, ref round, sizeof(int));
            var dark = ThemeManager.IsDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
        }
        catch
        {
        }
    }

    private void ApplyWebViewTheme()
    {
        foreach (var tab in _tabs)
        {
            var web = tab.Web;
            var core = web?.CoreWebView2;
            if (web is null || core is null) continue;
            try
            {
                web.DefaultBackgroundColor = ThemeManager.IsDark
                    ? System.Drawing.Color.FromArgb(255, 30, 34, 39)
                    : System.Drawing.Color.FromArgb(255, 255, 255, 255);
                core.Profile.PreferredColorScheme = ThemeManager.IsDark
                    ? CoreWebView2PreferredColorScheme.Dark
                    : CoreWebView2PreferredColorScheme.Light;
            }
            catch
            {
            }
        }
    }

    private void OnSettingsChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(OnSettingsChanged); return; }
        ThemeManager.Apply(_services.Settings.Theme);
        ApplyWindowTheme();
        ApplyWebViewTheme();
        ApplyFavoritesBarVisibility();
        RefreshFavoritesBar();
        RefreshTabStrip();
        UpdateChromeForActiveTab();
    }

    private void OnNetworkChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(OnNetworkChanged); return; }
        // Views poll network stats; nothing else to update here.
    }

    private void OnFavoritesChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(OnFavoritesChanged); return; }
        RefreshFavoritesBar();
        UpdateFavoriteButton();
    }

    // -----------------------------------------------------------------
    // Internal pages
    // -----------------------------------------------------------------

    public void OpenInternal(BrowserPage page, bool scrollToUpdates = false)
    {
        if (page == BrowserPage.None) return;
        BrowserTab target;
        var existing = _tabs.FirstOrDefault(t => t.Page == page);
        if (existing is not null)
        {
            target = existing;
        }
        else if (_activeTab is { Page: BrowserPage.NewTab } newTab)
        {
            target = newTab;
            target.Page = page;
            target.Url = UrlNavigator.InternalUrl(page);
            target.Title = UrlNavigator.InternalTitle(page);
            target.NeedsLoad = false;
        }
        else
        {
            target = new BrowserTab
            {
                Page = page,
                Url = UrlNavigator.InternalUrl(page),
                Title = UrlNavigator.InternalTitle(page),
                NeedsLoad = false,
            };
            _tabs.Add(target);
        }
        _ = ActivateTabAsync(target);
        if (scrollToUpdates)
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (_currentView is SettingsView settingsView) settingsView.ScrollToUpdates();
            }), DispatcherPriority.Loaded);
        }
        MarkSessionDirty();
    }

    private void ShowInternalView(BrowserTab tab)
    {
        UserControl view = tab.Page switch
        {
            BrowserPage.NewTab => new NewTabView(this),
            BrowserPage.Hosting => new HostingView(this),
            BrowserPage.Account => new AccountView(this),
            BrowserPage.Settings => new SettingsView(this),
            BrowserPage.Performance => new PerformanceView(this),
            BrowserPage.History => new ListPageView(this, ListPageMode.History),
            BrowserPage.Favorites => new ListPageView(this, ListPageMode.Favorites),
            BrowserPage.Downloads => new ListPageView(this, ListPageMode.Downloads),
            _ => new NewTabView(this),
        };
        _currentView = view;
        InternalHost.Content = view;
    }

    public void OpenNewTab(string? url = null)
    {
        BrowserTab tab;
        if (string.IsNullOrWhiteSpace(url))
        {
            tab = new BrowserTab { Page = BrowserPage.NewTab, Url = "sure://newtab", Title = "New tab", NeedsLoad = false };
        }
        else
        {
            var normalized = UrlNavigator.NormalizeInput(url);
            if (string.IsNullOrEmpty(normalized))
            {
                var raw = url.Trim();
                tab = new BrowserTab
                {
                    Page = BrowserPage.None,
                    Url = raw,
                    Title = UrlNavigator.NotFoundMessage,
                    HasError = true,
                    ErrorText = UrlNavigator.NotFoundMessage,
                    ErrorUrl = raw,
                    NeedsLoad = false,
                    IsLoading = false,
                };
            }
            else
            {
                var page = UrlNavigator.ParseInternal(normalized);
                if (page != BrowserPage.None)
                {
                    tab = new BrowserTab { Page = page, Url = UrlNavigator.InternalUrl(page), Title = UrlNavigator.InternalTitle(page), NeedsLoad = false };
                }
                else
                {
                    tab = new BrowserTab
                    {
                        Page = BrowserPage.None,
                        Url = normalized,
                        Title = UrlNavigator.FriendlyHost(normalized),
                        NeedsLoad = true,
                        IsLoading = true,
                    };
                }
            }
        }
        _tabs.Add(tab);
        RefreshTabStrip();
        _ = ActivateTabAsync(tab);
        MarkSessionDirty();
    }

    public void NavigateActive(string input)
    {
        var normalized = UrlNavigator.NormalizeInput(input);
        if (string.IsNullOrEmpty(normalized))
        {
            ShowUrlNotFound(input);
            return;
        }
        var page = UrlNavigator.ParseInternal(normalized);
        if (page != BrowserPage.None)
        {
            if (_activeTab is { IsInternal: true } current)
            {
                current.Page = page;
                current.Url = normalized.StartsWith("sure://", StringComparison.OrdinalIgnoreCase) && normalized.Contains("about", StringComparison.OrdinalIgnoreCase)
                    ? "sure://settings"
                    : UrlNavigator.InternalUrl(page);
                current.Title = UrlNavigator.InternalTitle(page);
                current.NeedsLoad = false;
                _ = ActivateTabAsync(current);
                if (input.Contains("about", StringComparison.OrdinalIgnoreCase) && _currentView is SettingsView settingsView)
                    Dispatcher.BeginInvoke(new Action(() => settingsView.ScrollToUpdates()), DispatcherPriority.Loaded);
            }
            else
            {
                OpenInternal(page, scrollToUpdates: input.Contains("about", StringComparison.OrdinalIgnoreCase) && input.StartsWith("sure://", StringComparison.OrdinalIgnoreCase));
            }
            MarkSessionDirty();
            return;
        }

        if (_activeTab is null)
        {
            OpenNewTab(normalized);
            return;
        }
        var tab = _activeTab;
        if (tab.IsInternal)
        {
            tab.Page = BrowserPage.None;
            tab.Url = normalized;
            tab.Title = UrlNavigator.FriendlyHost(normalized);
            tab.HasError = false;
            tab.ErrorText = null;
            tab.CanGoBack = false;
            tab.CanGoForward = false;
            tab.NeedsLoad = true;
            tab.IsSleeping = false;
            tab.FaviconBase64 = null;
            tab.FaviconImage = null;
            tab.ZoomFactor = 1.0;
            _ = NavigateWebTabAsync(tab, normalized);
        }
        else
        {
            tab.HasError = false;
            tab.ErrorText = null;
            _ = NavigateWebTabAsync(tab, normalized);
        }
        MarkSessionDirty();
    }

    // -----------------------------------------------------------------
    // Navigation helpers
    // -----------------------------------------------------------------

    private void GoBack()
    {
        var tab = _activeTab;
        if (tab is { IsInternal: false, Web.CoreWebView2: not null } && tab.Web.CoreWebView2.CanGoBack) tab.Web.CoreWebView2.GoBack();
    }

    private void GoForward()
    {
        var tab = _activeTab;
        if (tab is { IsInternal: false, Web.CoreWebView2: not null } && tab.Web.CoreWebView2.CanGoForward) tab.Web.CoreWebView2.GoForward();
    }

    private void ReloadActive()
    {
        var tab = _activeTab;
        if (tab is null) return;
        if (tab.IsInternal)
        {
            ShowInternalView(tab);
            return;
        }
        if (tab.HasError)
        {
            RetryActiveTab();
            return;
        }
        var core = tab.Web?.CoreWebView2;
        if (core is null)
        {
            if (UrlNavigator.IsWebUrl(tab.Url)) _ = NavigateWebTabAsync(tab, tab.Url);
            return;
        }
        if (tab.IsLoading) core.Stop();
        else core.Reload();
    }

    private void RetryActiveTab()
    {
        var tab = _activeTab;
        if (tab is null || tab.IsInternal) return;
        var normalized = UrlNavigator.NormalizeInput(tab.Url);
        if (string.IsNullOrEmpty(normalized))
        {
            ShowUrlNotFound(tab.Url);
            return;
        }
        if (normalized.StartsWith("sure://", StringComparison.OrdinalIgnoreCase))
        {
            NavigateActive(normalized);
            return;
        }
        tab.HasError = false;
        tab.ErrorText = null;
        ErrorOverlay.Visibility = Visibility.Collapsed;
        _ = NavigateWebTabAsync(tab, normalized);
    }

    private static bool IsNotFoundError(BrowserTab tab) =>
        tab.HasError && tab.Page == BrowserPage.None &&
        string.Equals(tab.ErrorText, UrlNavigator.NotFoundMessage, StringComparison.Ordinal);

    /// <summary>Shows "Cannot find records for the URL" for an invalid address or a name with no Sure record.</summary>
    private void ShowUrlNotFound(string input, BrowserTab? target = null)
    {
        var tab = target ?? _activeTab;
        if (tab is null) return;
        var raw = (input ?? "").Trim();
        tab.Page = BrowserPage.None;
        tab.Url = raw;
        tab.Title = UrlNavigator.NotFoundMessage;
        tab.HasError = true;
        tab.ErrorText = UrlNavigator.NotFoundMessage;
        tab.ErrorUrl = raw;
        tab.IsLoading = false;
        tab.IsSleeping = false;
        tab.NeedsLoad = false;
        tab.CanGoBack = false;
        tab.CanGoForward = false;
        tab.FaviconBase64 = null;
        tab.FaviconImage = null;
        try { tab.Web?.CoreWebView2?.Stop(); } catch { }
        if (ReferenceEquals(tab, _activeTab))
        {
            _omniboxFocused = false;
            OmniboxBorder.BorderBrush = (Brush)FindResource("InputBorderBrush");
            ShowErrorOverlayOnly(tab);
            UpdateChromeForActiveTab();
        }
        RefreshTabStrip();
        MarkSessionDirty();
    }

    private void FocusOmnibox()
    {
        Omnibox.Focus();
        Omnibox.SelectAll();
    }

    private void ZoomActive(double delta, bool reset = false)
    {
        var tab = _activeTab;
        if (tab is null || tab.IsInternal) return;
        tab.ZoomFactor = reset ? 1.0 : Math.Clamp(Math.Round((tab.ZoomFactor + delta) * 100) / 100, 0.25, 3.0);
        try { if (tab.Web is not null) tab.Web.ZoomFactor = tab.ZoomFactor; } catch { }
    }

    private void ToggleFavoriteForActiveTab()
    {
        var tab = _activeTab;
        if (tab is null || tab.IsInternal || tab.HasError || !UrlNavigator.IsWebUrl(tab.Url))
        {
            ShowToast("Open a Sure site first", "Favorites save Sure sites you visit.");
            return;
        }
        if (_services.Favorites.IsFavorite(tab.Url))
        {
            _services.Favorites.RemoveByUrl(tab.Url);
            ShowToast("Removed from favorites", tab.Title);
        }
        else
        {
            _services.Favorites.AddOrUpdate(tab.Url, tab.Title, tab.FaviconBase64);
            ShowToast("Added to favorites", tab.Title);
        }
        UpdateFavoriteButton();
    }

    private void MarkSessionDirty() => _sessionDirty = true;

    private void SaveSessionNow()
    {
        try
        {
            var state = new SessionState();
            for (var i = 0; i < _tabs.Count; i++)
            {
                var tab = _tabs[i];
                if (tab.IsInternal)
                {
                    state.Tabs.Add(new SessionTabState { Page = tab.Page, Url = tab.Url, Title = tab.Title });
                    if (ReferenceEquals(tab, _activeTab)) state.ActiveIndex = state.Tabs.Count - 1;
                }
                else if (!tab.HasError && UrlNavigator.IsWebUrl(tab.Url))
                {
                    state.Tabs.Add(new SessionTabState { Page = BrowserPage.None, Url = tab.Url, Title = tab.Title });
                    if (ReferenceEquals(tab, _activeTab)) state.ActiveIndex = state.Tabs.Count - 1;
                }
            }
            if (state.Tabs.Count == 0) return;
            SecureStore.Save(Path.Combine(_services.DataDir, "session.dat"), state);
            _sessionDirty = false;
        }
        catch
        {
        }
    }

    // -----------------------------------------------------------------
    // Notifications and update bar
    // -----------------------------------------------------------------

    private void ShowToast(string title, string subtitle)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => ShowToast(title, subtitle)); return; }
        ToastTitle.Text = title;
        ToastSubtitle.Text = subtitle;
        ToastPopup.HorizontalOffset = Math.Max(8, Root.ActualWidth - 478);
        ToastPopup.VerticalOffset = -96;
        ToastPopup.IsOpen = true;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private void OnUpdateStateChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(OnUpdateStateChanged); return; }
        var update = _services.LastUpdate?.Update;
        if (update is null)
        {
            UpdateBar.Visibility = Visibility.Collapsed;
            return;
        }
        if (!string.Equals(_lastSeenUpdateTag, update.Tag, StringComparison.Ordinal))
        {
            _lastSeenUpdateTag = update.Tag;
            _updateBarDismissed = false;
        }
        if (_updateBarDismissed && !_installingUpdate)
        {
            UpdateBar.Visibility = Visibility.Collapsed;
            return;
        }
        UpdateBar.Visibility = Visibility.Visible;
        UpdateBarTitle.Text = $"Update available: Sure Browser v{update.Version}";
        if (_installingUpdate)
        {
            var percent = Math.Clamp(_services.UpdateProgressPercent, 0, 100);
            UpdateBarSubtitle.Text = $"Downloading update… {percent}% · The installer will open by itself.";
            UpdateBarInstallButton.IsEnabled = false;
            UpdateBarInstallButton.Content = "Updating…";
            UpdateBarLaterButton.IsEnabled = false;
        }
        else if (!string.IsNullOrEmpty(_services.LastUpdateError))
        {
            UpdateBarSubtitle.Text = "Update failed: " + _services.LastUpdateError;
            UpdateBarInstallButton.IsEnabled = true;
            UpdateBarInstallButton.Content = "Try again";
            UpdateBarLaterButton.IsEnabled = true;
        }
        else
        {
            UpdateBarSubtitle.Text = $"You have v{AppServices.AppVersion}. Download and install the new version now.";
            UpdateBarInstallButton.IsEnabled = true;
            UpdateBarInstallButton.Content = "Update now";
            UpdateBarLaterButton.IsEnabled = true;
        }
    }

    public async Task InstallUpdateAsync(UpdateInfo update, Action<double>? progress = null)
    {
        if (_installingUpdate) return;
        _installingUpdate = true;
        _updateBarDismissed = false;
        _services.LastUpdateError = null;
        OnUpdateStateChanged();
        try
        {
            var progressReporter = progress is null ? null : new Progress<double>(progress);
            var path = await _services.DownloadUpdateAsync(update, progressReporter);
            UpdateBarSubtitle.Text = "Update verified. Restarting Sure Browser to install it…";
            UpdateBarInstallButton.Content = "Installing…";
            Core.App.UpdateService.LaunchInstaller(path, delaySeconds: 3);
            _installingUpdate = false;
            _cleanupDone = false;
            Close();
        }
        catch (Exception ex)
        {
            _installingUpdate = false;
            _updateBarDismissed = false;
            OnUpdateStateChanged();
            ShowToast("Update failed", _services.LastUpdateError ?? ex.Message);
        }
    }

    // -----------------------------------------------------------------
    // User input events
    // -----------------------------------------------------------------

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            ToggleMaximize();
            return;
        }
        if (e.ButtonState == MouseButtonState.Pressed)
        {
            try { DragMove(); } catch { }
        }
    }

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void MinButton_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaxButton_Click(object sender, RoutedEventArgs e) => ToggleMaximize();

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

    private void BackButton_Click(object sender, RoutedEventArgs e) => GoBack();

    private void ForwardButton_Click(object sender, RoutedEventArgs e) => GoForward();

    private void ReloadButton_Click(object sender, RoutedEventArgs e) => ReloadActive();

    private void HomeButton_Click(object sender, RoutedEventArgs e)
    {
        var home = string.IsNullOrWhiteSpace(_services.Settings.Homepage) ? "sure://newtab" : _services.Settings.Homepage;
        NavigateActive(home);
    }

    private void Omnibox_GotKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        _omniboxFocused = true;
        if (_activeTab is not null) Omnibox.Text = _activeTab.Url;
        OmniboxBorder.BorderBrush = (Brush)FindResource("AccentBrush");
        Dispatcher.BeginInvoke(new Action(() => { if (Omnibox.IsKeyboardFocusWithin) Omnibox.SelectAll(); }), DispatcherPriority.Input);
    }

    private void Omnibox_LostKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        _omniboxFocused = false;
        OmniboxBorder.BorderBrush = (Brush)FindResource("InputBorderBrush");
        UpdateChromeForActiveTab();
    }

    private void Omnibox_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (!Omnibox.IsKeyboardFocusWithin)
        {
            e.Handled = true;
            Omnibox.Focus();
        }
    }

    private void Omnibox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            var text = Omnibox.Text;
            _omniboxFocused = false;
            OmniboxBorder.BorderBrush = (Brush)FindResource("InputBorderBrush");
            NavigateActive(text);
            if (_activeTab?.IsInternal == true) Keyboard.ClearFocus();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            _omniboxFocused = false;
            UpdateChromeForActiveTab();
            if (_activeTab?.Web is not null) _activeTab.Web.Focus();
            else Keyboard.ClearFocus();
            e.Handled = true;
        }
    }

    private void FavoriteButton_Click(object sender, RoutedEventArgs e) => ToggleFavoriteForActiveTab();

    private void DownloadsButton_Click(object sender, RoutedEventArgs e) => OpenInternal(BrowserPage.Downloads);

    private void ProfileButton_Click(object sender, RoutedEventArgs e) => OpenInternal(BrowserPage.Account);

    private void MenuButton_Click(object sender, RoutedEventArgs e)
    {
        MenuPopup.IsOpen = !MenuPopup.IsOpen;
    }

    private void MenuPopup_Closed(object? sender, EventArgs e)
    {
    }

    private void MenuNewTab_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenNewTab(); }
    private void MenuHosting_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Hosting); }
    private void MenuAccount_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Account); }
    private void MenuFavorites_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Favorites); }
    private void MenuHistory_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.History); }
    private void MenuDownloads_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Downloads); }
    private void MenuPerformance_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Performance); }
    private void MenuSettings_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Settings); }
    private void MenuAbout_Click(object sender, RoutedEventArgs e) { MenuPopup.IsOpen = false; OpenInternal(BrowserPage.Settings, scrollToUpdates: true); }

    private void UpdateBarInstallButton_Click(object sender, RoutedEventArgs e)
    {
        if (_services.LastUpdate?.Update is { } update) _ = InstallUpdateAsync(update);
    }

    private void UpdateBarLaterButton_Click(object sender, RoutedEventArgs e)
    {
        _updateBarDismissed = true;
        UpdateBar.Visibility = Visibility.Collapsed;
    }

    private void ErrorRetryButton_Click(object sender, RoutedEventArgs e) => RetryActiveTab();

    private void ErrorNewTabButton_Click(object sender, RoutedEventArgs e) => OpenNewTab();

    private void MainWindow_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        var ctrl = (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control;
        var shift = (Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift;
        var alt = (Keyboard.Modifiers & ModifierKeys.Alt) == ModifierKeys.Alt;

        if (ctrl && !alt)
        {
            switch (e.Key)
            {
                case Key.T:
                    if (shift) ReopenClosedTab(); else OpenNewTab();
                    e.Handled = true;
                    return;
                case Key.W:
                    if (_activeTab is not null) _ = CloseTabAsync(_activeTab, addToClosed: true);
                    e.Handled = true;
                    return;
                case Key.L:
                    FocusOmnibox();
                    e.Handled = true;
                    return;
                case Key.R:
                    ReloadActive();
                    e.Handled = true;
                    return;
                case Key.D:
                    ToggleFavoriteForActiveTab();
                    e.Handled = true;
                    return;
                case Key.H:
                    OpenInternal(BrowserPage.History);
                    e.Handled = true;
                    return;
                case Key.J:
                    OpenInternal(BrowserPage.Downloads);
                    e.Handled = true;
                    return;
                case Key.Tab:
                    CycleTabs(shift ? -1 : 1);
                    e.Handled = true;
                    return;
                case Key.OemPlus:
                case Key.Add:
                    ZoomActive(0.1);
                    e.Handled = true;
                    return;
                case Key.OemMinus:
                case Key.Subtract:
                    ZoomActive(-0.1);
                    e.Handled = true;
                    return;
                case Key.D0:
                case Key.NumPad0:
                    ZoomActive(0, reset: true);
                    e.Handled = true;
                    return;
            }
        }
        else if (alt && !ctrl)
        {
            var key = e.Key == Key.System ? e.SystemKey : e.Key;
            if (key == Key.Left) { GoBack(); e.Handled = true; return; }
            if (key == Key.Right) { GoForward(); e.Handled = true; return; }
        }

        if (e.Key == Key.F5)
        {
            ReloadActive();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && MenuPopup.IsOpen)
        {
            MenuPopup.IsOpen = false;
            e.Handled = true;
        }
    }
}
