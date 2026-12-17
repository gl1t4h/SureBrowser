using System.IO;
using SureBrowser.Core.App;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Hosting;
using SureBrowser.Core.Platform;
using SureBrowser.Core.Security;

namespace SureBrowser;

/// <summary>Owns all local services for one browser run.</summary>
public sealed class AppServices : IAsyncDisposable
{
    public const string AppVersion = "1.2.0";
    public const string UpdateRepositoryUrl = "https://github.com/gl1t4h/SureBrowser";

    public string DataDir { get; }
    public string WebViewDataDir { get; }
    public SettingsService SettingsService { get; }
    public HistoryService History { get; }
    public FavoritesService Favorites { get; }
    public DownloadHistoryService Downloads { get; }
    public UserIdentity Identity { get; }
    public NodeIdentity NodeIdentity { get; }
    public RegistryService Registry { get; }
    public PlatformRegistry Platform { get; }
    public SureNode Node { get; }
    public AccountService Accounts { get; }
    public SiteHostingService Hosting { get; }
    public LocalProxyServer Proxy { get; }
    public UpdateService UpdateService { get; }

    public BrowserSettings Settings => SettingsService.Current;
    public UpdateCheckResult? LastUpdate { get; private set; }
    public string? LastUpdateError { get; set; }
    public int UpdateProgressPercent { get; private set; }

    public event Action? SettingsChanged;
    public event Action? NetworkChanged;
    public event Action? UpdateStateChanged;

    private int _checkingUpdate;
    private int _installingUpdate;

    private AppServices(string dataDir, string webViewDir)
    {
        DataDir = dataDir;
        WebViewDataDir = webViewDir;
        SettingsService = new SettingsService(Path.Combine(dataDir, "settings.dat"));
        History = new HistoryService(Path.Combine(dataDir, "history.dat"));
        Favorites = new FavoritesService(Path.Combine(dataDir, "favorites.dat"));
        Downloads = new DownloadHistoryService(Path.Combine(dataDir, "downloads.dat"));
        Identity = UserIdentity.LoadOrCreate(Path.Combine(dataDir, "user-identity.dat"));
        NodeIdentity = NodeIdentity.LoadOrCreate(Path.Combine(dataDir, "node-identity.dat"));
        Registry = new RegistryService(Path.Combine(dataDir, "registry.dat"));
        Platform = new PlatformRegistry(Path.Combine(dataDir, "platform.dat"));
        Node = new SureNode(new SureNodeOptions
        {
            Identity = NodeIdentity,
            Registry = Registry,
            Platform = Platform,
            ListenPort = 43811,
            MaxOutboundPeers = 8,
            EnableDiscovery = true,
            EnableUpnp = true,
            EnableLanDiscovery = true,
        });
        Accounts = new AccountService(Path.Combine(dataDir, "account-session.dat"), Platform, Node);
        Hosting = new SiteHostingService(Path.Combine(dataDir, "hosting.dat"), Identity, Registry, Node, Accounts);
        Proxy = new LocalProxyServer(Node, Hosting);
        UpdateService = new UpdateService(AppVersion);
    }

    public static AppServices Create()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var overrideDir = Environment.GetEnvironmentVariable("SUREBROWSER_DATA_DIR");
        var dataDir = string.IsNullOrWhiteSpace(overrideDir) ? Path.Combine(local, "SureBrowser", "data") : overrideDir;
        Directory.CreateDirectory(dataDir);
        var webRoot = Path.Combine(Path.GetTempPath(), "SureBrowser", "web");
        try
        {
            if (Directory.Exists(webRoot))
            {
                foreach (var old in Directory.GetDirectories(webRoot))
                {
                    // Each run uses a fresh folder, so any older folder is leftover private-session data.
                    try { Directory.Delete(old, recursive: true); } catch { }
                }
            }
        }
        catch
        {
        }
        var webViewDir = Path.Combine(webRoot, "run-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(webViewDir);
        return new AppServices(dataDir, webViewDir);
    }

    public BrowserSettings CloneSettings() => new()
    {
        Theme = Settings.Theme,
        Homepage = Settings.Homepage,
        RestoreTabs = Settings.RestoreTabs,
        ShowFavoritesBar = Settings.ShowFavoritesBar,
        VolunteerDnsEnabled = Settings.VolunteerDnsEnabled,
        MemorySaverMode = Settings.MemorySaverMode,
        AutoCheckUpdates = Settings.AutoCheckUpdates,
        LastUpdateCheckUtc = Settings.LastUpdateCheckUtc,
    };

    public void UpdateSettings(Action<BrowserSettings> change)
    {
        var next = CloneSettings();
        change(next);
        SettingsService.Save(next);
        SettingsChanged?.Invoke();
    }

    public async Task StartVolunteerDnsAsync()
    {
        try
        {
            // Always run the node so browsing and account sync work. Volunteering only controls serving work.
            Node.VolunteerEnabled = Settings.VolunteerDnsEnabled;
            await Node.StartAsync().ConfigureAwait(false);
        }
        catch
        {
        }
        NetworkChanged?.Invoke();
    }

    public async Task SetVolunteerDnsAsync(bool enabled)
    {
        var current = Settings.VolunteerDnsEnabled;
        if (current != enabled)
            UpdateSettings(s => s.VolunteerDnsEnabled = enabled);
        try
        {
            await Node.StartAsync().ConfigureAwait(false);
            Node.VolunteerEnabled = enabled;
        }
        catch
        {
        }
        NetworkChanged?.Invoke();
    }

    public async Task<UpdateCheckResult?> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _checkingUpdate, 1) == 1) return null;
        try
        {
            var result = await UpdateService.CheckAsync(ct).ConfigureAwait(false);
            if (result.CheckSucceeded)
            {
                LastUpdate = result.UpdateAvailable ? result : null;
                LastUpdateError = null;
                Settings.LastUpdateCheckUtc = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                SettingsService.Save(Settings);
            }
            else
            {
                LastUpdateError = result.Message;
            }
            UpdateStateChanged?.Invoke();
            return result;
        }
        finally
        {
            Interlocked.Exchange(ref _checkingUpdate, 0);
        }
    }

    public async Task<string> DownloadUpdateAsync(UpdateInfo update, IProgress<double>? progress, CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _installingUpdate, 1) == 1)
            throw new InvalidOperationException("An update is already being installed.");
        try
        {
            LastUpdateError = null;
            UpdateProgressPercent = 0;
            UpdateStateChanged?.Invoke();
            IProgress<double> relay = new Progress<double>(p =>
            {
                UpdateProgressPercent = (int)Math.Round(p * 100);
                UpdateStateChanged?.Invoke();
            });
            progress?.Report(0);
            var path = await UpdateService.DownloadUpdateAsync(update, new Progress<double>(p =>
            {
                relay.Report(p);
                progress?.Report(p);
            }), ct).ConfigureAwait(false);
            return path;
        }
        catch (Exception ex)
        {
            LastUpdateError = ex.Message;
            throw;
        }
        finally
        {
            Interlocked.Exchange(ref _installingUpdate, 0);
            UpdateStateChanged?.Invoke();
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { await Hosting.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await Proxy.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await Node.DisposeAsync().ConfigureAwait(false); } catch { }
        try { Accounts.Dispose(); } catch { }
        try { Identity.Dispose(); } catch { }
        try { NodeIdentity.Dispose(); } catch { }
    }
}
