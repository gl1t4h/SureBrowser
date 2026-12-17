using System.Windows.Media;
using Microsoft.Web.WebView2.Wpf;
using SureBrowser.Core.App;

namespace SureBrowser;

public enum BrowserPage
{
    None,
    NewTab,
    Hosting,
    Account,
    Settings,
    History,
    Favorites,
    Downloads,
    Performance,
}

public sealed class BrowserTab
{
    public string Id { get; } = Guid.NewGuid().ToString("N");
    public BrowserPage Page { get; set; } = BrowserPage.None;
    public bool IsInternal => Page != BrowserPage.None;
    public bool IsSureTab => !IsInternal && Uri.TryCreate(Url, UriKind.Absolute, out var uri) && uri.Host.EndsWith(".sure", StringComparison.OrdinalIgnoreCase);
    public string Url { get; set; } = "sure://newtab";
    public string Title { get; set; } = "New tab";
    public string? FaviconBase64 { get; set; }
    public ImageSource? FaviconImage { get; set; }
    public WebView2? Web { get; set; }
    public bool NeedsLoad { get; set; } = true;
    public bool IsLoading { get; set; }
    public bool CanGoBack { get; set; }
    public bool CanGoForward { get; set; }
    public bool IsSleeping { get; set; }
    public bool HasError { get; set; }
    public string? ErrorText { get; set; }
    public string? ErrorUrl { get; set; }
    public DateTime LastActiveUtc { get; set; } = DateTime.UtcNow;
    public double ZoomFactor { get; set; } = 1.0;
}

public sealed class SessionTabState
{
    public string Url { get; set; } = "";
    public string Title { get; set; } = "";
    public BrowserPage Page { get; set; }
}

public sealed class SessionState
{
    public List<SessionTabState> Tabs { get; set; } = new();
    public int ActiveIndex { get; set; }
}

public interface IBrowserShell
{
    AppServices Services { get; }
    void NavigateActive(string input);
    void OpenNewTab(string? url = null);
    void OpenInternal(BrowserPage page, bool scrollToUpdates = false);
    (int Total, int WebLoaded, int Sleeping) GetTabSummary();
    void SleepInactiveTabsNow();
    Task InstallUpdateAsync(UpdateInfo update, Action<double>? progress = null);
}
