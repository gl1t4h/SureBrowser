using SureBrowser.Core.Security;

namespace SureBrowser.Core.App;

public sealed class BrowserSettings
{
    public string Theme { get; set; } = "System";
    public string SearchEngine { get; set; } = "DuckDuckGo";
    public string Homepage { get; set; } = "sure://newtab";
    public bool RestoreTabs { get; set; } = true;
    public bool ShowFavoritesBar { get; set; } = true;
    public bool VolunteerDnsEnabled { get; set; } = true;
    public string MemorySaverMode { get; set; } = "Balanced";
    public bool AutoCheckUpdates { get; set; } = true;
    public long LastUpdateCheckUtc { get; set; }
}

public sealed class SettingsService
{
    private readonly string _path;

    public BrowserSettings Current { get; private set; }

    public SettingsService(string path)
    {
        _path = path;
        Current = SecureStore.Load<BrowserSettings>(path) ?? new BrowserSettings();
    }

    public void Save(BrowserSettings settings)
    {
        Current = settings;
        SecureStore.Save(_path, settings);
    }
}
