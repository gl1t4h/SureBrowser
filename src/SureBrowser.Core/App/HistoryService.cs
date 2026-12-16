using SureBrowser.Core.Security;

namespace SureBrowser.Core.App;

public sealed class HistoryEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Url { get; set; } = "";
    public string Title { get; set; } = "";
    public long VisitedAtUtc { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    public string FaviconBase64 { get; set; } = "";
}

/// <summary>Browsing history stored encrypted with Windows DPAPI. It is never sent anywhere.</summary>
public sealed class HistoryService
{
    private readonly string _path;
    private readonly List<HistoryEntry> _entries;
    private const int MaxEntries = 400;

    public event Action? Changed;

    public HistoryService(string path)
    {
        _path = path;
        _entries = SecureStore.Load<List<HistoryEntry>>(path) ?? new List<HistoryEntry>();
    }

    public IReadOnlyList<HistoryEntry> Entries
    {
        get
        {
            lock (_entries) return _entries.OrderByDescending(e => e.VisitedAtUtc).Select(Clone).ToList();
        }
    }

    public void Add(string url, string title, string? faviconBase64 = null)
    {
        if (string.IsNullOrWhiteSpace(url) || !IsWebUrl(url)) return;
        lock (_entries)
        {
            var existing = _entries.FirstOrDefault(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
            if (existing is not null) _entries.Remove(existing);
            _entries.Add(new HistoryEntry
            {
                Url = url,
                Title = string.IsNullOrWhiteSpace(title) ? url : title,
                VisitedAtUtc = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                FaviconBase64 = faviconBase64 ?? existing?.FaviconBase64 ?? "",
            });
            if (_entries.Count > MaxEntries)
                _entries.RemoveRange(0, _entries.Count - MaxEntries);
            Save();
        }
        Changed?.Invoke();
    }

    public void UpdateTitleAndFavicon(string url, string title, string? faviconBase64)
    {
        if (string.IsNullOrWhiteSpace(url)) return;
        var changed = false;
        lock (_entries)
        {
            var entry = _entries.FirstOrDefault(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
            if (entry is not null)
            {
                if (!string.IsNullOrWhiteSpace(title) && entry.Title != title) { entry.Title = title; changed = true; }
                if (!string.IsNullOrEmpty(faviconBase64) && entry.FaviconBase64 != faviconBase64) { entry.FaviconBase64 = faviconBase64; changed = true; }
                if (changed) Save();
            }
        }
        if (changed) Changed?.Invoke();
    }

    public IReadOnlyList<HistoryEntry> Search(string query)
    {
        var all = Entries;
        if (string.IsNullOrWhiteSpace(query)) return all;
        var q = query.Trim();
        return all.Where(e => e.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                              e.Url.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    public void Remove(string id)
    {
        lock (_entries)
        {
            var removed = _entries.RemoveAll(e => e.Id == id) > 0;
            if (removed) Save();
        }
        Changed?.Invoke();
    }

    public void Clear()
    {
        lock (_entries)
        {
            _entries.Clear();
            Save();
        }
        Changed?.Invoke();
    }

    private static bool IsWebUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    private void Save()
    {
        try { SecureStore.Save(_path, _entries); } catch (IOException) { }
    }

    private static HistoryEntry Clone(HistoryEntry e) => new()
    {
        Id = e.Id, Url = e.Url, Title = e.Title, VisitedAtUtc = e.VisitedAtUtc, FaviconBase64 = e.FaviconBase64,
    };
}

public sealed class FavoriteEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Title { get; set; } = "";
    public string Url { get; set; } = "";
    public long AddedAtUtc { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    public string FaviconBase64 { get; set; } = "";
}

/// <summary>Favorites stored encrypted with Windows DPAPI.</summary>
public sealed class FavoritesService
{
    private readonly string _path;
    private readonly List<FavoriteEntry> _entries;
    private const int MaxEntries = 150;

    public event Action? Changed;

    public FavoritesService(string path)
    {
        _path = path;
        _entries = SecureStore.Load<List<FavoriteEntry>>(path) ?? new List<FavoriteEntry>();
    }

    public IReadOnlyList<FavoriteEntry> Entries
    {
        get
        {
            lock (_entries) return _entries.Select(Clone).ToList();
        }
    }

    public bool IsFavorite(string url)
    {
        lock (_entries) return _entries.Any(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
    }

    public FavoriteEntry? Find(string url)
    {
        lock (_entries)
        {
            var e = _entries.FirstOrDefault(x => string.Equals(x.Url, url, StringComparison.OrdinalIgnoreCase));
            return e is null ? null : Clone(e);
        }
    }

    public void AddOrUpdate(string url, string title, string? faviconBase64 = null)
    {
        if (string.IsNullOrWhiteSpace(url)) return;
        lock (_entries)
        {
            var existing = _entries.FirstOrDefault(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                if (!string.IsNullOrWhiteSpace(title)) existing.Title = title;
                if (!string.IsNullOrEmpty(faviconBase64)) existing.FaviconBase64 = faviconBase64;
            }
            else
            {
                _entries.Insert(0, new FavoriteEntry
                {
                    Url = url,
                    Title = string.IsNullOrWhiteSpace(title) ? url : title,
                    FaviconBase64 = faviconBase64 ?? "",
                });
                if (_entries.Count > MaxEntries) _entries.RemoveRange(MaxEntries, _entries.Count - MaxEntries);
            }
            Save();
        }
        Changed?.Invoke();
    }

    public void UpdateMeta(string url, string title, string? faviconBase64)
    {
        lock (_entries)
        {
            var existing = _entries.FirstOrDefault(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase));
            if (existing is null) return;
            var changed = false;
            if (!string.IsNullOrWhiteSpace(title) && existing.Title != title) { existing.Title = title; changed = true; }
            if (!string.IsNullOrEmpty(faviconBase64) && existing.FaviconBase64 != faviconBase64) { existing.FaviconBase64 = faviconBase64; changed = true; }
            if (changed) Save();
            if (!changed) return;
        }
        Changed?.Invoke();
    }

    public void RemoveByUrl(string url)
    {
        lock (_entries)
        {
            var removed = _entries.RemoveAll(e => string.Equals(e.Url, url, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed) Save();
            if (!removed) return;
        }
        Changed?.Invoke();
    }

    public void Remove(string id)
    {
        lock (_entries)
        {
            var removed = _entries.RemoveAll(e => e.Id == id) > 0;
            if (removed) Save();
            if (!removed) return;
        }
        Changed?.Invoke();
    }

    public void Clear()
    {
        lock (_entries)
        {
            _entries.Clear();
            Save();
        }
        Changed?.Invoke();
    }

    private void Save()
    {
        try { SecureStore.Save(_path, _entries); } catch (IOException) { }
    }

    private static FavoriteEntry Clone(FavoriteEntry e) => new()
    {
        Id = e.Id, Title = e.Title, Url = e.Url, AddedAtUtc = e.AddedAtUtc, FaviconBase64 = e.FaviconBase64,
    };
}
