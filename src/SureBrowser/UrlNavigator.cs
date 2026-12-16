using System.Text.RegularExpressions;

namespace SureBrowser;

public static class UrlNavigator
{
    public static string SearchUrl(string engine, string query)
    {
        var template = engine switch
        {
            "Bing" => "https://www.bing.com/search?q=",
            "Google" => "https://www.google.com/search?q=",
            "Brave" => "https://search.brave.com/search?q=",
            _ => "https://duckduckgo.com/?q=",
        };
        return template + Uri.EscapeDataString(query);
    }

    public static string NormalizeInput(string raw, string searchEngine, Func<string, bool>? isSureHost = null)
    {
        var text = (raw ?? "").Trim();
        if (text.Length == 0) return "sure://newtab";

        if (text.StartsWith("sure://", StringComparison.OrdinalIgnoreCase))
        {
            var rest = text[7..].TrimEnd('/').ToLowerInvariant();
            return rest switch
            {
                "newtab" or "new-tab" or "home" or "" => "sure://newtab",
                "hosting" or "sites" or "site-hosting" => "sure://hosting",
                "settings" or "about" or "updates" => "sure://settings",
                "history" => "sure://history",
                "favorites" => "sure://favorites",
                "downloads" => "sure://downloads",
                "performance" or "memory" => "sure://performance",
                _ => "sure://newtab",
            };
        }

        if (text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (Uri.TryCreate(text, UriKind.Absolute, out var uri) &&
                (uri.Host.EndsWith(".sure", StringComparison.OrdinalIgnoreCase) || (isSureHost?.Invoke(uri.Host) ?? false)))
                return "http://" + text[(text.IndexOf("://", StringComparison.Ordinal) + 3)..];
            return text;
        }

        if (text.Any(char.IsWhiteSpace)) return SearchUrl(searchEngine, text);

        var slash = text.IndexOf('/');
        var hostPart = slash >= 0 ? text[..slash] : text;
        var hostLower = hostPart.ToLowerInvariant();
        if (hostLower.EndsWith(".sure", StringComparison.OrdinalIgnoreCase) || string.Equals(hostLower, "sure", StringComparison.OrdinalIgnoreCase) ||
            (isSureHost is not null && isSureHost(hostPart)))
            return "http://" + text;

        if (hostLower.StartsWith("localhost", StringComparison.Ordinal) ||
            hostLower.StartsWith("127.0.0.1", StringComparison.Ordinal) ||
            hostLower.StartsWith("[::1]", StringComparison.Ordinal) ||
            Regex.IsMatch(hostLower, @"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$"))
            return "http://" + text;

        if (hostPart.Contains('.') && !hostPart.EndsWith('.'))
            return "https://" + text;

        return SearchUrl(searchEngine, text);
    }

    public static BrowserPage ParseInternal(string url)
    {
        if (string.IsNullOrWhiteSpace(url) || !url.StartsWith("sure://", StringComparison.OrdinalIgnoreCase)) return BrowserPage.None;
        return url[7..].TrimEnd('/').ToLowerInvariant() switch
        {
            "newtab" or "new-tab" or "home" or "" => BrowserPage.NewTab,
            "hosting" or "sites" or "site-hosting" => BrowserPage.Hosting,
            "settings" or "about" or "updates" => BrowserPage.Settings,
            "history" => BrowserPage.History,
            "favorites" => BrowserPage.Favorites,
            "downloads" => BrowserPage.Downloads,
            "performance" or "memory" => BrowserPage.Performance,
            _ => BrowserPage.None,
        };
    }

    public static string InternalUrl(BrowserPage page) => page switch
    {
        BrowserPage.NewTab => "sure://newtab",
        BrowserPage.Hosting => "sure://hosting",
        BrowserPage.Settings => "sure://settings",
        BrowserPage.History => "sure://history",
        BrowserPage.Favorites => "sure://favorites",
        BrowserPage.Downloads => "sure://downloads",
        BrowserPage.Performance => "sure://performance",
        _ => "sure://newtab",
    };

    public static string InternalTitle(BrowserPage page) => page switch
    {
        BrowserPage.NewTab => "New tab",
        BrowserPage.Hosting => "Site Hosting",
        BrowserPage.Settings => "Settings",
        BrowserPage.History => "History",
        BrowserPage.Favorites => "Favorites",
        BrowserPage.Downloads => "Downloads",
        BrowserPage.Performance => "Performance",
        _ => "Sure Browser",
    };

    public static bool IsWebUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

    public static string FriendlyHost(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri)) return uri.Host;
        return url;
    }
}
