using SureBrowser.Core.Dns;

namespace SureBrowser;

public static class UrlNavigator
{
    public const string NotFoundMessage = Pages.NotFound;

    /// <summary>
    /// Turns address bar input into a Sure Browser address. Returns an empty string when the input
    /// is not a URL or does not use a Sure DNS top-level domain. Sure Browser never searches the web.
    /// </summary>
    public static string NormalizeInput(string raw)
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
                "account" or "login" or "signin" or "signup" or "myaccount" => "sure://account",
                "settings" or "about" or "updates" => "sure://settings",
                "history" => "sure://history",
                "favorites" => "sure://favorites",
                "downloads" => "sure://downloads",
                "performance" or "memory" => "sure://performance",
                _ => "",
            };
        }

        if (text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) return "";
            if (!string.IsNullOrEmpty(uri.UserInfo)) return "";
            if (!Domains.TryParseHost(uri.Host, out _)) return "";
            // Sure sites are http inside the encrypted overlay. Never open https or a normal web host.
            return "http://" + text[(text.IndexOf("://", StringComparison.Ordinal) + 3)..];
        }

        if (text.Contains("://", StringComparison.Ordinal) || text.Any(char.IsWhiteSpace)) return "";

        var cut = text.Length;
        foreach (var separator in new[] { '/', '?', '#' })
        {
            var index = text.IndexOf(separator);
            if (index >= 0 && index < cut) cut = index;
        }
        var hostPart = text[..cut];
        if (hostPart.Contains('@')) return "";
        if (!Domains.TryParseHost(hostPart, out _)) return "";
        return "http://" + text;
    }

    public static BrowserPage ParseInternal(string url)
    {
        if (string.IsNullOrWhiteSpace(url) || !url.StartsWith("sure://", StringComparison.OrdinalIgnoreCase)) return BrowserPage.None;
        return url[7..].TrimEnd('/').ToLowerInvariant() switch
        {
            "newtab" or "new-tab" or "home" or "" => BrowserPage.NewTab,
            "hosting" or "sites" or "site-hosting" => BrowserPage.Hosting,
            "account" or "login" or "signin" or "signup" or "myaccount" => BrowserPage.Account,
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
        BrowserPage.Account => "sure://account",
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
        BrowserPage.Account => "Account",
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
