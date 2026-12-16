using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Threading;
using SureBrowser.Core.App;

namespace SureBrowser.UiSmoke;

/// <summary>
/// Starts the real App (normal startup) and checks the browser with WebView2.
/// Modes: --blocked (default), --local-tld [timeout], --update-check.
/// Uses a temporary data folder and private WebView2 profile.
/// </summary>
internal static class Program
{
    private const string NotFound = "Cannot find records for the URL";

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--update-check")
            return CheckUpdatesFromGitHub().GetAwaiter().GetResult();

        var mode = args.Length > 0 ? args[0] : "--blocked";
        var timeoutSeconds = args.Length > 1 && int.TryParse(args[1], out var parsed) ? parsed : 40;
        var dataDir = Path.Combine(Path.GetTempPath(), "SureBrowserUiSmoke", Guid.NewGuid().ToString("N")[..10]);
        Environment.SetEnvironmentVariable("SUREBROWSER_DATA_DIR", dataDir);

        var app = new App();
        app.InitializeComponent();

        var ok = false;
        var detail = "";
        var started = DateTime.UtcNow;
        var deadline = started.AddSeconds(timeoutSeconds);
        var navigated = false;
        var setupStarted = false;
        var finished = false;
        var step = 0;
        var stepAt = DateTime.UtcNow;
        var firstDetail = "";
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };

        void Finish(MainWindow window)
        {
            finished = true;
            timer.Stop();
            try { window.Close(); } catch { }
        }

        async Task SetupLocalTldAsync(MainWindow window, AppServices services)
        {
            try
            {
                var claim = await services.Hosting.ClaimDomainAsync("uismoke", ".xyz");
                if (!claim.Success || claim.Site is null) throw new Exception("claim failed: " + claim.Message);
                var siteDir = Path.Combine(dataDir, "site");
                Directory.CreateDirectory(siteDir);
                File.WriteAllText(Path.Combine(siteDir, "index.html"),
                    "<!doctype html><html><head><title>Smoke UI Site</title></head><body><h1>Smoke UI TLD site works</h1></body></html>");
                File.WriteAllText(Path.Combine(siteDir, "nav-away.html"),
                    "<!doctype html><html><head><title>Leaving site</title></head><body><p>Leaving the Sure site...</p>" +
                    "<script>setTimeout(function(){ location.href = 'https://example.com/'; }, 300);</script></body></html>");
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                var update = services.Hosting.UpdateSite(claim.Site.Id, siteDir, "", port);
                if (!update.Success) throw new Exception("update failed: " + update.Message);
                var start = await services.Hosting.StartSiteAsync(claim.Site.Id);
                if (!start.Success) throw new Exception("start failed: " + start.Message);
                window.OpenNewTab("http://uismoke.xyz/");
            }
            catch (Exception ex)
            {
                detail = "SETUP EXCEPTION " + ex.Message;
                Finish(window);
            }
        }

        timer.Tick += (_, _) =>
        {
            if (finished) return;
            try
            {
                if (app.MainWindow is not MainWindow window) return;
                var services = window.Services;
                if (!navigated)
                {
                    if ((DateTime.UtcNow - started).TotalSeconds < 3) return;
                    navigated = true;
                    if (mode == "--local-tld")
                    {
                        if (!setupStarted)
                        {
                            setupStarted = true;
                            _ = SetupLocalTldAsync(window, services);
                        }
                        return;
                    }
                    step = 1;
                    stepAt = DateTime.UtcNow;
                    window.OpenNewTab("cat pictures");
                    return;
                }

                if (mode == "--local-tld")
                {
                    TickLocalTld(window, services);
                    return;
                }
                TickBlocked(window, services);
            }
            catch (Exception ex)
            {
                detail = "EXCEPTION " + ex.GetType().Name + ": " + ex.Message;
                finished = true;
                timer.Stop();
                try { app.MainWindow?.Close(); } catch { }
            }
        };

        void TickLocalTld(MainWindow window, AppServices services)
        {
            var summary = window.GetTabSummary();
            var entries = services.History.Entries;
            if (step == 0)
            {
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    string.Equals(u.Host, "uismoke.xyz", StringComparison.OrdinalIgnoreCase) &&
                    (u.AbsolutePath == "/" || u.AbsolutePath.Length == 0));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    firstDetail = $"site title=[{window.Title}] loaded={summary.WebLoaded} historyUrl=[{entry.Url}] historyTitle=[{entry.Title}]";
                    step = 1;
                    stepAt = DateTime.UtcNow;
                    window.OpenNewTab("http://uismoke.xyz/nav-away.html");
                    return;
                }
            }
            else if (step == 1)
            {
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    u.Host.Contains("example.com", StringComparison.OrdinalIgnoreCase));
                if (entry is not null)
                {
                    if (!entry.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                        entry.Title.Contains("Example Domain", StringComparison.OrdinalIgnoreCase) ||
                        !window.Title.StartsWith(NotFound, StringComparison.Ordinal))
                    {
                        detail = $"link to example.com escaped the Sure network: historyTitle=[{entry.Title}] windowTitle=[{window.Title}]";
                        Finish(window);
                        return;
                    }
                    step = 2;
                    stepAt = DateTime.UtcNow;
                    window.OpenNewTab("http://uismoke.xyz/missing.html");
                    return;
                }
            }
            else if (step == 2)
            {
                var entry = entries.FirstOrDefault(e => e.Url.EndsWith("/missing.html", StringComparison.OrdinalIgnoreCase));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    if (!entry.Title.StartsWith("Page not found", StringComparison.OrdinalIgnoreCase) ||
                        window.ActiveErrorText is not null ||
                        !window.Title.StartsWith("Page not found", StringComparison.OrdinalIgnoreCase))
                    {
                        detail = $"hosted 404 page did not display: historyTitle=[{entry.Title}] error=[{window.ActiveErrorText}] windowTitle=[{window.Title}]";
                        Finish(window);
                        return;
                    }
                    ok = true;
                    detail = $"{firstDetail} | link to example.com blocked with \"{NotFound}\" | hosted 404 page shown: title=[{window.Title}]";
                    Finish(window);
                    return;
                }
            }
            if (DateTime.UtcNow >= deadline)
            {
                detail = $"timeout at step {step}: title=[{window.Title}] error=[{window.ActiveErrorText}] url=[{window.ActiveUrl}] loaded={summary.WebLoaded} history={entries.Count}";
                Finish(window);
            }
        }

        void TickBlocked(MainWindow window, AppServices services)
        {
            var summary = window.GetTabSummary();
            var entries = services.History.Entries;

            if (step == 1)
            {
                if ((DateTime.UtcNow - stepAt).TotalMilliseconds < 700) return;
                if (window.ActiveErrorText != NotFound || !window.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                    window.ActiveUrl != "cat pictures")
                {
                    detail = $"invalid words were not blocked: error=[{window.ActiveErrorText}] title=[{window.Title}] url=[{window.ActiveUrl}]";
                    Finish(window);
                    return;
                }
                if (entries.Any(e => e.Title.Contains("cat pictures", StringComparison.OrdinalIgnoreCase)))
                {
                    detail = "invalid words reached history";
                    Finish(window);
                    return;
                }
                step = 2;
                stepAt = DateTime.UtcNow;
                window.OpenNewTab("https://example.com/");
                return;
            }
            if (step == 2)
            {
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    u.Host.Contains("example.com", StringComparison.OrdinalIgnoreCase));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    if (!entry.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                        entry.Title.Contains("Example Domain", StringComparison.OrdinalIgnoreCase) ||
                        !window.Title.StartsWith(NotFound, StringComparison.Ordinal))
                    {
                        detail = $"example.com was not blocked: historyTitle=[{entry.Title}] windowTitle=[{window.Title}]";
                        Finish(window);
                        return;
                    }
                    // Type an invalid address into the already-loaded tab (same path as the omnibox).
                    step = 3;
                    stepAt = DateTime.UtcNow;
                    window.NavigateActive("this is not a url");
                    return;
                }
                if (entry is not null && entry.Title.Contains("Example Domain", StringComparison.OrdinalIgnoreCase))
                {
                    detail = "example.com loaded the real page";
                    Finish(window);
                    return;
                }
            }
            else if (step == 3)
            {
                if ((DateTime.UtcNow - stepAt).TotalMilliseconds < 1200) return;
                if (window.ActiveErrorText != NotFound || !window.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                    window.ActiveUrl != "this is not a url")
                {
                    detail = $"NavigateActive invalid input lost the message: error=[{window.ActiveErrorText}] title=[{window.Title}] url=[{window.ActiveUrl}]";
                    Finish(window);
                    return;
                }
                step = 4;
                stepAt = DateTime.UtcNow;
                window.OpenNewTab("https://example.org/");
                return;
            }
            else if (step == 4)
            {
                if ((DateTime.UtcNow - stepAt).TotalMilliseconds < 1200) return;
                var orgBlocked = entries.All(e => !e.Url.Contains("example.org", StringComparison.OrdinalIgnoreCase));
                if (window.ActiveErrorText != NotFound || !orgBlocked || !window.Title.StartsWith(NotFound, StringComparison.Ordinal))
                {
                    detail = $"example.org was not blocked natively: error=[{window.ActiveErrorText}] title=[{window.Title}] historyHasOrg={!orgBlocked}";
                    Finish(window);
                    return;
                }
                step = 5;
                stepAt = DateTime.UtcNow;
                window.OpenNewTab("http://unclaimed-smoke.sure/");
                return;
            }
            else if (step == 5)
            {
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    u.Host.Contains("unclaimed-smoke.sure", StringComparison.OrdinalIgnoreCase));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    if (!entry.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                        !window.Title.StartsWith(NotFound, StringComparison.Ordinal))
                    {
                        detail = $"unclaimed .sure name did not show the message: historyTitle=[{entry.Title}] windowTitle=[{window.Title}]";
                        Finish(window);
                        return;
                    }
                    step = 6;
                    stepAt = DateTime.UtcNow;
                    window.NavigateActive("http://second-unclaimed.sure/");
                    return;
                }
            }
            else if (step == 6)
            {
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    u.Host.Contains("second-unclaimed.sure", StringComparison.OrdinalIgnoreCase));
                if (entry is not null)
                {
                    if (!entry.Title.StartsWith(NotFound, StringComparison.Ordinal) ||
                        !window.Title.StartsWith(NotFound, StringComparison.Ordinal))
                    {
                        detail = $"typed unclaimed URL did not show the message: historyTitle=[{entry.Title}] windowTitle=[{window.Title}]";
                        Finish(window);
                        return;
                    }
                    ok = true;
                    detail = $"blocked words, example.com, NavigateActive invalid input, example.org, typed and opened unclaimed .sure with \"{NotFound}\"; tabs={window.GetTabSummary().Total} history={entries.Count}";
                    Finish(window);
                    return;
                }
            }

            if (DateTime.UtcNow >= deadline)
            {
                detail = $"timeout at step {step}: title=[{window.Title}] error=[{window.ActiveErrorText}] url=[{window.ActiveUrl}] loaded={summary.WebLoaded} history={entries.Count}";
                Finish(window);
            }
        }

        timer.Start();
        var exitCode = app.Run();
        timer.Stop();
        try { if (Directory.Exists(dataDir)) Directory.Delete(dataDir, recursive: true); } catch { }

        if (string.IsNullOrEmpty(detail)) detail = $"app exited with code {exitCode} before the check finished";
        Console.WriteLine((ok ? "PASS " : "FAIL ") + detail);
        return ok ? 0 : 2;
    }

    private static async Task<int> CheckUpdatesFromGitHub()
    {
        try
        {
            var older = await new UpdateService("0.9.0").CheckAsync();
            var u = older.Update;
            Console.WriteLine($"older: success={older.CheckSucceeded} available={older.UpdateAvailable} version={u?.Version} tag={u?.Tag} url={u?.MsiUrl} sha={u?.Sha256} size={u?.Size} msg={older.Message}");
            var current = await new UpdateService(AppServices.AppVersion).CheckAsync();
            Console.WriteLine($"current({AppServices.AppVersion}): success={current.CheckSucceeded} available={current.UpdateAvailable} msg={current.Message}");
            var ok = older.CheckSucceeded && older.UpdateAvailable && u is not null &&
                     string.Equals(u.Version, AppServices.AppVersion, StringComparison.OrdinalIgnoreCase) &&
                     u.MsiUrl.StartsWith("https://github.com/gl1t4h/SureBrowser/releases/download/", StringComparison.OrdinalIgnoreCase) &&
                     u.Sha256.Length == 64 && u.Size > 0 &&
                     current.CheckSucceeded && !current.UpdateAvailable;
            Console.WriteLine(ok ? "PASS update check" : "FAIL update check");
            return ok ? 0 : 2;
        }
        catch (Exception ex)
        {
            Console.WriteLine("FAIL update check exception: " + ex.Message);
            return 2;
        }
    }
}
