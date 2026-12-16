using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Threading;

namespace SureBrowser.UiSmoke;

/// <summary>
/// Starts the real App (normal startup), opens a tab to a URL through WebView2, and checks that
/// the page loaded and reached encrypted history. Uses a temporary data folder and private profile.
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var localTld = args.Length > 0 && args[0] == "--local-tld";
        var url = localTld ? "http://uismoke.xyz/" : (args.Length > 0 ? args[0] : "https://example.com/");
        var timeoutSeconds = args.Length > 1 && int.TryParse(args[1], out var parsed) ? parsed : 40;
        var dataDir = Path.Combine(Path.GetTempPath(), "SureBrowserUiSmoke", Guid.NewGuid().ToString("N")[..10]);
        Environment.SetEnvironmentVariable("SUREBROWSER_DATA_DIR", dataDir);

        var app = new App();
        app.InitializeComponent();

        var ok = false;
        var detail = "";
        Uri? target = null;
        Uri.TryCreate(url, UriKind.Absolute, out target);
        var host = target?.Host ?? "";
        var started = DateTime.UtcNow;
        var deadline = started.AddSeconds(timeoutSeconds);
        var navigated = false;
        var setupStarted = false;
        var finished = false;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };

        async Task SetupLocalAsync(MainWindow window, AppServices services)
        {
            try
            {
                var claim = await services.Hosting.ClaimDomainAsync("uismoke", ".xyz");
                if (!claim.Success || claim.Site is null) throw new Exception("claim failed: " + claim.Message);
                var siteDir = Path.Combine(dataDir, "site");
                Directory.CreateDirectory(siteDir);
                File.WriteAllText(Path.Combine(siteDir, "index.html"), "<!doctype html><html><head><title>Smoke UI Site</title></head><body><h1>Smoke UI TLD site works</h1></body></html>");
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                var update = services.Hosting.UpdateSite(claim.Site.Id, siteDir, "", port);
                if (!update.Success) throw new Exception("update failed: " + update.Message);
                var start = await services.Hosting.StartSiteAsync(claim.Site.Id);
                if (!start.Success) throw new Exception("start failed: " + start.Message);
                window.OpenNewTab(url);
            }
            catch (Exception ex)
            {
                detail = "SETUP EXCEPTION " + ex.Message;
                finished = true;
                timer.Stop();
                try { window.Close(); } catch { }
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
                    if (localTld)
                    {
                        if (!setupStarted)
                        {
                            setupStarted = true;
                            _ = SetupLocalAsync(window, services);
                        }
                        return;
                    }
                    window.OpenNewTab(url);
                    return;
                }

                var summary = window.GetTabSummary();
                var entries = services.History.Entries;
                var entry = entries.FirstOrDefault(e =>
                    Uri.TryCreate(e.Url, UriKind.Absolute, out var u) &&
                    string.Equals(u.Host, host, StringComparison.OrdinalIgnoreCase));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    ok = true;
                    detail = $"title=[{window.Title}] tabs={summary.Total} loaded={summary.WebLoaded} sleeping={summary.Sleeping} " +
                             $"historyUrl=[{entry.Url}] historyTitle=[{entry.Title}]";
                    finished = true;
                    timer.Stop();
                    window.Close();
                    return;
                }

                if (DateTime.UtcNow >= deadline)
                {
                    detail = $"timeout title=[{window.Title}] tabs={summary.Total} loaded={summary.WebLoaded} sleeping={summary.Sleeping} history={entries.Count}";
                    finished = true;
                    timer.Stop();
                    window.Close();
                }
            }
            catch (Exception ex)
            {
                detail = "EXCEPTION " + ex.GetType().Name + ": " + ex.Message;
                finished = true;
                timer.Stop();
                try { app.MainWindow?.Close(); } catch { }
            }
        };
        timer.Start();
        var exitCode = app.Run();
        timer.Stop();
        try { if (Directory.Exists(dataDir)) Directory.Delete(dataDir, recursive: true); } catch { }

        if (string.IsNullOrEmpty(detail)) detail = $"app exited with code {exitCode} before the check finished";
        Console.WriteLine((ok ? "PASS " : "FAIL ") + detail);
        return ok ? 0 : 2;
    }
}
