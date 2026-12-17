using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using SureBrowser.Core.App;

namespace SureBrowser.UiSmoke;

/// <summary>
/// Starts the real App (normal startup) and checks the browser with WebView2.
/// Modes: --blocked (default), --local-tld [timeout], --ui-check, --update-check.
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
        if (args.Length > 0 && args[0] == "--ui-check")
            return RunUiCheck();

        var mode = args.Length > 0 ? args[0] : "--blocked";
        var timeoutSeconds = args.Length > 1 && int.TryParse(args[1], out var parsed) ? parsed : 40;
        var dataDir = Path.Combine(Path.GetTempPath(), "SureBrowserUiSmoke", Guid.NewGuid().ToString("N")[..10]);
        // A fresh label per run, so an earlier smoke run's record on the live network cannot collide.
        var localLabel = "uism" + Guid.NewGuid().ToString("N")[..6];
        var localDomain = localLabel + ".xyz";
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
                var account = await services.Accounts.CreateAccountAsync("Tester", "SmokeTestPass1!");
                if (!account.Success) throw new Exception("account failed: " + account.Message);
                var claim = await services.Hosting.ClaimDomainAsync(localLabel, ".xyz");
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
                window.OpenNewTab("http://" + localDomain + "/");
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
                    string.Equals(u.Host, localDomain, StringComparison.OrdinalIgnoreCase) &&
                    (u.AbsolutePath == "/" || u.AbsolutePath.Length == 0));
                if (entry is not null && summary.WebLoaded >= 1)
                {
                    firstDetail = $"site title=[{window.Title}] loaded={summary.WebLoaded} historyUrl=[{entry.Url}] historyTitle=[{entry.Title}]";
                    step = 1;
                    stepAt = DateTime.UtcNow;
                    window.OpenNewTab("http://" + localDomain + "/nav-away.html");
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
                    window.OpenNewTab("http://" + localDomain + "/missing.html");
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

    /// <summary>Checks UI regressions in dark mode: clipped/scrolling text boxes, dark drop-down text, homepage widget.</summary>
    private static int RunUiCheck()
    {
        var dataDir = Path.Combine(Path.GetTempPath(), "SureBrowserUiCheck", Guid.NewGuid().ToString("N")[..8]);
        Environment.SetEnvironmentVariable("SUREBROWSER_DATA_DIR", dataDir);
        var app = new App();
        app.InitializeComponent();
        var ok = false;
        var detail = "";
        var metrics = "";
        var accountPrompt = "";
        var phase = 0;
        var since = DateTime.UtcNow;
        var finished = false;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };

        void Finish(MainWindow window)
        {
            finished = true;
            timer.Stop();
            try { window.Close(); } catch { }
        }

        void Fail(MainWindow window, string message)
        {
            detail = message;
            Finish(window);
        }

        timer.Tick += (_, _) =>
        {
            if (finished) return;
            try
            {
                if (app.MainWindow is not MainWindow window) return;
                var root = (FrameworkElement)window.Content;
                if (phase == 0)
                {
                    if ((DateTime.UtcNow - since).TotalSeconds < 3) return;
                    var dialog = Application.Current.Windows.OfType<SureBrowser.Views.AccountDialog>().FirstOrDefault();
                    if (dialog is null)
                    {
                        Fail(window, "first-run account prompt did not open");
                        return;
                    }
                    var dialogRoot = (FrameworkElement)dialog.Content;
                    var dialogButtons = dialogRoot is null ? new List<Button>() : FindDescendants<Button>(dialogRoot);
                    if (!dialogButtons.Any(b => b.Name == "CreateButton") || !dialogButtons.Any(b => b.Name == "GuestButton") ||
                        !dialogButtons.Any(b => b.Name == "SignInButton"))
                    {
                        Fail(window, "first-run account prompt is missing create/sign-in/guest controls");
                        return;
                    }
                    accountPrompt = "first-run account prompt OK;";
                    dialog.Close();
                    window.Services.UpdateSettings(s => s.Theme = "Dark");
                    phase = 1;
                    since = DateTime.UtcNow;
                    return;
                }
                if (phase == 1)
                {
                    if ((DateTime.UtcNow - since).TotalMilliseconds < 800) return;
                    window.UpdateLayout();
                    if (FindDescendants<FrameworkElement>(root).Any(e => e.Name == "VolunteerToggleButton"))
                    {
                        Fail(window, "homepage still has the volunteer DNS opt-out widget");
                        return;
                    }
                    window.OpenNewTab("sure://hosting");
                    phase = 2;
                    since = DateTime.UtcNow;
                    return;
                }
                if (phase == 2)
                {
                    if ((DateTime.UtcNow - since).TotalMilliseconds < 900) return;
                    window.UpdateLayout();
                    var all = FindDescendants<FrameworkElement>(root);
                    var domain = all.OfType<TextBox>().FirstOrDefault(t => t.Name == "DomainBox");
                    var combo = all.OfType<ComboBox>().FirstOrDefault(c => c.Name == "TldCombo");
                    var omnibox = all.OfType<TextBox>().FirstOrDefault(t => t.Name == "Omnibox");
                    if (domain is null || combo is null || omnibox is null)
                    {
                        Fail(window, "hosting controls not found");
                        return;
                    }

                    domain.Focus();
                    domain.Text = "pvvvv";
                    window.UpdateLayout();
                    var domainHost = (ScrollViewer)domain.Template.FindName("PART_ContentHost", domain);
                    if (domainHost.ScrollableHeight > 0.1 || domainHost.ViewportHeight < 15 || domainHost.ActualHeight < 30)
                    {
                        Fail(window, $"domain text box can scroll or clip: hostH={domainHost.ActualHeight:F1} viewport={domainHost.ViewportHeight:F1} extent={domainHost.ExtentHeight:F1} scrollableH={domainHost.ScrollableHeight:F1}");
                        return;
                    }

                    omnibox.Text = "my-sure-site.sure/some/long/path/that/scrolls";
                    window.UpdateLayout();
                    var omniboxHost = (ScrollViewer)omnibox.Template.FindName("PART_ContentHost", omnibox);
                    if (omniboxHost.ScrollableHeight > 0.1 || omniboxHost.ViewportHeight < 20)
                    {
                        Fail(window, $"omnibox can scroll vertically: hostH={omniboxHost.ActualHeight:F1} viewport={omniboxHost.ViewportHeight:F1} scrollableH={omniboxHost.ScrollableHeight:F1}");
                        return;
                    }

                    var selectedText = FindDescendants<TextBlock>(combo).FirstOrDefault(t => t.Text == ".sure");
                    if (selectedText?.Foreground is not SolidColorBrush selectedBrush || Luminance(selectedBrush.Color) < 170)
                    {
                        Fail(window, "selected .sure text is too dark for dark mode: " + (selectedText?.Foreground?.ToString() ?? "none"));
                        return;
                    }

                    metrics = $"domain viewport={domainHost.ViewportHeight:F0}/{domainHost.ActualHeight:F0} scrollH={domainHost.ScrollableHeight:F0}; omnibox viewport={omniboxHost.ViewportHeight:F0}/{omniboxHost.ActualHeight:F0} scrollH={omniboxHost.ScrollableHeight:F0}; combo color={selectedBrush.Color}";
                    combo.IsDropDownOpen = true;
                    phase = 3;
                    since = DateTime.UtcNow;
                    return;
                }
                if (phase == 3)
                {
                    if ((DateTime.UtcNow - since).TotalMilliseconds < 500) return;
                    var combo = FindDescendants<ComboBox>(root).FirstOrDefault(c => c.Name == "TldCombo");
                    if (combo is null)
                    {
                        Fail(window, "combo missing");
                        return;
                    }
                    var item = combo.ItemContainerGenerator.ContainerFromIndex(3) as ComboBoxItem;
                    if (item is null)
                    {
                        Fail(window, "dropdown item not generated");
                        return;
                    }
                    var itemText = FindDescendants<TextBlock>(item).FirstOrDefault();
                    var itemBrush = (itemText?.Foreground ?? item.Foreground) as SolidColorBrush;
                    if (itemBrush is null || Luminance(itemBrush.Color) < 170)
                    {
                        Fail(window, "dropdown item text is too dark for dark mode: " + (itemBrush?.Color.ToString() ?? "none"));
                        return;
                    }
                    combo.IsDropDownOpen = false;
                    ok = true;
                    detail = $"{accountPrompt} homepage widget gone; text boxes do not scroll vertically; .sure text and dropdown items are light; {metrics}";
                    Finish(window);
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

    private static double Luminance(Color c) => 0.2126 * c.R + 0.7152 * c.G + 0.0722 * c.B;

    private static List<T> FindDescendants<T>(DependencyObject root) where T : DependencyObject
    {
        var list = new List<T>();
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed) list.Add(typed);
            list.AddRange(FindDescendants<T>(child));
        }
        return list;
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
