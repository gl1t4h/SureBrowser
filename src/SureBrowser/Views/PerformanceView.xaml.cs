using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace SureBrowser.Views;

public partial class PerformanceView : UserControl
{
    private readonly IBrowserShell _shell;
    private readonly DispatcherTimer _timer;
    private readonly Process _process = Process.GetCurrentProcess();
    private bool _loading;

    public PerformanceView(IBrowserShell shell)
    {
        _shell = shell;
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += (_, _) => Refresh();
        Loaded += (_, _) =>
        {
            _loading = true;
            var mode = _shell.Services.Settings.MemorySaverMode;
            MemoryCombo.SelectedIndex = mode switch { "Off" => 0, "Maximum" => 2, _ => 1 };
            _loading = false;
            Refresh();
            _timer.Start();
        };
        Unloaded += (_, _) => _timer.Stop();
    }

    private static string FormatBytes(long bytes)
    {
        var mb = bytes / (1024.0 * 1024.0);
        return mb >= 1024 ? $"{mb / 1024.0:0.00} GB" : $"{mb:0} MB";
    }

    private void Refresh()
    {
        try
        {
            _process.Refresh();
            WorkingSetText.Text = FormatBytes(_process.WorkingSet64);
            PrivateText.Text = FormatBytes(_process.PrivateMemorySize64);
        }
        catch
        {
        }

        var (total, loaded, sleeping) = _shell.GetTabSummary();
        TabsBigText.Text = $"{total} tab{(total == 1 ? "" : "s")}";
        TabsSubText.Text = $"{loaded} loaded in the engine · {sleeping} sleeping or not loaded yet";

        var mode = _shell.Services.Settings.MemorySaverMode;
        MemorySummaryText.Text = mode switch
        {
            "Off" => "Memory Saver is off. Inactive tabs keep their page memory (hidden tabs still pause).",
            "Maximum" => "Active: inactive tabs sleep after 5 minutes. Best for low memory use.",
            _ => "Active: inactive tabs sleep after 30 minutes.",
        };
    }

    private void MemoryCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        var mode = MemoryCombo.SelectedIndex switch { 0 => "Off", 2 => "Maximum", _ => "Balanced" };
        _shell.Services.UpdateSettings(s => s.MemorySaverMode = mode);
        Refresh();
    }

    private void SleepNow_Click(object sender, RoutedEventArgs e)
    {
        _shell.SleepInactiveTabsNow();
        Refresh();
    }

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Settings);
}
