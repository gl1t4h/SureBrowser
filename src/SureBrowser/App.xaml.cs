using System.Windows;
using System.Windows.Threading;

namespace SureBrowser;

public partial class App : Application
{
    private AppServices? _services;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        try
        {
            _services = AppServices.Create();
            ThemeManager.Apply(_services.Settings.Theme);
            var window = new MainWindow(_services);
            MainWindow = window;
            window.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "Sure Browser could not start.\n\n" + ex.Message,
                "Sure Browser",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private static void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Keep the browser alive on unexpected UI errors, and show a short message instead of closing.
        MessageBox.Show(
            "Sure Browser found an unexpected problem, but it is still running.\n\n" + e.Exception.Message,
            "Sure Browser",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
        e.Handled = true;
    }
}
