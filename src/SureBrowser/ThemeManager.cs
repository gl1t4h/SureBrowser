using System.Windows;
using Microsoft.Win32;

namespace SureBrowser;

public static class ThemeManager
{
    public static bool IsDark { get; private set; }

    public static void Apply(string theme)
    {
        var dark = theme.Equals("Dark", StringComparison.OrdinalIgnoreCase) ||
                   (theme.Equals("System", StringComparison.OrdinalIgnoreCase) && IsSystemDark());
        var source = new Uri(dark ? "pack://application:,,,/SureBrowser;component/Themes/Dark.xaml" : "pack://application:,,,/SureBrowser;component/Themes/Light.xaml", UriKind.Absolute);
        var dict = new ResourceDictionary { Source = source };
        var merged = Application.Current.Resources.MergedDictionaries;
        if (merged.Count > 0) merged[0] = dict;
        else merged.Add(dict);
        IsDark = dark;
    }

    private static bool IsSystemDark()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int value && value == 0;
        }
        catch
        {
            return false;
        }
    }
}
