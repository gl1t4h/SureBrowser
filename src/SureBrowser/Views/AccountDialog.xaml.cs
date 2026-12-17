using System.Windows;

namespace SureBrowser.Views;

/// <summary>First-run prompt shown when no account session exists on this PC.</summary>
public partial class AccountDialog : Window
{
    public AccountDialog(IBrowserShell shell)
    {
        InitializeComponent();
        Host.Content = new AccountView(shell, onFinished: Close);
    }
}
