using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SureBrowser.Views;

public partial class AccountView : UserControl
{
    private readonly IBrowserShell _shell;
    private readonly Action? _onFinished;
    private bool _busy;

    public AccountView(IBrowserShell shell, Action? onFinished = null)
    {
        _shell = shell;
        _onFinished = onFinished;
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Accounts.Changed += OnAccountChanged;
        _shell.Services.Platform.Changed += OnPlatformChanged;
        RefreshState();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Accounts.Changed -= OnAccountChanged;
        _shell.Services.Platform.Changed -= OnPlatformChanged;
    }

    private void OnPlatformChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(RefreshState); return; }
        RefreshState();
    }

    private void OnAccountChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(RefreshState); return; }
        RefreshState();
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void RefreshState()
    {
        var accounts = _shell.Services.Accounts;
        if (accounts.IsSignedIn)
        {
            StatusTitle.Text = "Signed in as " + accounts.Username;
            HostingButton.Content = "Go to Site Hosting";
            SignOutButton.Visibility = Visibility.Visible;
            AuthCard.Visibility = Visibility.Collapsed;
            if (accounts.IsCurrentUserBanned(out var banReason))
            {
                StatusDetail.Text = banReason + " Banned accounts cannot claim domains.";
                StatusDetail.Foreground = Res("DangerBrush");
                StatusTitle.Foreground = Res("DangerBrush");
            }
            else
            {
                StatusDetail.Text = "This account can claim and host domains. Account ID: " + accounts.AccountId;
                StatusDetail.Foreground = Res("TextSecondaryBrush");
                StatusTitle.Foreground = Res("TextBrush");
            }
        }
        else
        {
            StatusTitle.Text = "You are browsing as a guest";
            StatusTitle.Foreground = Res("TextBrush");
            StatusDetail.Text = "Guests can open Sure sites. Create an account or sign in to claim domains and host sites.";
            StatusDetail.Foreground = Res("TextSecondaryBrush");
            HostingButton.Content = "Site Hosting";
            SignOutButton.Visibility = Visibility.Collapsed;
            AuthCard.Visibility = Visibility.Visible;
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        CreateButton.IsEnabled = !busy;
        SignInButton.IsEnabled = !busy;
        GuestButton.IsEnabled = !busy;
        UsernameBox.IsEnabled = !busy;
        PasswordBox.IsEnabled = !busy;
        ConfirmBox.IsEnabled = !busy;
    }

    private void ShowFormStatus(string text, bool error, bool success = false)
    {
        FormStatusText.Text = text;
        FormStatusText.Foreground = Res(error ? "DangerBrush" : success ? "SuccessBrush" : "TextSecondaryBrush");
    }

    private async Task CreateAsync()
    {
        if (_busy) return;
        var username = UsernameBox.Text.Trim();
        var password = PasswordBox.Password;
        if (!string.Equals(password, ConfirmBox.Password, StringComparison.Ordinal))
        {
            ShowFormStatus("The two passwords do not match.", true);
            return;
        }
        SetBusy(true);
        ShowFormStatus("Creating your encrypted account on Sure relays…", false);
        try
        {
            var result = await _shell.Services.Accounts.CreateAccountAsync(username, password);
            ShowFormStatus(result.Message, !result.Success, result.Success);
            if (result.Success)
            {
                PasswordBox.Clear();
                ConfirmBox.Clear();
                RefreshState();
                _onFinished?.Invoke();
            }
        }
        catch (Exception ex)
        {
            ShowFormStatus("Could not create the account: " + ex.Message, true);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task SignInAsync()
    {
        if (_busy) return;
        SetBusy(true);
        ShowFormStatus("Signing in and checking Sure relays…", false);
        try
        {
            var result = await _shell.Services.Accounts.SignInAsync(UsernameBox.Text.Trim(), PasswordBox.Password);
            ShowFormStatus(result.Message, !result.Success, result.Success);
            if (result.Success)
            {
                PasswordBox.Clear();
                ConfirmBox.Clear();
                RefreshState();
                _onFinished?.Invoke();
            }
        }
        catch (Exception ex)
        {
            ShowFormStatus("Could not sign in: " + ex.Message, true);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void CreateButton_Click(object sender, RoutedEventArgs e) => await CreateAsync();

    private async void SignInButton_Click(object sender, RoutedEventArgs e) => await SignInAsync();

    private void GuestButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        _shell.Services.Accounts.ContinueAsGuest();
        RefreshState();
        _onFinished?.Invoke();
    }

    private void SignOutButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        _shell.Services.Accounts.SignOut();
        ShowFormStatus("Signed out. You are browsing as a guest.", false);
        RefreshState();
    }

    private void HostingButton_Click(object sender, RoutedEventArgs e)
    {
        _shell.OpenInternal(BrowserPage.Hosting);
        _onFinished?.Invoke();
    }
}
