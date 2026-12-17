using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Hosting;

namespace SureBrowser.Views;

public partial class HostingView : UserControl
{
    private sealed class SiteCardUi
    {
        public string SiteId = "";
        public string Domain = "";
        public TextBox FolderBox = null!;
        public TextBox PortBox = null!;
        public TextBox CommandBox = null!;
        public Button PickButton = null!;
        public Button SaveButton = null!;
        public Button StartButton = null!;
        public Button StopButton = null!;
        public Button OpenButton = null!;
        public Border StatusPill = null!;
        public TextBlock StatusPillText = null!;
        public TextBlock StatusText = null!;
        public TextBlock DetailText = null!;
        public TextBlock LogText = null!;
    }

    private readonly IBrowserShell _shell;
    private readonly DispatcherTimer _timer;
    private readonly List<SiteCardUi> _cards = new();
    private readonly Dictionary<string, (string Text, bool IsError)> _messages = new();
    private readonly HashSet<string> _busySites = new();
    private bool _claimBusy;

    public HostingView(IBrowserShell shell)
    {
        _shell = shell;
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => RefreshDynamicState();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Hosting.SitesChanged += OnSitesChanged;
        _shell.Services.Accounts.Changed += OnAccountsChanged;
        RebuildSites();
        _timer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _shell.Services.Hosting.SitesChanged -= OnSitesChanged;
        _shell.Services.Accounts.Changed -= OnAccountsChanged;
        _timer.Stop();
    }

    private void OnAccountsChanged()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(RefreshDynamicState); return; }
        RefreshDynamicState();
    }

    private void OnSitesChanged()
    {
        Dispatcher.BeginInvoke(RebuildSites);
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void RebuildSites()
    {
        _cards.Clear();
        SitesPanel.Children.Clear();
        var sites = _shell.Services.Hosting.Sites;
        if (sites.Count == 0)
        {
            var empty = new Border
            {
                Style = (Style)FindResource("Card"),
                Padding = new Thickness(22),
                Child = new TextBlock
                {
                    Text = "No domains yet. Claim one above, then choose your website files and start hosting.",
                    FontSize = 13,
                    Foreground = Res("TextSecondaryBrush"),
                    TextWrapping = TextWrapping.Wrap,
                },
            };
            SitesPanel.Children.Add(empty);
            return;
        }
        foreach (var site in sites)
        {
            var card = BuildCard(site);
            _cards.Add(card);
            SitesPanel.Children.Add(CreateCardBorder(card));
        }
        RefreshDynamicState();
    }

    private Border CreateCardBorder(SiteCardUi card) => (Border)card.StatusPill.Tag!;

    private SiteCardUi BuildCard(HostedSite site)
    {
        var card = new SiteCardUi { SiteId = site.Id, Domain = site.Domain };

        var root = new StackPanel();

        // Header
        var header = new Grid();
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var iconBorder = new Border
        {
            Width = 42, Height = 42, CornerRadius = new CornerRadius(12),
            Background = Res("AccentSoftBrush"), Margin = new Thickness(0, 0, 12, 0),
            Child = new TextBlock
            {
                Text = "\uE774", FontFamily = (FontFamily)FindResource("IconFont"), FontSize = 18,
                Foreground = Res("AccentTextBrush"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
            },
        };
        Grid.SetColumn(iconBorder, 0);
        header.Children.Add(iconBorder);

        var titles = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        titles.Children.Add(new TextBlock { Text = site.Domain, FontSize = 18, FontWeight = FontWeights.SemiBold, Foreground = Res("TextBrush") });
        titles.Children.Add(new TextBlock { Text = "http://" + site.Domain + "  ·  owned by your encrypted key", FontSize = 12, Foreground = Res("AccentTextBrush"), Margin = new Thickness(0, 3, 0, 0) });
        Grid.SetColumn(titles, 1);
        header.Children.Add(titles);

        var right = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        card.StatusPillText = new TextBlock { Text = "STOPPED", FontSize = 10.5, FontWeight = FontWeights.Bold, Foreground = Res("TextSecondaryBrush") };
        card.StatusPill = new Border
        {
            CornerRadius = new CornerRadius(10), Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 0, 10, 0),
            Background = Res("SurfaceAltBrush"), VerticalAlignment = VerticalAlignment.Center, Child = card.StatusPillText,
        };
        right.Children.Add(card.StatusPill);
        card.OpenButton = new Button { Style = (Style)FindResource("SecondaryButton"), Content = "Open site", Margin = new Thickness(0) };
        card.OpenButton.Click += (_, _) => _shell.OpenNewTab("http://" + site.Domain);
        right.Children.Add(card.OpenButton);
        Grid.SetColumn(right, 2);
        header.Children.Add(right);
        root.Children.Add(header);

        // Fields
        var fields = new Grid { Margin = new Thickness(0, 18, 0, 0) };
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.2, GridUnitType.Star) });
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.65, GridUnitType.Star) });
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        fields.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.35, GridUnitType.Star) });
        fields.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        fields.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        fields.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var folderLabel = new TextBlock { Text = "Website files", Style = (Style)FindResource("FieldLabel") };
        Grid.SetColumn(folderLabel, 0); Grid.SetRow(folderLabel, 0); fields.Children.Add(folderLabel);

        var folderRow = new Grid();
        folderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        folderRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.FolderBox = new TextBox { Text = site.Folder, Height = 36, VerticalContentAlignment = VerticalAlignment.Center, ToolTip = "Folder that contains your website" };
        Grid.SetColumn(card.FolderBox, 0);
        folderRow.Children.Add(card.FolderBox);
        card.PickButton = new Button { Style = (Style)FindResource("SecondaryButton"), Content = "Choose files", Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(12, 7, 12, 7) };
        card.PickButton.Click += (_, _) => PickFolder(card);
        Grid.SetColumn(card.PickButton, 1);
        folderRow.Children.Add(card.PickButton);
        Grid.SetColumn(folderRow, 0); Grid.SetRow(folderRow, 1); fields.Children.Add(folderRow);

        var folderHelp = new TextBlock { Text = "Pick the folder with index.html and your assets.", Style = (Style)FindResource("HelperText"), Margin = new Thickness(0, 5, 0, 0) };
        Grid.SetColumn(folderHelp, 0); Grid.SetRow(folderHelp, 2); fields.Children.Add(folderHelp);

        var portLabel = new TextBlock { Text = "Local port", Style = (Style)FindResource("FieldLabel") };
        Grid.SetColumn(portLabel, 2); Grid.SetRow(portLabel, 0); fields.Children.Add(portLabel);
        card.PortBox = new TextBox { Text = site.Port.ToString(), Height = 36, VerticalContentAlignment = VerticalAlignment.Center };
        Grid.SetColumn(card.PortBox, 2); Grid.SetRow(card.PortBox, 1); fields.Children.Add(card.PortBox);
        var portHelp = new TextBlock { Text = "Port on this PC only.", Style = (Style)FindResource("HelperText"), Margin = new Thickness(0, 5, 0, 0) };
        Grid.SetColumn(portHelp, 2); Grid.SetRow(portHelp, 2); fields.Children.Add(portHelp);

        var commandLabel = new TextBlock { Text = "Start command (optional)", Style = (Style)FindResource("FieldLabel") };
        Grid.SetColumn(commandLabel, 4); Grid.SetRow(commandLabel, 0); fields.Children.Add(commandLabel);
        card.CommandBox = new TextBox { Text = site.Command, Height = 36, VerticalContentAlignment = VerticalAlignment.Center, ToolTip = "Optional command, for example: npm start" };
        Grid.SetColumn(card.CommandBox, 4); Grid.SetRow(card.CommandBox, 1); fields.Children.Add(card.CommandBox);
        var commandHelp = new TextBlock { Text = "Leave empty for HTML files. Example: npm start or node server.js. The PORT variable is set for you.", Style = (Style)FindResource("HelperText"), Margin = new Thickness(0, 5, 0, 0) };
        Grid.SetColumn(commandHelp, 4); Grid.SetRow(commandHelp, 2); fields.Children.Add(commandHelp);

        root.Children.Add(fields);

        // Actions
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 18, 0, 0) };
        card.StartButton = new Button { Style = (Style)FindResource("AccentButton"), Content = "Start hosting" };
        card.StartButton.Click += async (_, _) => await StartSiteAsync(card);
        actions.Children.Add(card.StartButton);
        card.StopButton = new Button { Style = (Style)FindResource("SecondaryButton"), Content = "Stop hosting", Margin = new Thickness(8, 0, 0, 0) };
        card.StopButton.Click += async (_, _) => await StopSiteAsync(card);
        actions.Children.Add(card.StopButton);
        card.SaveButton = new Button { Style = (Style)FindResource("SecondaryButton"), Content = "Save", Margin = new Thickness(8, 0, 0, 0) };
        card.SaveButton.Click += (_, _) => SaveCard(card);
        actions.Children.Add(card.SaveButton);
        root.Children.Add(actions);

        card.StatusText = new TextBlock
        {
            FontSize = 13, Foreground = Res("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0),
            Text = "Not hosting. Choose your files or a command, then select Start hosting.",
        };
        root.Children.Add(card.StatusText);

        card.DetailText = new TextBlock
        {
            FontSize = 12, Foreground = Res("AccentTextBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 0), Visibility = Visibility.Collapsed,
        };
        root.Children.Add(card.DetailText);

        card.LogText = new TextBlock
        {
            FontFamily = (FontFamily)FindResource("MonoFont"), FontSize = 11, Foreground = Res("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed, MaxHeight = 120,
        };
        root.Children.Add(card.LogText);

        var border = new Border
        {
            Style = (Style)FindResource("Card"),
            Padding = new Thickness(20),
            Margin = new Thickness(0, 0, 0, 14),
            Child = root,
        };
        card.StatusPill.Tag = border;
        return card;
    }

    private void RefreshDynamicState()
    {
        VolunteerNotice.Visibility = _shell.Services.Settings.VolunteerDnsEnabled ? Visibility.Collapsed : Visibility.Visible;
        var accounts = _shell.Services.Accounts;
        if (!accounts.IsSignedIn)
        {
            AccountNotice.Visibility = Visibility.Visible;
            AccountNoticeText.Text = "You are browsing as a guest. Guests can browse sites, but they cannot claim domains. Create an account or sign in to claim one.";
            AccountNoticeText.Foreground = Res("TextBrush");
            AccountNoticeButton.Content = "Create account or sign in";
        }
        else if (accounts.IsCurrentUserBanned(out var banReason))
        {
            AccountNotice.Visibility = Visibility.Visible;
            AccountNoticeText.Text = banReason + " This account cannot claim domains.";
            AccountNoticeText.Foreground = Res("DangerBrush");
            AccountNoticeButton.Content = "Account";
        }
        else
        {
            AccountNotice.Visibility = Visibility.Collapsed;
        }
        foreach (var card in _cards) RefreshCard(card);
    }

    private void RefreshCard(SiteCardUi card)
    {
        var hosting = _shell.Services.Hosting;
        var status = hosting.GetStatus(card.SiteId);
        var busy = _busySites.Contains(card.SiteId);
        var active = status.Active;
        if (!_cards.Any(c => c.SiteId == card.SiteId)) return;

        card.FolderBox.IsEnabled = !active && !busy;
        card.PortBox.IsEnabled = !active && !busy;
        card.CommandBox.IsEnabled = !active && !busy;
        card.PickButton.IsEnabled = !active && !busy;
        card.SaveButton.IsEnabled = !active && !busy;
        card.StartButton.IsEnabled = !active && !busy;
        card.StopButton.IsEnabled = active && !busy;
        card.OpenButton.IsEnabled = active;

        if (active && status.RelaysConnected > 0)
        {
            card.StatusPill.Background = Res("SuccessSoftBrush");
            card.StatusPillText.Foreground = Res("SuccessBrush");
            card.StatusPillText.Text = "LIVE";
        }
        else if (active)
        {
            card.StatusPill.Background = Res("WarningSoftBrush");
            card.StatusPillText.Foreground = Res("WarningBrush");
            card.StatusPillText.Text = status.Published ? "LOCAL ONLY" : "STARTING";
        }
        else
        {
            card.StatusPill.Background = Res("SurfaceAltBrush");
            card.StatusPillText.Foreground = Res("TextSecondaryBrush");
            card.StatusPillText.Text = "STOPPED";
        }

        if (active)
        {
            card.StatusText.Text = status.Message;
            card.StatusText.Foreground = Res(string.IsNullOrEmpty(status.LastError) ? "TextSecondaryBrush" : "DangerBrush");
            var detail = $"Local port {status.LocalPort} · {status.RelaysConnected} of {status.RelaysPlanned} volunteer relay{(status.RelaysPlanned == 1 ? "" : "s")} connected · Local preview: http://{card.Domain}";
            if (!string.IsNullOrEmpty(status.LastError)) detail += " · " + status.LastError;
            card.DetailText.Text = detail;
            card.DetailText.Visibility = Visibility.Visible;
            if (!string.IsNullOrWhiteSpace(status.LogTail) && !string.IsNullOrEmpty(status.LastError))
            {
                card.LogText.Text = status.LogTail;
                card.LogText.Visibility = Visibility.Visible;
            }
            else
            {
                card.LogText.Visibility = Visibility.Collapsed;
            }
        }
        else if (_messages.TryGetValue(card.SiteId, out var message) && !busy)
        {
            card.StatusText.Text = message.Text;
            card.StatusText.Foreground = Res(message.IsError ? "DangerBrush" : "TextSecondaryBrush");
            card.DetailText.Visibility = Visibility.Collapsed;
            card.LogText.Visibility = Visibility.Collapsed;
        }
        else if (busy)
        {
            card.DetailText.Visibility = Visibility.Collapsed;
            card.LogText.Visibility = Visibility.Collapsed;
        }
        else
        {
            card.StatusText.Text = "Not hosting. Choose your files or a command, then select Start hosting.";
            card.StatusText.Foreground = Res("TextSecondaryBrush");
            card.DetailText.Visibility = Visibility.Collapsed;
            card.LogText.Visibility = Visibility.Collapsed;
        }
    }

    private void PickFolder(SiteCardUi card)
    {
        try
        {
            var dialog = new OpenFolderDialog { Title = "Choose your website files" };
            if (!string.IsNullOrWhiteSpace(card.FolderBox.Text) && Directory.Exists(card.FolderBox.Text))
                dialog.InitialDirectory = card.FolderBox.Text;
            if (dialog.ShowDialog(Window.GetWindow(this)) == true)
            {
                card.FolderBox.Text = dialog.FolderName;
                _messages.Remove(card.SiteId);
            }
        }
        catch (Exception ex)
        {
            _messages[card.SiteId] = ("Could not open the folder picker: " + ex.Message, true);
            RefreshCard(card);
        }
    }

    private bool TryReadFields(SiteCardUi card, out string folder, out string command, out int port, out string error)
    {
        folder = card.FolderBox.Text.Trim();
        command = card.CommandBox.Text.Trim();
        error = "";
        if (!int.TryParse(card.PortBox.Text.Trim(), out port) || port < 1 || port > 65535)
        {
            error = "Enter a local port from 1 to 65535.";
            return false;
        }
        if (folder.Length == 0 || !Directory.Exists(folder))
        {
            error = "Choose a folder that contains your website files.";
            return false;
        }
        return true;
    }

    private void SaveCard(SiteCardUi card)
    {
        if (!TryReadFields(card, out var folder, out var command, out var port, out var error))
        {
            _messages[card.SiteId] = (error, true);
            RefreshCard(card);
            return;
        }
        var result = _shell.Services.Hosting.UpdateSite(card.SiteId, folder, command, port);
        _messages[card.SiteId] = (result.Message, !result.Success);
        RefreshCard(card);
    }

    private async Task StartSiteAsync(SiteCardUi card)
    {
        if (_busySites.Contains(card.SiteId)) return;
        _messages.Remove(card.SiteId);
        if (!TryReadFields(card, out var folder, out var command, out var port, out var error))
        {
            _messages[card.SiteId] = (error, true);
            RefreshCard(card);
            return;
        }
        var hosting = _shell.Services.Hosting;
        var update = hosting.UpdateSite(card.SiteId, folder, command, port);
        if (!update.Success)
        {
            _messages[card.SiteId] = (update.Message, true);
            RefreshCard(card);
            return;
        }
        _busySites.Add(card.SiteId);
        card.StatusText.Text = string.IsNullOrEmpty(command) ? "Starting local HTML server and opening relays…" : "Starting your command and waiting for its local port…";
        card.StatusText.Foreground = Res("TextSecondaryBrush");
        RefreshCard(card);
        try
        {
            var result = await hosting.StartSiteAsync(card.SiteId);
            if (!result.Success) _messages[card.SiteId] = (result.Message, true);
        }
        catch (Exception ex)
        {
            _messages[card.SiteId] = ("Could not start hosting: " + ex.Message, true);
        }
        finally
        {
            _busySites.Remove(card.SiteId);
        }
        if (_cards.Contains(card)) RefreshCard(card);
    }

    private async Task StopSiteAsync(SiteCardUi card)
    {
        if (_busySites.Contains(card.SiteId)) return;
        _busySites.Add(card.SiteId);
        _messages.Remove(card.SiteId);
        card.StatusText.Text = "Stopping the site…";
        RefreshCard(card);
        try
        {
            var result = await _shell.Services.Hosting.StopSiteAsync(card.SiteId);
            _messages[card.SiteId] = (result.Message, !result.Success);
        }
        catch (Exception ex)
        {
            _messages[card.SiteId] = ("Could not stop hosting: " + ex.Message, true);
        }
        finally
        {
            _busySites.Remove(card.SiteId);
        }
        if (_cards.Contains(card)) RefreshCard(card);
    }

    private async void CheckButton_Click(object sender, RoutedEventArgs e) => await CheckDomainAsync();

    private async void ClaimButton_Click(object sender, RoutedEventArgs e) => await ClaimDomainAsync();

    private async void DomainBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            await ClaimDomainAsync();
            e.Handled = true;
        }
    }

    private string SelectedTld() => (TldCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? Domains.DefaultTld;

    private void SetClaimBusy(bool busy)
    {
        _claimBusy = busy;
        CheckButton.IsEnabled = !busy;
        ClaimButton.IsEnabled = !busy;
        DomainBox.IsEnabled = !busy;
        TldCombo.IsEnabled = !busy;
    }

    private void ShowClaimStatus(string text, bool error, bool success = false)
    {
        ClaimStatusText.Text = text;
        ClaimStatusText.Foreground = Res(error ? "DangerBrush" : success ? "SuccessBrush" : "TextSecondaryBrush");
    }

    private async Task CheckDomainAsync()
    {
        if (_claimBusy) return;
        var input = DomainBox.Text.Trim();
        if (input.Length == 0) { ShowClaimStatus("Type a domain name first.", true); return; }
        SetClaimBusy(true);
        ShowClaimStatus("Checking Sure DNS…", false);
        try
        {
            var check = await _shell.Services.Hosting.CheckDomainAsync(input, SelectedTld());
            ShowClaimStatus(check.Message, !check.Available && !check.OwnedByYou, check.Available || check.OwnedByYou);
        }
        catch (Exception ex)
        {
            ShowClaimStatus("Could not check the name: " + ex.Message, true);
        }
        finally
        {
            SetClaimBusy(false);
        }
    }

    private async Task ClaimDomainAsync()
    {
        if (_claimBusy) return;
        var input = DomainBox.Text.Trim();
        if (input.Length == 0) { ShowClaimStatus("Type a domain name first.", true); return; }
        SetClaimBusy(true);
        ShowClaimStatus("Claiming on Sure DNS…", false);
        try
        {
            var result = await _shell.Services.Hosting.ClaimDomainAsync(input, SelectedTld());
            ShowClaimStatus(result.Message, !result.Success, result.Success);
            if (result.Success)
            {
                DomainBox.Text = "";
                RebuildSites();
            }
        }
        catch (Exception ex)
        {
            ShowClaimStatus("Could not claim the domain: " + ex.Message, true);
        }
        finally
        {
            SetClaimBusy(false);
        }
    }

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Settings);

    private void OpenAccount_Click(object sender, RoutedEventArgs e) => _shell.OpenInternal(BrowserPage.Account);
}
