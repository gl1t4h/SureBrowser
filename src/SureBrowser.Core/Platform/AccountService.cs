using SureBrowser.Core.Dns;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Platform;

public sealed class AccountActionResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public string? Username { get; set; }
}

/// <summary>
/// Owns this PC's signed-in account session. Signing up creates an account record, syncs it to
/// relays, and unlocks the account's owner key for domain claims and site hosting. The local
/// session (including the key bundle) is protected with Windows DPAPI.
/// </summary>
public sealed class AccountService : IDisposable
{
    private sealed class SessionData
    {
        public string Username { get; set; } = "";
        public string AccountId { get; set; } = "";
        public string OwnerPrivate { get; set; } = "";
        public string SitePrivate { get; set; } = "";
        public bool PromptDone { get; set; }
    }

    private readonly string _sessionPath;
    private readonly PlatformRegistry _platform;
    private readonly SureNode _node;
    private readonly object _lock = new();
    private string _username = "";
    private string _accountId = "";
    private UserIdentity? _identity;
    private bool _promptDone;
    private DateTime _lastModSyncUtc = DateTime.MinValue;
    private int _syncing;

    public AccountService(string sessionPath, PlatformRegistry platform, SureNode node)
    {
        _sessionPath = sessionPath;
        _platform = platform;
        _node = node;
        LoadSession();
    }

    public PlatformRegistry Platform => _platform;

    public event Action? Changed;

    public bool IsSignedIn
    {
        get { lock (_lock) return _identity is not null && !string.IsNullOrEmpty(_username); }
    }

    public string? Username
    {
        get { lock (_lock) return IsSignedInLocked ? _username : null; }
    }

    public string? AccountId
    {
        get { lock (_lock) return IsSignedInLocked ? _accountId : null; }
    }

    public bool IsGuest => !IsSignedIn;

    public bool NeedsFirstRunPrompt
    {
        get { lock (_lock) return !_promptDone && _identity is null; }
    }

    private bool IsSignedInLocked => _identity is not null && !string.IsNullOrEmpty(_username);

    /// <summary>The unlocked account identity. Callers must not dispose it.</summary>
    public UserIdentity? CurrentIdentity
    {
        get { lock (_lock) return IsSignedInLocked ? _identity : null; }
    }

    public AccountRecord? CurrentAccount
    {
        get
        {
            lock (_lock)
            {
                if (!IsSignedInLocked) return null;
                return _platform.GetAccount(_username);
            }
        }
    }

    public bool IsCurrentUserBanned(out string reason)
    {
        lock (_lock)
        {
            reason = "";
            if (!IsSignedInLocked) return false;
            return _platform.IsAccountBanned(_accountId, DateTime.UtcNow, out reason);
        }
    }

    public bool CanClaimDomains(out string reason)
    {
        if (!IsSignedIn)
        {
            reason = "Guests cannot create domains. Create an account or sign in first.";
            return false;
        }
        if (IsCurrentUserBanned(out reason))
        {
            return false;
        }
        reason = "";
        return true;
    }

    public async Task<AccountActionResult> CreateAccountAsync(string username, string password, CancellationToken ct = default)
    {
        var usernameError = AccountCrypto.ValidateUsername(username);
        if (usernameError is not null) return new AccountActionResult { Success = false, Message = usernameError };
        var passwordError = AccountCrypto.ValidatePassword(password);
        if (passwordError is not null) return new AccountActionResult { Success = false, Message = passwordError };

        var clean = username.Trim();
        if (AccountCrypto.TryNormalizeUsername(clean, out var normalized))
        {
            await LookupAccountAsync(normalized, ct).ConfigureAwait(false);
            if (_platform.GetAccount(normalized) is not null)
                return new AccountActionResult { Success = false, Message = "That username is already taken. Try another one or sign in." };
        }

        AccountRecord record;
        UserIdentity identity;
        try
        {
            (record, identity) = await Task.Run(() => AccountCrypto.Create(clean, password), ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            return new AccountActionResult { Success = false, Message = ex.Message };
        }

        _platform.MergeAccount(record);
        _node.BroadcastAccount(record);
        SetSession(record, identity, clean);
        SaveSession();
        Changed?.Invoke();
        return new AccountActionResult
        {
            Success = true,
            Username = clean,
            Message = $"Account created. You are signed in as {clean}.",
        };
    }

    public async Task<AccountActionResult> SignInAsync(string username, string password, CancellationToken ct = default)
    {
        var usernameError = AccountCrypto.ValidateUsername(username);
        if (usernameError is not null) return new AccountActionResult { Success = false, Message = usernameError };
        var passwordError = AccountCrypto.ValidatePassword(password);
        if (passwordError is not null) return new AccountActionResult { Success = false, Message = "Wrong username or password." };

        var clean = username.Trim();
        await LookupAccountAsync(clean, ct).ConfigureAwait(false);
        var record = _platform.GetAccount(clean);
        if (record is null)
            return new AccountActionResult { Success = false, Message = "No account found with that username on Sure relays." };

        var identity = await Task.Run(() => AccountCrypto.UnlockIdentity(record, password), ct).ConfigureAwait(false);
        if (identity is null)
            return new AccountActionResult { Success = false, Message = "Wrong username or password." };

        await SyncModerationAsync(force: true, ct).ConfigureAwait(false);
        if (_platform.IsAccountBanned(record.AccountId, DateTime.UtcNow, out var banReason))
            return new AccountActionResult { Success = false, Message = banReason };

        SetSession(record, identity, clean);
        SaveSession();
        Changed?.Invoke();
        return new AccountActionResult
        {
            Success = true,
            Username = clean,
            Message = $"Signed in as {clean}.",
        };
    }

    public AccountActionResult ContinueAsGuest()
    {
        lock (_lock)
        {
            // Keep existing signed-in session if there is one? Choosing guest always signs out.
            _username = "";
            _accountId = "";
            _identity = null;
            _promptDone = true;
        }
        SaveSession();
        Changed?.Invoke();
        return new AccountActionResult { Success = true, Message = "Browsing as a guest. You can browse sites, but you cannot claim domains." };
    }

    public void SignOut()
    {
        lock (_lock)
        {
            _username = "";
            _accountId = "";
            _identity = null;
            _promptDone = true;
        }
        SaveSession();
        Changed?.Invoke();
    }

    /// <summary>Fetches the account record for a username from connected relays when it is not local.</summary>
    public async Task<AccountRecord?> LookupAccountAsync(string username, CancellationToken ct = default)
    {
        if (!AccountCrypto.TryNormalizeUsername(username, out var normalized)) return null;
        var local = _platform.GetAccount(normalized);
        if (local is not null || !_node.IsRunning) return local;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            var remote = await _node.QueryAccountAsync(normalized, timeout.Token).ConfigureAwait(false);
            if (remote is not null) _platform.MergeAccount(remote);
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
        return _platform.GetAccount(normalized);
    }

    /// <summary>Pulls fresh moderation records (bans, revocations) from relays. Cached briefly.</summary>
    public async Task SyncModerationAsync(bool force = false, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        if (!force && now - _lastModSyncUtc < TimeSpan.FromSeconds(2)) return;
        if (Interlocked.Exchange(ref _syncing, 1) == 1) return;
        try
        {
            _lastModSyncUtc = now;
            if (!_node.IsRunning || _node.GetReachablePeers().Count == 0) return;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            var records = await _node.QueryModerationsAsync(2, timeout.Token).ConfigureAwait(false);
            if (records.Count > 0 && _platform.MergeModerations(records))
                Changed?.Invoke();
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
        finally
        {
            Interlocked.Exchange(ref _syncing, 0);
        }
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        await SyncModerationAsync(force: true, ct).ConfigureAwait(false);
        string? username;
        lock (_lock) username = IsSignedInLocked ? _username : null;
        if (username is not null) await LookupAccountAsync(username, ct).ConfigureAwait(false);
        Changed?.Invoke();
    }

    private void SetSession(AccountRecord record, UserIdentity identity, string username)
    {
        lock (_lock)
        {
            _username = username;
            _accountId = record.AccountId;
            _identity = identity;
            _promptDone = true;
        }
    }

    private void LoadSession()
    {
        var data = SecureStore.Load<SessionData>(_sessionPath);
        if (data is null) return;
        _promptDone = data.PromptDone;
        if (string.IsNullOrEmpty(data.Username) || string.IsNullOrEmpty(data.AccountId) ||
            string.IsNullOrEmpty(data.OwnerPrivate) || string.IsNullOrEmpty(data.SitePrivate))
            return;
        try
        {
            _identity = UserIdentity.FromPrivateKeys(data.OwnerPrivate, data.SitePrivate);
            _username = data.Username;
            _accountId = data.AccountId;
        }
        catch
        {
            _identity = null;
            _username = "";
            _accountId = "";
        }
    }

    private void SaveSession()
    {
        SessionData data;
        lock (_lock)
        {
            data = new SessionData
            {
                Username = _username,
                AccountId = _accountId,
                PromptDone = _promptDone,
            };
            if (_identity is not null && IsSignedInLocked)
            {
                data.OwnerPrivate = Convert.ToBase64String(_identity.ExportOwnerPrivateKey());
                data.SitePrivate = Convert.ToBase64String(_identity.ExportSitePrivateKey());
            }
        }
        try { SecureStore.Save(_sessionPath, data); } catch (IOException) { }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _identity = null;
        }
    }
}
