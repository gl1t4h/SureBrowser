using SureBrowser.Core.Dns;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Platform;

/// <summary>
/// Replicated platform state: user accounts and admin-signed moderation actions. Stored encrypted
/// with DPAPI locally and synced through Sure nodes and onion queries.
/// </summary>
public sealed class PlatformRegistry
{
    private sealed class StoreData
    {
        public List<AccountRecord> Accounts { get; set; } = new();
        public List<ModerationRecord> Moderations { get; set; } = new();
    }

    private readonly object _lock = new();
    private readonly string? _file;
    private readonly Dictionary<string, AccountRecord> _accounts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ModerationRecord> _moderations = new(StringComparer.Ordinal);

    public event Action? Changed;

    public PlatformRegistry(string? file)
    {
        _file = file;
        Load();
    }

    public IReadOnlyList<AccountRecord> GetAccounts()
    {
        lock (_lock) return _accounts.Values.OrderBy(a => a.CreatedAtUtc).ThenBy(a => a.AccountId, StringComparer.Ordinal).Select(a => a.Clone()).ToList();
    }

    public AccountRecord? GetAccount(string username)
    {
        var hash = AccountCrypto.UsernameHash(username);
        if (string.IsNullOrEmpty(hash)) return null;
        return GetAccountByHash(hash);
    }

    public AccountRecord? GetAccountByHash(string usernameHash)
    {
        if (!AccountCrypto.IsValidUsernameHash(usernameHash)) return null;
        lock (_lock) return _accounts.TryGetValue(usernameHash, out var record) ? record.Clone() : null;
    }

    public AccountRecord? GetAccountById(string accountId)
    {
        if (string.IsNullOrEmpty(accountId)) return null;
        lock (_lock) return _accounts.Values.FirstOrDefault(a => string.Equals(a.AccountId, accountId, StringComparison.Ordinal))?.Clone();
    }

    public bool MergeAccount(AccountRecord record)
    {
        if (record is null || !record.HasValidSignature()) return false;
        var incoming = record.Clone();
        var changed = false;
        lock (_lock)
        {
            var existingById = _accounts.Values.FirstOrDefault(a => string.Equals(a.AccountId, incoming.AccountId, StringComparison.Ordinal));
            if (existingById is not null && !string.Equals(existingById.UsernameHash, incoming.UsernameHash, StringComparison.Ordinal))
                return false;
            if (_accounts.TryGetValue(incoming.UsernameHash, out var existing))
            {
                if (string.Equals(existing.AccountId, incoming.AccountId, StringComparison.Ordinal))
                {
                    if (incoming.Revision > existing.Revision ||
                        (incoming.Revision == existing.Revision && incoming.CreatedAtUtc < existing.CreatedAtUtc))
                    {
                        _accounts[incoming.UsernameHash] = incoming;
                        changed = true;
                    }
                }
                // First valid account for a username wins on established nodes; a self-signed record
                // cannot replace an existing account (for example by claiming an older timestamp).
            }
            else
            {
                _accounts[incoming.UsernameHash] = incoming;
                changed = true;
            }
            if (changed) SaveLocked();
        }
        if (changed) Changed?.Invoke();
        return changed;
    }

    public bool MergeAccounts(IEnumerable<AccountRecord> records)
    {
        var any = false;
        foreach (var record in records) any |= MergeAccount(record);
        return any;
    }

    public IReadOnlyList<ModerationRecord> GetModerations()
    {
        lock (_lock)
            return _moderations.Values
                .OrderBy(m => m.CreatedAtUtc)
                .ThenBy(m => m.ActionId, StringComparer.Ordinal)
                .Select(m => m.Clone())
                .ToList();
    }

    public bool MergeModeration(ModerationRecord record)
    {
        if (record is null || !record.HasValidSignature()) return false;
        var incoming = record.Clone();
        var changed = false;
        lock (_lock)
        {
            if (_moderations.ContainsKey(incoming.ActionId)) return false;
            _moderations[incoming.ActionId] = incoming;
            changed = true;
            SaveLocked();
        }
        if (changed) Changed?.Invoke();
        return changed;
    }

    public bool MergeModerations(IEnumerable<ModerationRecord> records)
    {
        var any = false;
        foreach (var record in records) any |= MergeModeration(record);
        return any;
    }

    public ModerationRecord? GetLatestUserAction(string accountId)
    {
        lock (_lock)
        {
            return _moderations.Values
                .Where(m => ModerationTypes.IsUserAction(m.Type) && string.Equals(m.Target, accountId, StringComparison.Ordinal))
                .OrderByDescending(m => m.CreatedAtUtc)
                .ThenByDescending(m => m.ActionId, StringComparer.Ordinal)
                .FirstOrDefault()?.Clone();
        }
    }

    public bool IsAccountBanned(string accountId, DateTime? utcNow, out string reason)
    {
        var now = utcNow ?? DateTime.UtcNow;
        var latest = GetLatestUserAction(accountId);
        reason = "";
        if (latest is null) return false;
        if (latest.Type == ModerationTypes.UserBan)
        {
            reason = "This account is permanently banned.";
            return true;
        }
        if (latest.Type == ModerationTypes.UserTempBan)
        {
            if (now < DateTimeOffset.FromUnixTimeSeconds(latest.UntilUtc).UtcDateTime)
            {
                var local = DateTimeOffset.FromUnixTimeSeconds(latest.UntilUtc).ToLocalTime();
                reason = $"This account is temporarily banned until {local:MMM d, yyyy h:mm tt}.";
                return true;
            }
        }
        return false;
    }

    public bool IsDomainBanned(string domain)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return false;
        lock (_lock)
            return _moderations.Values.Any(m =>
                m.Type == ModerationTypes.DomainBan && string.Equals(m.Target, normalized, StringComparison.Ordinal));
    }

    public ModerationRecord? GetLatestDomainRevoke(string domain)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return null;
        lock (_lock)
        {
            return _moderations.Values
                .Where(m => m.Type == ModerationTypes.DomainRevoke && string.Equals(m.Target, normalized, StringComparison.Ordinal))
                .OrderByDescending(m => m.CreatedAtUtc)
                .ThenByDescending(m => m.ActionId, StringComparer.Ordinal)
                .FirstOrDefault()?.Clone();
        }
    }

    /// <summary>True when the current chain's claim is cancelled by an admin revocation.</summary>
    public bool IsClaimRevoked(string domain, IReadOnlyList<DomainRecord> chain)
    {
        if (chain.Count == 0) return false;
        var revoke = GetLatestDomainRevoke(domain);
        if (revoke is null) return false;
        var root = chain[0];
        if (AdminKeys.TryVerifyRevocationProof(root.PrevHash, revoke.Target, out var proofActionId, out _) &&
            string.Equals(proofActionId, revoke.ActionId, StringComparison.Ordinal))
            return false;
        return true;
    }

    /// <summary>True when a domain must behave as if it has no valid claim.</summary>
    public bool IsDomainUnavailable(string domain, IReadOnlyList<DomainRecord> chain)
    {
        if (IsDomainBanned(domain)) return true;
        return IsClaimRevoked(domain, chain);
    }

    public string GetDomainStatus(string domain, IReadOnlyList<DomainRecord> chain)
    {
        if (IsDomainBanned(domain)) return "banned";
        if (chain.Count == 0) return "available";
        if (IsClaimRevoked(domain, chain)) return "revoked";
        return chain[^1].Site is not null && chain[^1].Site!.Gateways.Count > 0 ? "hosted" : "claimed";
    }

    public string? GetActiveRevocationProof(string domain, IReadOnlyList<DomainRecord> chain)
    {
        var revoke = GetLatestDomainRevoke(domain);
        if (revoke is null) return null;
        if (!IsClaimRevoked(domain, chain)) return null;
        return revoke.ToRevocationProof();
    }

    private void Load()
    {
        if (string.IsNullOrEmpty(_file)) return;
        var data = SecureStore.Load<StoreData>(_file);
        if (data is null) return;
        foreach (var account in data.Accounts)
        {
            try
            {
                if (!account.HasValidSignature()) continue;
                if (!_accounts.ContainsKey(account.UsernameHash)) _accounts[account.UsernameHash] = account;
            }
            catch
            {
            }
        }
        foreach (var mod in data.Moderations)
        {
            try
            {
                if (!mod.HasValidSignature()) continue;
                _moderations.TryAdd(mod.ActionId, mod);
            }
            catch
            {
            }
        }
    }

    private void SaveLocked()
    {
        if (string.IsNullOrEmpty(_file)) return;
        try
        {
            SecureStore.Save(_file, new StoreData
            {
                Accounts = _accounts.Values.Select(a => a.Clone()).ToList(),
                Moderations = _moderations.Values.Select(m => m.Clone()).ToList(),
            });
        }
        catch (IOException)
        {
        }
    }
}
