using SureBrowser.Core.Platform;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

/// <summary>
/// The replicated Sure registry. Each domain is a signed hash chain. The first record fixes
/// the owner key; later records can only be appended by that key. Admin revocations permit a
/// new chain whose first PrevHash is a signed revocation proof. Concurrent first claims resolve
/// to the lexicographically smaller record hash on every node.
/// </summary>
public sealed class RegistryService
{
    private readonly object _lock = new();
    private readonly Dictionary<string, List<DomainRecord>> _chains = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _file;

    public event Action<string>? ChainChanged;

    public RegistryService(string file)
    {
        _file = file;
        Load();
    }

    public DomainRecord? GetLatest(string domain)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return null;
        lock (_lock)
        {
            return _chains.TryGetValue(normalized, out var chain) && chain.Count > 0 ? Clone(chain[^1]) : null;
        }
    }

    public List<DomainRecord> GetChain(string domain)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return new();
        lock (_lock)
        {
            return _chains.TryGetValue(normalized, out var chain) ? chain.Select(Clone).ToList() : new();
        }
    }

    public List<List<DomainRecord>> GetAllChains()
    {
        lock (_lock)
        {
            return _chains.Values.Select(c => c.Select(Clone).ToList()).ToList();
        }
    }

    public DomainRecord? CreateClaim(UserIdentity identity, string domain, string ownerNodeId, string? revocationProof = null)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return null;
        if (!string.IsNullOrEmpty(revocationProof) &&
            !AdminKeys.TryVerifyRevocationProof(revocationProof, normalized, out _, out _))
            return null;
        lock (_lock)
        {
            if (_chains.TryGetValue(normalized, out var existing) && existing.Count > 0)
            {
                if (string.IsNullOrEmpty(revocationProof)) return null;
                if (string.Equals(existing[0].PrevHash, revocationProof, StringComparison.Ordinal)) return null;
                // If the existing root already carries a revocation proof, only a newer proof can replace it.
                if (AdminKeys.TryVerifyRevocationProof(existing[0].PrevHash, normalized, out _, out var existingRevokedAt))
                {
                    if (!AdminKeys.TryVerifyRevocationProof(revocationProof, normalized, out _, out var newRevokedAt) ||
                        newRevokedAt <= existingRevokedAt)
                        return null;
                }
            }

            var record = DomainRecord.Create(normalized, 1, revocationProof ?? "", identity, ownerNodeId, null);
            _chains[normalized] = new List<DomainRecord> { record };
            Save();
            return Clone(record);
        }
    }

    /// <summary>Appends a new signed record to a chain owned by this identity.</summary>
    public DomainRecord? AppendSite(string domain, UserIdentity identity, string ownerNodeId, SiteRoute? site)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return null;
        DomainRecord created;
        lock (_lock)
        {
            if (!_chains.TryGetValue(normalized, out var chain) || chain.Count == 0) return null;
            var latest = chain[^1];
            if (!string.Equals(latest.OwnerPublicKey, identity.OwnerPublicKeyB64, StringComparison.Ordinal)) return null;
            created = DomainRecord.Create(normalized, latest.Seq + 1, latest.Hash, identity, ownerNodeId, site);
            chain.Add(created);
            Save();
        }
        ChainChanged?.Invoke(normalized);
        return Clone(created);
    }

    /// <summary>Checks record signatures, sequence numbers, and hash-chain links.</summary>
    public static bool IsWellFormedChain(IReadOnlyList<DomainRecord> incoming)
    {
        if (incoming.Count == 0) return false;
        if (!Domains.TryNormalizeDomain(incoming[0].Domain, out var domain)) return false;
        if (incoming[0].Seq != 1) return false;
        if (!string.IsNullOrEmpty(incoming[0].PrevHash) &&
            !AdminKeys.TryVerifyRevocationProof(incoming[0].PrevHash, domain, out _, out _))
            return false;
        for (var i = 0; i < incoming.Count; i++)
        {
            var r = incoming[i];
            if (!r.HasValidSignature()) return false;
            if (!string.Equals(r.Domain, domain, StringComparison.OrdinalIgnoreCase)) return false;
            if (r.Seq != i + 1) return false;
            if (i > 0 && !string.Equals(r.PrevHash, incoming[i - 1].Hash, StringComparison.Ordinal)) return false;
            if (!string.Equals(r.OwnerPublicKey, incoming[0].OwnerPublicKey, StringComparison.Ordinal)) return false;
        }
        return true;
    }

    /// <summary>Validates and merges a complete chain. Returns true when the registry changed.</summary>
    public bool MergeChain(IEnumerable<DomainRecord> records)
    {
        var incoming = records.OrderBy(r => r.Seq).Select(Clone).ToList();
        if (!IsWellFormedChain(incoming)) return false;
        var domain = incoming[0].Domain;
        Domains.TryNormalizeDomain(domain, out domain);

        var changed = false;
        lock (_lock)
        {
            if (!_chains.TryGetValue(domain, out var existing) || existing.Count == 0)
            {
                _chains[domain] = incoming;
                changed = true;
            }
            else if (string.Equals(existing[0].Hash, incoming[0].Hash, StringComparison.Ordinal))
            {
                // Same root claim: only a clean extension is accepted.
                var prefixOk = true;
                var common = Math.Min(existing.Count, incoming.Count);
                for (var i = 0; i < common; i++)
                {
                    if (!string.Equals(existing[i].Hash, incoming[i].Hash, StringComparison.Ordinal))
                    {
                        prefixOk = false;
                        break;
                    }
                }
                if (prefixOk && incoming.Count > existing.Count)
                {
                    _chains[domain] = incoming;
                    changed = true;
                }
            }
            else if (ShouldReplaceRoot(existing[0], incoming[0], domain))
            {
                _chains[domain] = incoming;
                changed = true;
            }

            if (changed) Save();
        }

        if (changed) ChainChanged?.Invoke(domain);
        return changed;
    }

    private static bool ShouldReplaceRoot(DomainRecord existingRoot, DomainRecord incomingRoot, string domain)
    {
        var existingRevoked = AdminKeys.TryVerifyRevocationProof(existingRoot.PrevHash, domain, out var existingAction, out var existingRevokedAt);
        var incomingRevoked = AdminKeys.TryVerifyRevocationProof(incomingRoot.PrevHash, domain, out var incomingAction, out var incomingRevokedAt);

        if (!existingRevoked && !incomingRevoked)
        {
            // Concurrent first claims converge on the lower hash.
            return string.CompareOrdinal(incomingRoot.Hash, existingRoot.Hash) < 0;
        }
        if (!existingRevoked && incomingRevoked)
        {
            // Admin revoked the old claim and a new post-revocation claim exists.
            return true;
        }
        if (existingRevoked && !incomingRevoked)
        {
            // Never let a pre-revocation claim come back.
            return false;
        }
        if (string.Equals(existingRoot.PrevHash, incomingRoot.PrevHash, StringComparison.Ordinal))
        {
            // Concurrent claims after the same revocation: lower hash wins.
            return string.CompareOrdinal(incomingRoot.Hash, existingRoot.Hash) < 0;
        }
        if (incomingRevokedAt != existingRevokedAt) return incomingRevokedAt > existingRevokedAt;
        return string.CompareOrdinal(incomingAction, existingAction) > 0;
    }

    private void Load()
    {
        var chains = SecureStore.Load<List<List<DomainRecord>>>(_file);
        if (chains is null) return;
        foreach (var chain in chains)
        {
            try
            {
                var ordered = chain.OrderBy(r => r.Seq).ToList();
                if (ordered.Count == 0) continue;
                if (!Domains.TryNormalizeDomain(ordered[0].Domain, out var domain)) continue;
                if (!IsWellFormedChain(ordered)) continue;
                if (!_chains.TryGetValue(domain, out var existing) ||
                    ShouldReplaceRoot(existing[0], ordered[0], domain))
                    _chains[domain] = ordered;
            }
            catch
            {
                // Ignore damaged entries; the network will resync them.
            }
        }
    }

    private void Save()
    {
        try
        {
            SecureStore.Save(_file, _chains.Values.Select(c => c.Select(Clone).ToList()).ToList());
        }
        catch (IOException)
        {
        }
    }

    private static DomainRecord Clone(DomainRecord r) => new()
    {
        Domain = r.Domain,
        Seq = r.Seq,
        PrevHash = r.PrevHash,
        OwnerPublicKey = r.OwnerPublicKey,
        OwnerNodeId = r.OwnerNodeId,
        Site = r.Site is null ? null : new SiteRoute
        {
            EncryptionPublicKey = r.Site.EncryptionPublicKey,
            Gateways = r.Site.Gateways.Select(g => new SiteGateway
            {
                NodeId = g.NodeId, Host = g.Host, Port = g.Port, EncryptionPublicKey = g.EncryptionPublicKey, TunnelId = g.TunnelId,
            }).ToList(),
        },
        UpdatedAt = r.UpdatedAt,
        Hash = r.Hash,
        Signature = r.Signature,
    };
}
