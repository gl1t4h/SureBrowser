using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

/// <summary>
/// The replicated .sure registry. Each domain is a signed hash chain. The first record fixes
/// the owner key; later records can only be appended by that key. Concurrent first claims
/// resolve to the lexicographically smaller record hash on every node.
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

    public DomainRecord? CreateClaim(UserIdentity identity, string domain, string ownerNodeId)
    {
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return null;
        lock (_lock)
        {
            if (_chains.ContainsKey(normalized)) return null;
            var record = DomainRecord.Create(normalized, 1, "", identity, ownerNodeId, null);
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
        if (incoming[0].Seq != 1 || !string.IsNullOrEmpty(incoming[0].PrevHash)) return false;
        if (!Domains.TryNormalizeDomain(incoming[0].Domain, out var domain)) return false;
        for (var i = 0; i < incoming.Count; i++)
        {
            var r = incoming[i];
            if (!r.HasValidSignature()) return false;
            if (!string.Equals(r.Domain, domain, StringComparison.OrdinalIgnoreCase)) return false;
            if (r.Seq != i + 1) return false;
            if (!string.Equals(r.PrevHash, i == 0 ? "" : incoming[i - 1].Hash, StringComparison.Ordinal)) return false;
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
            else if (incoming[0].Seq == 1 && existing[0].Seq == 1 &&
                     string.CompareOrdinal(incoming[0].Hash, existing[0].Hash) < 0)
            {
                // Concurrent first claims converge on the lower hash.
                _chains[domain] = incoming;
                changed = true;
            }

            if (changed) Save();
        }

        if (changed) ChainChanged?.Invoke(domain);
        return changed;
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
                var valid = true;
                for (var i = 0; i < ordered.Count; i++)
                {
                    var r = ordered[i];
                    if (!r.HasValidSignature() || r.Seq != i + 1 ||
                        !string.Equals(r.PrevHash, i == 0 ? "" : ordered[i - 1].Hash, StringComparison.Ordinal) ||
                        !string.Equals(r.OwnerPublicKey, ordered[0].OwnerPublicKey, StringComparison.Ordinal))
                    {
                        valid = false;
                        break;
                    }
                }
                if (!valid) continue;
                if (!_chains.TryGetValue(domain, out var existing) ||
                    string.CompareOrdinal(ordered[0].Hash, existing[0].Hash) < 0)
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
