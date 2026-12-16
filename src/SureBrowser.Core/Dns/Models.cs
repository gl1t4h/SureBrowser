using System.Security.Cryptography;
using System.Text.Json;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

/// <summary>A volunteer relay that holds an outbound tunnel from a site host.</summary>
public sealed class SiteGateway
{
    public string NodeId { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string EncryptionPublicKey { get; set; } = "";
    public string TunnelId { get; set; } = "";
}

public sealed class SiteRoute
{
    public string EncryptionPublicKey { get; set; } = "";
    public List<SiteGateway> Gateways { get; set; } = new();
}

/// <summary>The signed part of a domain record. Property order is fixed for hashing.</summary>
public sealed class DomainRecordPayload
{
    public string Domain { get; set; } = "";
    public int Seq { get; set; }
    public string PrevHash { get; set; } = "";
    public string OwnerPublicKey { get; set; } = "";
    public string OwnerNodeId { get; set; } = "";
    public SiteRoute? Site { get; set; }
    public long UpdatedAt { get; set; }
}

/// <summary>A signed, chained record in the Sure DNS registry.</summary>
public sealed class DomainRecord
{
    public string Domain { get; set; } = "";
    public int Seq { get; set; }
    public string PrevHash { get; set; } = "";
    public string OwnerPublicKey { get; set; } = "";
    public string OwnerNodeId { get; set; } = "";
    public SiteRoute? Site { get; set; }
    public long UpdatedAt { get; set; }
    public string Hash { get; set; } = "";
    public string Signature { get; set; } = "";

    public DomainRecordPayload ToPayload() => new()
    {
        Domain = Domain,
        Seq = Seq,
        PrevHash = PrevHash,
        OwnerPublicKey = OwnerPublicKey,
        OwnerNodeId = OwnerNodeId,
        Site = Site,
        UpdatedAt = UpdatedAt,
    };

    public static byte[] SerializePayload(DomainRecordPayload payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, JsonDefaults.Wire);

    public static string ComputeHash(byte[] payloadBytes) =>
        Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();

    public static DomainRecord Create(string domain, int seq, string prevHash, UserIdentity identity, string ownerNodeId, SiteRoute? site)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = new DomainRecordPayload
        {
            Domain = domain,
            Seq = seq,
            PrevHash = prevHash,
            OwnerPublicKey = identity.OwnerPublicKeyB64,
            OwnerNodeId = ownerNodeId,
            Site = site,
            UpdatedAt = now,
        };
        var bytes = SerializePayload(payload);
        return new DomainRecord
        {
            Domain = payload.Domain,
            Seq = payload.Seq,
            PrevHash = payload.PrevHash,
            OwnerPublicKey = payload.OwnerPublicKey,
            OwnerNodeId = payload.OwnerNodeId,
            Site = payload.Site,
            UpdatedAt = payload.UpdatedAt,
            Hash = ComputeHash(bytes),
            Signature = identity.SignOwner(bytes),
        };
    }

    public bool HasValidSignature()
    {
        if (Seq < 1 || !Domains.TryNormalizeDomain(Domain, out var normalized) ||
            !string.Equals(normalized, Domain, StringComparison.OrdinalIgnoreCase))
            return false;
        if (OwnerPublicKey.Length < 40) return false;
        var bytes = SerializePayload(ToPayload());
        if (!string.Equals(ComputeHash(bytes), Hash, StringComparison.Ordinal)) return false;
        return UserIdentity.VerifyOwner(OwnerPublicKey, bytes, Signature);
    }
}

public static class Domains
{
    public const string Suffix = ".sure";
    public const string DefaultTld = ".sure";

    /// <summary>Top-level names that can be claimed and resolved on Sure DNS. Order matches the hosting picker.</summary>
    public static readonly string[] Tlds = { ".com", ".net", ".site", ".sure", ".xyz", ".cc", ".you" };

    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "sure", "www", "localhost", "settings", "hosting", "newtab", "history", "downloads", "performance", "favorites",
    };

    public static bool TryNormalizeTld(string? input, out string tld)
    {
        tld = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var value = input.Trim().ToLowerInvariant();
        if (!value.StartsWith('.')) value = "." + value;
        if (Array.IndexOf(Tlds, value) < 0) return false;
        tld = value;
        return true;
    }

    public static string GetTld(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return "";
        var value = domain.Trim().ToLowerInvariant().TrimEnd('.');
        foreach (var tld in Tlds)
        {
            if (value.EndsWith(tld, StringComparison.Ordinal)) return tld;
        }
        return "";
    }

    public static bool TryNormalizeLabel(string? input, out string label)
    {
        label = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var value = input.Trim().ToLowerInvariant();
        foreach (var tld in Tlds)
        {
            if (!value.EndsWith(tld, StringComparison.Ordinal)) continue;
            value = value[..^tld.Length];
            break;
        }
        if (value.StartsWith("www.", StringComparison.Ordinal)) value = value[4..];
        if (value.Length is < 1 or > 32) return false;
        if (value[0] == '-' || value[^1] == '-') return false;
        foreach (var c in value)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
        }
        if (Reserved.Contains(value)) return false;
        label = value;
        return true;
    }

    public static string ToDomain(string label, string? tld = null)
    {
        if (!TryNormalizeTld(tld, out var normalizedTld)) normalizedTld = DefaultTld;
        return label + normalizedTld;
    }

    public static bool TryNormalizeDomain(string? input, out string domain)
    {
        domain = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var value = input.Trim().ToLowerInvariant().TrimEnd('.');
        var tld = GetTld(value);
        if (tld.Length == 0) return false;
        var labelPart = value[..^tld.Length];
        if (!TryNormalizeLabel(labelPart, out var normalizedLabel)) return false;
        domain = normalizedLabel + tld;
        return true;
    }

    /// <summary>Parses browser hosts. "www.name.sure" maps to "name.sure".</summary>
    public static bool TryParseHost(string? host, out string domain)
    {
        domain = "";
        if (string.IsNullOrWhiteSpace(host)) return false;
        var value = host.Trim().ToLowerInvariant().TrimEnd('.');
        if (value.StartsWith("www.", StringComparison.Ordinal)) value = value[4..];
        if (!TryNormalizeDomain(value, out var normalized)) return false;
        domain = normalized;
        return true;
    }
}
