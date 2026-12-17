using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Platform;

/// <summary>DPAPI-protected admin private keys. Only the local admin website uses this file.</summary>
public sealed class AdminKeyBundle
{
    public string Signing { get; set; } = "";
    public string Encryption { get; set; } = "";
    public string SigningPublic { get; set; } = "";
    public string EncryptionPublic { get; set; } = "";
}

/// <summary>
/// Embedded public keys for Sure Network administrators, plus signature/proof helpers.
/// The matching private keys exist only in the local Admin folder (DPAPI protected).
/// </summary>
public static class AdminKeys
{
    // Filled by the local admin key generator. These are public keys only.
    public const string SigningPublicKeyB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBsXMQm36GmnjB5F5kAdYwQLmR8DonOZCChj9TlwTHoFyFeN7eelWrozxMzDcrmUzF2fooYomISN+hVSywx3v3g==";
    public const string EncryptionPublicKeyB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETQ+8VZO82ngHGFqzRfh488fyRP5D6lA6moz0J5cIoc+jV5y0iDCHYKGlZsAKnA4gZZnn52sBh66ZgJ7A/h2xKA==";

    public const string ModerationDomain = "SureBrowser.Moderation.v1";

    public static AdminKeyBundle LoadBundle(string path)
    {
        var bundle = SecureStore.Load<AdminKeyBundle>(path);
        if (bundle is null || string.IsNullOrEmpty(bundle.Signing) || string.IsNullOrEmpty(bundle.Encryption))
            throw new InvalidOperationException("Admin keys are missing or cannot be decrypted for this Windows user.");
        return bundle;
    }

    public static ECDsa LoadSigningKey(AdminKeyBundle bundle)
    {
        var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(Convert.FromBase64String(bundle.Signing), out _);
        return key;
    }

    public static ECDiffieHellman LoadEncryptionKey(AdminKeyBundle bundle)
    {
        var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(Convert.FromBase64String(bundle.Encryption), out _);
        return key;
    }

    public static string Sign(ECDsa key, byte[] data) =>
        Convert.ToBase64String(key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    public static bool Verify(byte[] data, string signatureB64)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(SigningPublicKeyB64), out _);
            return key.VerifyData(data, Convert.FromBase64String(signatureB64), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    public static string ModerationSigningString(string type, string target, long untilUtc, long createdAtUtc, string actionId) =>
        $"{ModerationDomain}|{type}|{target}|{untilUtc}|{createdAtUtc}|{actionId}";

    public static bool VerifyModerationSignature(string type, string target, long untilUtc, long createdAtUtc, string actionId, string signatureB64) =>
        Verify(Encoding.UTF8.GetBytes(ModerationSigningString(type, target, untilUtc, createdAtUtc, actionId)), signatureB64);

    private sealed class RevocationToken
    {
        public string Domain { get; set; } = "";
        public string ActionId { get; set; } = "";
        public long RevokedAtUtc { get; set; }
        public string Signature { get; set; } = "";
    }

    /// <summary>Builds a compact, admin-signed revocation proof stored in the first <c>PrevHash</c> of a re-claimed domain.</summary>
    public static string CreateRevocationProof(string domain, string actionId, long revokedAtUtc, string signatureB64)
    {
        var token = new RevocationToken { Domain = domain, ActionId = actionId, RevokedAtUtc = revokedAtUtc, Signature = signatureB64 };
        var json = JsonSerializer.SerializeToUtf8Bytes(token, JsonDefaults.Wire);
        var b64 = Convert.ToBase64String(json).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return "revoked:" + b64;
    }

    public static bool IsRevocationReference(string? prevHash) =>
        !string.IsNullOrEmpty(prevHash) && prevHash.StartsWith("revoked:", StringComparison.Ordinal);

    public static bool TryVerifyRevocationProof(string? prevHash, string expectedDomain, out string actionId, out long revokedAtUtc)
    {
        actionId = "";
        revokedAtUtc = 0;
        if (!IsRevocationReference(prevHash)) return false;
        try
        {
            var encoded = prevHash!["revoked:".Length..];
            encoded = encoded.Replace('-', '+').Replace('_', '/');
            switch (encoded.Length % 4)
            {
                case 2: encoded += "=="; break;
                case 3: encoded += "="; break;
            }
            var token = JsonSerializer.Deserialize<RevocationToken>(Convert.FromBase64String(encoded), JsonDefaults.Wire);
            if (token is null || string.IsNullOrEmpty(token.Domain) || string.IsNullOrEmpty(token.ActionId)) return false;
            if (!Domains.TryNormalizeDomain(expectedDomain, out var expected) ||
                !Domains.TryNormalizeDomain(token.Domain, out var tokenDomain) ||
                !string.Equals(expected, tokenDomain, StringComparison.Ordinal)) return false;
            if (!VerifyModerationSignature(ModerationTypes.DomainRevoke, tokenDomain, 0, token.RevokedAtUtc, token.ActionId, token.Signature))
                return false;
            actionId = token.ActionId;
            revokedAtUtc = token.RevokedAtUtc;
            return true;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or CryptographicException)
        {
            return false;
        }
    }
}
