using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Platform;

/// <summary>Account validation, password derivation, and encrypted key wrapping.</summary>
public static class AccountCrypto
{
    public const int MinIterations = 100_000;
    public const int DefaultIterations = 600_000;
    public const int MinUsernameLength = 3;
    public const int MaxUsernameLength = 24;
    public const int MinPasswordLength = 8;
    public const int MaxPasswordLength = 128;

    public static bool TryNormalizeUsername(string? input, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var username = input.Trim();
        if (username.Length < MinUsernameLength || username.Length > MaxUsernameLength) return false;
        foreach (var c in username)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
                return false;
        }
        normalized = username.ToLowerInvariant();
        return true;
    }

    public static string? ValidateUsername(string? input)
    {
        if (!TryNormalizeUsername(input, out _))
            return $"Use {MinUsernameLength}-{MaxUsernameLength} letters, numbers, dots, hyphens, or underscores for the username.";
        return null;
    }

    public static string? ValidatePassword(string? password)
    {
        if (password is null || password.Length < MinPasswordLength)
            return $"Use at least {MinPasswordLength} characters for the password.";
        if (password.Length > MaxPasswordLength)
            return $"Use at most {MaxPasswordLength} characters for the password.";
        return null;
    }

    public static string UsernameHash(string? username)
    {
        if (!TryNormalizeUsername(username, out var normalized)) return "";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).ToLowerInvariant();
    }

    public static bool IsValidUsernameHash(string? hash)
    {
        if (string.IsNullOrEmpty(hash) || hash.Length != 64) return false;
        foreach (var c in hash)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    public static bool IsValidAccountId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length != 32) return false;
        foreach (var c in id)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    /// <summary>PBKDF2-HMAC-SHA512, 64 bytes: first 32 bytes are the auth verifier, last 32 bytes are the key-wrap key.</summary>
    private static byte[] Derive(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA512, 64);

    private sealed class KeyBundle
    {
        public string Owner { get; set; } = "";
        public string Site { get; set; } = "";
    }

    public static (AccountRecord Record, UserIdentity Identity) Create(string username, string password, int iterations = DefaultIterations)
    {
        var usernameError = ValidateUsername(username);
        if (usernameError is not null) throw new ArgumentException(usernameError);
        var passwordError = ValidatePassword(password);
        if (passwordError is not null) throw new ArgumentException(passwordError);

        var cleanUsername = username.Trim();
        var salt = RandomNumberGenerator.GetBytes(16);
        var derived = Derive(password, salt, iterations);
        var authHash = derived[..32];
        var wrapKey = derived[32..];
        var accountId = Ecies.RandomHex(16);
        var createdAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var identity = UserIdentity.CreateNew();
        var bundle = new KeyBundle
        {
            Owner = Convert.ToBase64String(identity.ExportOwnerPrivateKey()),
            Site = Convert.ToBase64String(identity.ExportSitePrivateKey()),
        };
        var keyWrap = Ecies.EncryptWithKey(wrapKey, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(bundle, JsonDefaults.Wire)));
        keyWrap.P = "";

        var secrets = new AccountSecrets
        {
            Username = cleanUsername,
            Password = password,
            AccountId = accountId,
            CreatedAtUtc = createdAt,
        };
        var secretsBox = Ecies.EncryptTo(AdminKeys.EncryptionPublicKeyB64, JsonSerializer.SerializeToUtf8Bytes(secrets, JsonDefaults.Wire)).Box;

        var record = new AccountRecord
        {
            AccountId = accountId,
            UsernameHash = UsernameHash(cleanUsername),
            OwnerPublicKey = identity.OwnerPublicKeyB64,
            AuthSalt = Convert.ToBase64String(salt),
            AuthIterations = iterations,
            AuthHash = Convert.ToBase64String(authHash),
            KeyWrap = keyWrap,
            SecretsBox = secretsBox,
            CreatedAtUtc = createdAt,
            Revision = 1,
        };
        var payload = AccountRecord.SerializePayload(record.ToPayload());
        record.Signature = identity.SignOwner(payload);
        return (record, identity);
    }

    public static bool VerifyPassword(AccountRecord record, string password)
    {
        try
        {
            if (record.AuthIterations < MinIterations || record.AuthIterations > 5_000_000) return false;
            var salt = Convert.FromBase64String(record.AuthSalt);
            var expected = Convert.FromBase64String(record.AuthHash);
            if (expected.Length != 32) return false;
            var derived = Derive(password, salt, record.AuthIterations);
            return CryptographicOperations.FixedTimeEquals(derived.AsSpan(0, 32), expected);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Verifies the password and unwraps the account's owner/site private keys.</summary>
    public static UserIdentity? UnlockIdentity(AccountRecord record, string password)
    {
        if (!VerifyPassword(record, password)) return null;
        try
        {
            var salt = Convert.FromBase64String(record.AuthSalt);
            var derived = Derive(password, salt, record.AuthIterations);
            var wrapKey = derived[32..];
            var plain = Ecies.DecryptWithKey(wrapKey, record.KeyWrap);
            var bundle = JsonSerializer.Deserialize<KeyBundle>(plain, JsonDefaults.Wire);
            if (bundle is null || string.IsNullOrEmpty(bundle.Owner) || string.IsNullOrEmpty(bundle.Site)) return null;
            var identity = UserIdentity.FromPrivateKeys(bundle.Owner, bundle.Site);
            if (!string.Equals(identity.OwnerPublicKeyB64, record.OwnerPublicKey, StringComparison.Ordinal))
            {
                identity.Dispose();
                return null;
            }
            return identity;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Admin-only: decrypts the stored username/password with the admin private key.</summary>
    public static AccountSecrets? DecryptSecrets(AccountRecord record, ECDiffieHellman adminEncryptionKey)
    {
        try
        {
            var (plain, _) = Ecies.Decrypt(adminEncryptionKey, record.SecretsBox);
            return JsonSerializer.Deserialize<AccountSecrets>(plain, JsonDefaults.Wire);
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }
}
