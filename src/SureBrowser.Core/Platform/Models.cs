using System.Text.Json;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Platform;

/// <summary>Plaintext account details that only the admin key can decrypt.</summary>
public sealed class AccountSecrets
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string AccountId { get; set; } = "";
    public long CreatedAtUtc { get; set; }
}

/// <summary>The signed part of an account record. Property order is fixed for hashing/signing.</summary>
public sealed class AccountRecordPayload
{
    public string AccountId { get; set; } = "";
    public string UsernameHash { get; set; } = "";
    public string OwnerPublicKey { get; set; } = "";
    public string AuthSalt { get; set; } = "";
    public int AuthIterations { get; set; }
    public string AuthHash { get; set; } = "";
    public SealedBox KeyWrap { get; set; } = new();
    public SealedBox SecretsBox { get; set; } = new();
    public long CreatedAtUtc { get; set; }
    public int Revision { get; set; } = 1;
}

/// <summary>
/// A Sure Network account stored on relays. No username or password is stored in plaintext:
/// UsernameHash is only a lookup hash, AuthHash is a PBKDF2-HMAC-SHA512 verifier, private keys
/// are wrapped with a key derived from the password, and the username/password copy is sealed
/// to the embedded admin public key.
/// </summary>
public sealed class AccountRecord
{
    public string AccountId { get; set; } = "";
    public string UsernameHash { get; set; } = "";
    public string OwnerPublicKey { get; set; } = "";
    public string AuthSalt { get; set; } = "";
    public int AuthIterations { get; set; }
    public string AuthHash { get; set; } = "";
    public SealedBox KeyWrap { get; set; } = new();
    public SealedBox SecretsBox { get; set; } = new();
    public long CreatedAtUtc { get; set; }
    public int Revision { get; set; } = 1;
    public string Signature { get; set; } = "";

    public AccountRecordPayload ToPayload() => new()
    {
        AccountId = AccountId,
        UsernameHash = UsernameHash,
        OwnerPublicKey = OwnerPublicKey,
        AuthSalt = AuthSalt,
        AuthIterations = AuthIterations,
        AuthHash = AuthHash,
        KeyWrap = KeyWrap,
        SecretsBox = SecretsBox,
        CreatedAtUtc = CreatedAtUtc,
        Revision = Revision,
    };

    public static byte[] SerializePayload(AccountRecordPayload payload) =>
        JsonSerializer.SerializeToUtf8Bytes(payload, JsonDefaults.Wire);

    public bool HasValidSignature()
    {
        if (!AccountCrypto.IsValidAccountId(AccountId)) return false;
        if (!AccountCrypto.IsValidUsernameHash(UsernameHash)) return false;
        if (OwnerPublicKey.Length < 40 || AuthSalt.Length < 16 || AuthHash.Length < 32) return false;
        if (AuthIterations < AccountCrypto.MinIterations || AuthIterations > 5_000_000) return false;
        if (Revision < 1 || CreatedAtUtc <= 0) return false;
        if (string.IsNullOrEmpty(KeyWrap.C) || string.IsNullOrEmpty(SecretsBox.C)) return false;
        var bytes = SerializePayload(ToPayload());
        return UserIdentity.VerifyOwner(OwnerPublicKey, bytes, Signature);
    }

    public AccountRecord Clone() => new()
    {
        AccountId = AccountId,
        UsernameHash = UsernameHash,
        OwnerPublicKey = OwnerPublicKey,
        AuthSalt = AuthSalt,
        AuthIterations = AuthIterations,
        AuthHash = AuthHash,
        KeyWrap = new SealedBox { P = KeyWrap.P, N = KeyWrap.N, C = KeyWrap.C },
        SecretsBox = new SealedBox { P = SecretsBox.P, N = SecretsBox.N, C = SecretsBox.C },
        CreatedAtUtc = CreatedAtUtc,
        Revision = Revision,
        Signature = Signature,
    };
}

public static class ModerationTypes
{
    public const string UserBan = "user-ban";
    public const string UserTempBan = "user-temp-ban";
    public const string UserUnban = "user-unban";
    public const string DomainBan = "domain-ban";
    public const string DomainRevoke = "domain-revoke";

    public static bool IsUserAction(string type) =>
        type is UserBan or UserTempBan or UserUnban;

    public static bool IsDomainAction(string type) =>
        type is DomainBan or DomainRevoke;
}

/// <summary>An admin-signed moderation action replicated across relays.</summary>
public sealed class ModerationRecord
{
    public string ActionId { get; set; } = "";
    public string Type { get; set; } = "";
    public string Target { get; set; } = "";
    public string Username { get; set; } = "";
    public long UntilUtc { get; set; }
    public long CreatedAtUtc { get; set; }
    public string Signature { get; set; } = "";

    public string SigningString() => AdminKeys.ModerationSigningString(Type, Target, UntilUtc, CreatedAtUtc, ActionId);

    public bool HasValidSignature()
    {
        if (ActionId.Length < 8 || ActionId.Length > 64 || CreatedAtUtc <= 0) return false;
        if (ModerationTypes.IsUserAction(Type))
        {
            if (!AccountCrypto.IsValidAccountId(Target)) return false;
            if (Type == ModerationTypes.UserTempBan && UntilUtc <= 0) return false;
        }
        else if (ModerationTypes.IsDomainAction(Type))
        {
            if (!Domains.TryNormalizeDomain(Target, out var domain) || !string.Equals(domain, Target, StringComparison.Ordinal)) return false;
            if (UntilUtc != 0) return false;
        }
        else
        {
            return false;
        }
        return AdminKeys.VerifyModerationSignature(Type, Target, UntilUtc, CreatedAtUtc, ActionId, Signature);
    }

    public string ToRevocationProof()
    {
        if (Type != ModerationTypes.DomainRevoke) throw new InvalidOperationException("Only domain revocations have a proof.");
        return AdminKeys.CreateRevocationProof(Target, ActionId, CreatedAtUtc, Signature);
    }

    public ModerationRecord Clone() => new()
    {
        ActionId = ActionId, Type = Type, Target = Target, Username = Username,
        UntilUtc = UntilUtc, CreatedAtUtc = CreatedAtUtc, Signature = Signature,
    };
}
