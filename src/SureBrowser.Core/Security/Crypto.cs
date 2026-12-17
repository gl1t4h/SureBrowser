using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace SureBrowser.Core.Security;

/// <summary>Per-user identity keys. Owner key signs domain records; site key decrypts tunneled site requests.</summary>
public sealed class UserIdentity : IDisposable
{
    public ECDsa OwnerKey { get; }
    public ECDiffieHellman SiteKey { get; }

    private UserIdentity(ECDsa ownerKey, ECDiffieHellman siteKey)
    {
        OwnerKey = ownerKey;
        SiteKey = siteKey;
    }

    public string OwnerPublicKeyB64 => Convert.ToBase64String(OwnerKey.ExportSubjectPublicKeyInfo());
    public string SitePublicKeyB64 => Convert.ToBase64String(SiteKey.ExportSubjectPublicKeyInfo());

    public static UserIdentity CreateNew() =>
        new(ECDsa.Create(ECCurve.NamedCurves.nistP256), ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));

    public static UserIdentity FromPrivateKeys(string ownerPkcs8Base64, string sitePkcs8Base64)
    {
        var owner = ECDsa.Create();
        owner.ImportPkcs8PrivateKey(Convert.FromBase64String(ownerPkcs8Base64), out _);
        var site = ECDiffieHellman.Create();
        site.ImportPkcs8PrivateKey(Convert.FromBase64String(sitePkcs8Base64), out _);
        return new UserIdentity(owner, site);
    }

    public byte[] ExportOwnerPrivateKey() => OwnerKey.ExportPkcs8PrivateKey();
    public byte[] ExportSitePrivateKey() => SiteKey.ExportPkcs8PrivateKey();

    public static UserIdentity LoadOrCreate(string path)
    {
        var bytes = SecureStore.LoadBytes(path);
        if (bytes is not null)
        {
            try
            {
                using var doc = JsonDocument.Parse(bytes);
                var owner = ECDsa.Create();
                owner.ImportPkcs8PrivateKey(Convert.FromBase64String(doc.RootElement.GetProperty("owner").GetString()!), out _);
                var site = ECDiffieHellman.Create();
                site.ImportPkcs8PrivateKey(Convert.FromBase64String(doc.RootElement.GetProperty("site").GetString()!), out _);
                return new UserIdentity(owner, site);
            }
            catch (Exception ex) when (ex is CryptographicException or KeyNotFoundException or JsonException)
            {
                // A damaged key file is replaced with a new identity.
            }
        }

        var created = new UserIdentity(ECDsa.Create(ECCurve.NamedCurves.nistP256), ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));
        created.Save(path);
        return created;
    }

    public void Save(string path)
    {
        var bundle = new Dictionary<string, string>
        {
            ["owner"] = Convert.ToBase64String(OwnerKey.ExportPkcs8PrivateKey()),
            ["site"] = Convert.ToBase64String(SiteKey.ExportPkcs8PrivateKey()),
        };
        SecureStore.Save(path, bundle);
    }

    public string SignOwner(byte[] data) =>
        Convert.ToBase64String(OwnerKey.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    public static bool VerifyOwner(string ownerPublicKeyB64, byte[] data, string signatureB64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(ownerPublicKeyB64), out _);
            return ecdsa.VerifyData(data, Convert.FromBase64String(signatureB64), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        OwnerKey.Dispose();
        SiteKey.Dispose();
    }
}

/// <summary>TLS certificate and encryption key for this volunteer node. Node ID is the certificate fingerprint.</summary>
public sealed class NodeIdentity : IDisposable
{
    public X509Certificate2 Certificate { get; }
    public ECDiffieHellman EncryptionKey { get; }
    public string NodeId { get; }

    private NodeIdentity(X509Certificate2 certificate, ECDiffieHellman encryptionKey)
    {
        Certificate = certificate;
        EncryptionKey = encryptionKey;
        NodeId = ComputeNodeId(certificate);
    }

    public string EncryptionPublicKeyB64 => Convert.ToBase64String(EncryptionKey.ExportSubjectPublicKeyInfo());

    public static string ComputeNodeId(X509Certificate2 cert) =>
        Convert.ToHexString(SHA256.HashData(cert.RawData)).ToLowerInvariant();

    public static string ComputeNodeId(System.Security.Cryptography.X509Certificates.X509Certificate cert)
    {
        using var copy = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        return ComputeNodeId(copy);
    }

    public static NodeIdentity LoadOrCreate(string path)
    {
        var bytes = SecureStore.LoadBytes(path);
        if (bytes is not null)
        {
            try
            {
                using var doc = JsonDocument.Parse(bytes);
                var pfx = Convert.FromBase64String(doc.RootElement.GetProperty("pfx").GetString()!);
                var cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
                var key = ECDiffieHellman.Create();
                key.ImportPkcs8PrivateKey(Convert.FromBase64String(doc.RootElement.GetProperty("enc").GetString()!), out _);
                return new NodeIdentity(cert, key);
            }
            catch (Exception ex) when (ex is CryptographicException or KeyNotFoundException or JsonException)
            {
            }
        }

        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Sure DNS Node", signing, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        var createdCert = X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
        var createdKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var created = new NodeIdentity(createdCert, createdKey);
        created.Save(path);
        return created;
    }

    public void Save(string path)
    {
        var bundle = new Dictionary<string, string>
        {
            ["pfx"] = Convert.ToBase64String(Certificate.Export(X509ContentType.Pfx)),
            ["enc"] = Convert.ToBase64String(EncryptionKey.ExportPkcs8PrivateKey()),
        };
        SecureStore.Save(path, bundle);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        EncryptionKey.Dispose();
    }
}

/// <summary>An encrypted box. P is the sender ephemeral public key when a new key exchange is used.</summary>
public sealed class SealedBox
{
    public string P { get; set; } = "";
    public string N { get; set; } = "";
    public string C { get; set; } = "";
}

/// <summary>Elliptic-curve integrated encryption (ECDH P-256 + AES-256-GCM).</summary>
public static class Ecies
{
    private static readonly byte[] Aad = "SureBrowser/v1"u8.ToArray();

    public static (SealedBox Box, byte[] Key) EncryptTo(string recipientPublicKeyB64, byte[] plaintext)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var recipient = ECDiffieHellman.Create();
        recipient.ImportSubjectPublicKeyInfo(Convert.FromBase64String(recipientPublicKeyB64), out _);
        var shared = ephemeral.DeriveKeyMaterial(recipient.PublicKey);
        var key = Derive(shared);
        var box = EncryptWithKey(key, plaintext);
        box.P = Convert.ToBase64String(ephemeral.ExportSubjectPublicKeyInfo());
        return (box, key);
    }

    public static (byte[] Plaintext, byte[] Key) Decrypt(ECDiffieHellman recipientPrivateKey, SealedBox box)
    {
        if (string.IsNullOrEmpty(box.P)) throw new CryptographicException("Missing ephemeral key.");
        using var ephemeral = ECDiffieHellman.Create();
        ephemeral.ImportSubjectPublicKeyInfo(Convert.FromBase64String(box.P), out _);
        var shared = recipientPrivateKey.DeriveKeyMaterial(ephemeral.PublicKey);
        var key = Derive(shared);
        return (DecryptWithKey(key, box), key);
    }

    public static SealedBox EncryptWithKey(byte[] key, byte[] plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plaintext, cipher, tag, Aad);
        var combined = new byte[cipher.Length + tag.Length];
        Buffer.BlockCopy(cipher, 0, combined, 0, cipher.Length);
        Buffer.BlockCopy(tag, 0, combined, cipher.Length, tag.Length);
        return new SealedBox
        {
            N = Convert.ToBase64String(nonce),
            C = Convert.ToBase64String(combined),
        };
    }

    public static byte[] DecryptWithKey(byte[] key, SealedBox box)
    {
        var combined = Convert.FromBase64String(box.C);
        var nonce = Convert.FromBase64String(box.N);
        if (combined.Length < 16 || nonce.Length != 12) throw new CryptographicException("Invalid box.");
        var cipher = combined.AsSpan(0, combined.Length - 16);
        var tag = combined.AsSpan(combined.Length - 16, 16);
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(nonce, cipher, tag, plain, Aad);
        return plain;
    }

    private static byte[] Derive(byte[] shared) =>
        SHA256.HashData(shared.Concat("SureBrowser.E2E.v1"u8.ToArray()).ToArray());

    public static string Serialize(SealedBox box) => JsonSerializer.Serialize(box, JsonDefaults.Wire);

    public static SealedBox Deserialize(string json) =>
        JsonSerializer.Deserialize<SealedBox>(json, JsonDefaults.Wire) ?? throw new CryptographicException("Invalid sealed box.");

    public static string RandomHex(int bytes = 16) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();
}
