using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SureBrowser.Core.Security;

/// <summary>Shared JSON settings. Wire and storage data use the same stable naming policy.</summary>
public static class JsonDefaults
{
    public static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        WriteIndented = false,
    };

    public static readonly JsonSerializerOptions Pretty = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };
}

/// <summary>
/// Stores user data encrypted for the current Windows user (DPAPI).
/// No plaintext user data is written to disk by Sure Browser.
/// </summary>
public static class SecureStore
{
    private static readonly byte[] Entropy = "SureBrowser.UserData.v1"u8.ToArray();

    public static void Save<T>(string path, T value)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(value, JsonDefaults.Wire);
        SaveBytes(path, json);
    }

    public static T? Load<T>(string path)
    {
        var bytes = LoadBytes(path);
        if (bytes is null || bytes.Length == 0) return default;
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, JsonDefaults.Wire);
        }
        catch (JsonException)
        {
            return default;
        }
    }

    public static void SaveBytes(string path, byte[] plaintext)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var cipher = ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.CurrentUser);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, cipher);
        File.Move(tmp, path, overwrite: true);
    }

    public static byte[]? LoadBytes(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            var cipher = File.ReadAllBytes(path);
            return ProtectedData.Unprotect(cipher, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public static void Delete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException)
        {
        }
    }
}
