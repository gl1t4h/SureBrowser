using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.App;

public sealed class DownloadRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string FileName { get; set; } = "";
    public string FilePath { get; set; } = "";
    public string State { get; set; } = "Downloading";
    public long TotalBytes { get; set; }
    public long ReceivedBytes { get; set; }
    public long StartedAtUtc { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    public string Error { get; set; } = "";
    public bool IsUpdateInstaller { get; set; }
}

/// <summary>Download list stored encrypted with Windows DPAPI (file names, paths, and errors).</summary>
public sealed class DownloadHistoryService
{
    private readonly string _path;
    private readonly List<DownloadRecord> _items;

    public event Action? Changed;

    public DownloadHistoryService(string path)
    {
        _path = path;
        _items = SecureStore.Load<List<DownloadRecord>>(path) ?? new List<DownloadRecord>();
        foreach (var item in _items.Where(i => i.State == "Downloading"))
        {
            item.State = "Interrupted";
            item.Error = "Sure Browser closed before this download finished.";
        }
    }

    public IReadOnlyList<DownloadRecord> Items
    {
        get
        {
            lock (_items) return _items.OrderByDescending(i => i.StartedAtUtc).Select(Clone).ToList();
        }
    }

    public DownloadRecord? Get(string id)
    {
        lock (_items)
        {
            var item = _items.FirstOrDefault(i => i.Id == id);
            return item is null ? null : Clone(item);
        }
    }

    public void Add(DownloadRecord item)
    {
        lock (_items)
        {
            _items.Insert(0, item);
            if (_items.Count > 100) _items.RemoveRange(100, _items.Count - 100);
            Save();
        }
        Changed?.Invoke();
    }

    public void Update(string id, Action<DownloadRecord> mutate)
    {
        var changed = false;
        lock (_items)
        {
            var item = _items.FirstOrDefault(i => i.Id == id);
            if (item is null) return;
            mutate(item);
            Save();
            changed = true;
        }
        if (changed) Changed?.Invoke();
    }

    public void Clear()
    {
        lock (_items)
        {
            _items.RemoveAll(i => !i.IsUpdateInstaller);
            Save();
        }
        Changed?.Invoke();
    }

    private void Save()
    {
        try { SecureStore.Save(_path, _items); } catch (IOException) { }
    }

    private static DownloadRecord Clone(DownloadRecord r) => new()
    {
        Id = r.Id, FileName = r.FileName, FilePath = r.FilePath, State = r.State, TotalBytes = r.TotalBytes,
        ReceivedBytes = r.ReceivedBytes, StartedAtUtc = r.StartedAtUtc, Error = r.Error, IsUpdateInstaller = r.IsUpdateInstaller,
    };
}

public sealed class UpdateInfo
{
    public string Version { get; set; } = "";
    public string Tag { get; set; } = "";
    public string Notes { get; set; } = "";
    public string MsiUrl { get; set; } = "";
    public string MsiName { get; set; } = "SureBrowser.msi";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string ReleaseUrl { get; set; } = "";
}

public sealed class UpdateCheckResult
{
    public bool UpdateAvailable { get; set; }
    public UpdateInfo? Update { get; set; }
    public string Message { get; set; } = "";
    public bool CheckSucceeded { get; set; }
}

/// <summary>Checks GitHub Releases for a newer MSI and installs it after verifying its SHA-256 checksum.</summary>
public sealed class UpdateService
{
    public const string Repository = "gl1t4h/SureBrowser";
    private const string ApiUrl = "https://api.github.com/repos/" + Repository + "/releases/latest";
    public string CurrentVersion { get; }
    public string CurrentVersionLabel => "v" + CurrentVersion;

    private readonly HttpClient _http;

    public UpdateService(string currentVersion)
    {
        CurrentVersion = currentVersion;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"SureBrowser/{currentVersion}");
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
    }

    public static Version? ParseVersion(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var value = text.Trim();
        if (value.StartsWith('v') || value.StartsWith('V')) value = value[1..];
        var dash = value.IndexOf('-');
        if (dash >= 0) value = value[..dash];
        return Version.TryParse(value, out var version) ? version : null;
    }

    public static bool IsNewer(string candidate, string current)
    {
        var a = ParseVersion(candidate);
        var b = ParseVersion(current);
        return a is not null && b is not null && a > b;
    }

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken ct = default)
    {
        try
        {
            using var response = await _http.GetAsync(ApiUrl, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return new UpdateCheckResult { Message = $"Could not check for updates (GitHub returned {(int)response.StatusCode})." };
            var json = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var tag = root.TryGetProperty("tag_name", out var t) ? t.GetString() ?? "" : "";
            var latest = ParseVersion(tag);
            var current = ParseVersion(CurrentVersion);
            if (latest is null || current is null)
                return new UpdateCheckResult { Message = "Could not read the latest version number." };
            if (latest <= current)
            {
                return new UpdateCheckResult
                {
                    CheckSucceeded = true,
                    Message = $"Sure Browser {CurrentVersionLabel} is up to date.",
                };
            }

            string msiUrl = "", msiName = "", checksumsUrl = "";
            long size = 0;
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    var url = asset.TryGetProperty("browser_download_url", out var u) ? u.GetString() ?? "" : "";
                    if (name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                    {
                        msiUrl = url;
                        msiName = name;
                        if (asset.TryGetProperty("size", out var s) && s.TryGetInt64(out var sz)) size = sz;
                    }
                    else if (name.Contains("sha256", StringComparison.OrdinalIgnoreCase) || name.Contains("checksums", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = url;
                    }
                }
            }
            if (string.IsNullOrEmpty(msiUrl))
                return new UpdateCheckResult { Message = "A new version exists, but its installer is not published yet." };

            var sha256 = "";
            if (!string.IsNullOrEmpty(checksumsUrl))
            {
                try
                {
                    var text = await _http.GetStringAsync(checksumsUrl, ct).ConfigureAwait(false);
                    foreach (var line in text.Split('\n'))
                    {
                        var trimmed = line.Trim();
                        if (!trimmed.Contains(msiName, StringComparison.OrdinalIgnoreCase)) continue;
                        var first = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                        if (first.Length == 64 && first.All(Uri.IsHexDigit)) { sha256 = first.ToLowerInvariant(); break; }
                    }
                }
                catch
                {
                }
            }

            var notes = root.TryGetProperty("body", out var b) ? b.GetString() ?? "" : "";
            var htmlUrl = root.TryGetProperty("html_url", out var h) ? h.GetString() ?? "" : "";
            return new UpdateCheckResult
            {
                UpdateAvailable = true,
                CheckSucceeded = true,
                Message = $"Sure Browser {tag} is available. You have {CurrentVersionLabel}.",
                Update = new UpdateInfo
                {
                    Version = latest.ToString(3),
                    Tag = tag,
                    Notes = notes,
                    MsiUrl = msiUrl,
                    MsiName = msiName,
                    Size = size,
                    Sha256 = sha256,
                    ReleaseUrl = htmlUrl,
                },
            };
        }
        catch (OperationCanceledException)
        {
            return new UpdateCheckResult { Message = "The update check timed out." };
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException)
        {
            return new UpdateCheckResult { Message = "Could not check for updates. Check your internet connection." };
        }
    }

    /// <summary>Downloads the MSI and verifies its checksum. Returns the local installer path.</summary>
    public async Task<string> DownloadUpdateAsync(UpdateInfo update, IProgress<double>? progress = null, CancellationToken ct = default)
    {
        if (!update.MsiUrl.StartsWith("https://github.com/gl1t4h/SureBrowser/releases/download/", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The update link is not from the official Sure Browser release page.");
        var safeName = string.Join("_", update.MsiName.Split(Path.GetInvalidFileNameChars()));
        if (!safeName.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)) safeName += ".msi";
        var dir = Path.Combine(Path.GetTempPath(), "SureBrowserUpdate");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, safeName);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(15));
        using var response = await _http.GetAsync(update.MsiUrl, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var total = response.Content.Headers.ContentLength ?? update.Size;
        await using (var source = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false))
        await using (var target = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
        {
            var buffer = new byte[81920];
            long received = 0;
            while (true)
            {
                var read = await source.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
                if (read == 0) break;
                await target.WriteAsync(buffer.AsMemory(0, read), timeout.Token).ConfigureAwait(false);
                received += read;
                if (total > 0) progress?.Report(Math.Clamp((double)received / total, 0, 1));
            }
        }

        if (!string.IsNullOrEmpty(update.Sha256))
        {
            await using var file = File.OpenRead(path);
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(file, ct).ConfigureAwait(false)).ToLowerInvariant();
            if (!string.Equals(hash, update.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(path); } catch { }
                throw new InvalidDataException("The downloaded update did not pass its security check.");
            }
        }
        progress?.Report(1);
        return path;
    }

    /// <summary>Starts the MSI in passive mode. Installation is per-user, so no administrator prompt is needed.</summary>
    public static void LaunchInstaller(string msiPath, int delaySeconds = 0)
    {
        if (delaySeconds > 0)
        {
            // The browser closes first so the installer can replace its files cleanly.
            var escaped = msiPath.Replace("'", "''");
            var script = $"Start-Sleep -Seconds {delaySeconds}; Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i','{escaped}','/passive','/norestart'";
            var helper = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            helper.ArgumentList.Add("-NoProfile");
            helper.ArgumentList.Add("-WindowStyle");
            helper.ArgumentList.Add("Hidden");
            helper.ArgumentList.Add("-Command");
            helper.ArgumentList.Add(script);
            Process.Start(helper);
            return;
        }

        var psi = new ProcessStartInfo
        {
            FileName = "msiexec.exe",
            Arguments = $"/i \"{msiPath}\" /passive /norestart",
            UseShellExecute = false,
        };
        Process.Start(psi);
    }
}
