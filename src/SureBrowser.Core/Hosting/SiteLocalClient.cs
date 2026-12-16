using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Hosting;

/// <summary>Forwards a site request to a local site process or static server on loopback only.</summary>
public static class SiteLocalClient
{
    private static readonly SocketsHttpHandler Handler = new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        UseProxy = false,
        ConnectTimeout = TimeSpan.FromSeconds(5),
    };

    private static readonly HttpClient Client = new(Handler) { Timeout = TimeSpan.FromSeconds(25) };
    private static readonly ConcurrentDictionary<int, string> BaseUris = new();
    private const int MaxBodyBytes = 8 * 1024 * 1024;

    public static void ForgetPort(int port) => BaseUris.TryRemove(port, out _);

    private static async Task<string?> ResolveBaseUriAsync(int port, CancellationToken ct)
    {
        if (BaseUris.TryGetValue(port, out var cached)) return cached;
        foreach (var (host, prefix) in new[] { ("127.0.0.1", "127.0.0.1"), ("::1", "[::1]") })
        {
            try
            {
                using var probe = new TcpClient();
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromMilliseconds(800));
                await probe.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
                var baseUri = $"http://{prefix}:{port}";
                BaseUris[port] = baseUri;
                return baseUri;
            }
            catch
            {
            }
        }
        return null;
    }

    public static async Task<bool> WaitForPortAsync(int port, int timeoutMs, Func<bool>? hasExited, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            if (hasExited is not null && hasExited()) return false;
            if (await ResolveBaseUriAsync(port, ct).ConfigureAwait(false) is not null) return true;
            try { await Task.Delay(250, ct).ConfigureAwait(false); } catch { break; }
        }
        return false;
    }

    public static async Task<SiteHttpResponse> FetchAsync(int port, string domain, SiteHttpRequest request, CancellationToken ct)
    {
        var baseUri = await ResolveBaseUriAsync(port, ct).ConfigureAwait(false);
        if (baseUri is null) return SiteHttpResponse.FromError("The local site is not listening on its port.");
        try
        {
            var path = string.IsNullOrEmpty(request.Path) ? "/" : request.Path;
            if (!path.StartsWith('/')) path = "/" + path;
            using var message = new HttpRequestMessage(new HttpMethod(string.IsNullOrWhiteSpace(request.Method) ? "GET" : request.Method), baseUri + path);
            var body = string.IsNullOrEmpty(request.BodyBase64) ? Array.Empty<byte>() : Convert.FromBase64String(request.BodyBase64);
            if (body.Length > 0)
            {
                message.Content = new ByteArrayContent(body);
            }

            foreach (var kv in request.Headers)
            {
                if (IsHopByHop(kv.Key) || kv.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                    kv.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    kv.Key.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase)) continue;
                if (!message.Headers.TryAddWithoutValidation(kv.Key, kv.Value))
                    message.Content?.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
            message.Headers.Host = domain;
            message.Headers.TryAddWithoutValidation("X-Forwarded-Host", domain);
            message.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "http");
            message.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");

            using var response = await Client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var bytes = await ReadLimitedAsync(response.Content, ct).ConfigureAwait(false);
            var result = new SiteHttpResponse
            {
                Status = (int)response.StatusCode,
                BodyBase64 = Convert.ToBase64String(bytes),
            };

            var cookies = new List<string>();
            foreach (var header in response.Headers)
            {
                if (IsHopByHop(header.Key) || header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                if (header.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                {
                    cookies.AddRange(header.Value);
                    continue;
                }
                result.Headers[header.Key] = string.Join(", ", header.Value);
            }
            foreach (var header in response.Content.Headers)
            {
                if (IsHopByHop(header.Key) || header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                if (header.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                {
                    cookies.AddRange(header.Value);
                    continue;
                }
                result.Headers[header.Key] = string.Join(", ", header.Value);
            }
            if (cookies.Count > 0) result.Headers["Set-Cookie"] = string.Join("\n", cookies);
            if (result.Headers.TryGetValue("Location", out var location) &&
                location.StartsWith(baseUri, StringComparison.OrdinalIgnoreCase))
                result.Headers["Location"] = "http://" + domain + location[baseUri.Length..];
            if (!result.Headers.ContainsKey("Content-Type"))
                result.Headers["Content-Type"] = response.Content.Headers.ContentType?.ToString() ?? "application/octet-stream";
            return result;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or IOException or FormatException)
        {
            return SiteHttpResponse.FromError("The local site did not answer.");
        }
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0) break;
            if (ms.Length + read > MaxBodyBytes) throw new IOException("Response body is too large.");
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }

    public static bool IsHopByHop(string name) =>
        name.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Proxy-Authenticate", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("TE", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Trailer", StringComparison.OrdinalIgnoreCase);
}
