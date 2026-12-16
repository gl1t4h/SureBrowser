using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SureBrowser.Core.Dns;

namespace SureBrowser.Core.Hosting;

/// <summary>
/// Loopback HTTP proxy used only by this browser. It routes Sure DNS names (all Domains.Tlds) through
/// Sure DNS and encrypted volunteer relays when a signed record exists, forwards normal HTTP, and
/// tunnels HTTPS untouched (CONNECT).
/// It keeps no logs and never stores or displays addresses.
/// </summary>
public sealed class LocalProxyServer : IAsyncDisposable
{
    private const int MaxBodyBytes = 8 * 1024 * 1024;

    private static readonly HttpClient ForwardClient = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(12),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    })
    {
        Timeout = TimeSpan.FromSeconds(60),
    };

    private static readonly HashSet<string> ForwardRequestAllowList = new(StringComparer.OrdinalIgnoreCase)
    {
        "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Cookie", "Referer", "Origin",
        "Content-Type", "Authorization", "Cache-Control", "Pragma", "If-None-Match", "If-Modified-Since", "Range",
    };

    private static readonly HashSet<string> SureRequestHeaderAllowList = new(StringComparer.OrdinalIgnoreCase)
    {
        "User-Agent", "Accept", "Accept-Language", "Cookie", "Referer", "Origin",
        "Content-Type", "Cache-Control", "X-Requested-With",
    };

    private readonly SureNode _node;
    private readonly SiteHostingService _hosting;
    private readonly ConcurrentDictionary<string, (bool Found, DateTime ExpiresUtc)> _sureDomainCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;

    public int Port { get; }

    public LocalProxyServer(SureNode node, SiteHostingService hosting)
    {
        _node = node;
        _hosting = hosting;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (ct.IsCancellationRequested) break;
                continue;
            }
            _ = Task.Run(() => HandleClientSafelyAsync(client, ct), ct);
        }
    }

    private async Task HandleClientSafelyAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(55));
            try
            {
                client.NoDelay = true;
                var stream = client.GetStream();
                await HandleClientAsync(stream, timeout.Token).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private async Task HandleClientAsync(NetworkStream stream, CancellationToken ct)
    {
        var head = await ReadHeaderAsync(stream, ct).ConfigureAwait(false);
        if (string.IsNullOrEmpty(head)) return;
        var lines = head.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0) return;
        var requestLine = lines[0].Split(' ', 3);
        if (requestLine.Length < 3) return;
        var method = requestLine[0].ToUpperInvariant();
        var target = requestLine[1];
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < lines.Length; i++)
        {
            var idx = lines[i].IndexOf(':');
            if (idx <= 0) continue;
            var key = lines[i][..idx].Trim();
            var value = lines[i][(idx + 1)..].Trim();
            if (headers.TryGetValue(key, out var old)) headers[key] = old + ", " + value;
            else headers[key] = value;
        }

        if (method == "CONNECT")
        {
            await HandleConnectAsync(stream, target, ct).ConfigureAwait(false);
            return;
        }

        byte[] body;
        try
        {
            body = await ReadBodyAsync(stream, headers, ct).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            await WriteSimpleErrorAsync(stream, 413, "Payload Too Large", "The request body is too large.", false, ct).ConfigureAwait(false);
            return;
        }

        Uri? uri = null;
        string host;
        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(target, UriKind.Absolute, out var absolute))
        {
            uri = absolute;
            host = absolute.Host;
        }
        else
        {
            var hostHeader = headers.GetValueOrDefault("Host") ?? "";
            host = StripPort(hostHeader);
            var path = target.StartsWith('/') ? target : "/" + target;
            if (!string.IsNullOrEmpty(hostHeader) && Uri.TryCreate("http://" + hostHeader + path, UriKind.Absolute, out var built))
                uri = built;
        }

        if (string.Equals(host, "sure", StringComparison.OrdinalIgnoreCase))
        {
            await HandleSureAsync(stream, method, target, uri, headers, body, "", ct).ConfigureAwait(false);
            return;
        }
        if (Domains.TryParseHost(host, out var domain) && await IsSureDomainAsync(domain, ct).ConfigureAwait(false))
        {
            await HandleSureAsync(stream, method, target, uri, headers, body, domain, ct).ConfigureAwait(false);
            return;
        }

        if (uri is null)
        {
            await WriteSimpleErrorAsync(stream, 400, "Bad Request", "Sure Browser could not understand that address.", false, ct).ConfigureAwait(false);
            return;
        }
        await HandleForwardHttpAsync(stream, method, uri, headers, body, ct).ConfigureAwait(false);
    }

    private async Task HandleConnectAsync(NetworkStream clientStream, string target, CancellationToken ct)
    {
        var hostHeader = target;
        var port = 443;
        if (Uri.TryCreate("http://" + target, UriKind.Absolute, out var parsed))
        {
            hostHeader = parsed.Host;
            port = parsed.Port;
        }
        else
        {
            var idx = target.LastIndexOf(':');
            if (idx > 0)
            {
                hostHeader = target[..idx];
                int.TryParse(target[(idx + 1)..], out port);
            }
        }

        if (Domains.TryParseHost(StripBrackets(hostHeader), out var domain) &&
            (Domains.GetTld(domain) == Domains.Suffix || _node.Registry.GetLatest(domain) is not null))
        {
            var page = Pages.Error($"Sure sites use an http:// address. Open http://{domain} instead.");
            var bytes = Encoding.UTF8.GetBytes(page);
            var header = $"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
            await clientStream.WriteAsync(Encoding.ASCII.GetBytes(header), ct).ConfigureAwait(false);
            await clientStream.WriteAsync(bytes, ct).ConfigureAwait(false);
            return;
        }

        using var upstream = new TcpClient { NoDelay = true };
        try
        {
            using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectTimeout.CancelAfter(TimeSpan.FromSeconds(12));
            await upstream.ConnectAsync(hostHeader, port, connectTimeout.Token).ConfigureAwait(false);
        }
        catch
        {
            await WriteSimpleErrorAsync(clientStream, 502, "Bad Gateway", "The secure connection could not be opened.", false, ct).ConfigureAwait(false);
            return;
        }

        await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
        await clientStream.FlushAsync(ct).ConfigureAwait(false);
        using var upstreamStream = upstream.GetStream();
        var a = clientStream.CopyToAsync(upstreamStream, ct);
        var b = upstreamStream.CopyToAsync(clientStream, ct);
        try { await Task.WhenAny(a, b).ConfigureAwait(false); } catch { }
        try { upstream.Close(); } catch { }
        try { await Task.WhenAll(a, b).WaitAsync(TimeSpan.FromMilliseconds(300)).ConfigureAwait(false); } catch { }
    }

    private async Task HandleForwardHttpAsync(NetworkStream clientStream, string method, Uri uri,
        Dictionary<string, string> headers, byte[] body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), uri);
        if (body.Length > 0 || method is "POST" or "PUT" or "PATCH")
            request.Content = new ByteArrayContent(body);

        foreach (var kv in headers)
        {
            if (!ForwardRequestAllowList.Contains(kv.Key) || kv.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) continue;
            if (!request.Headers.TryAddWithoutValidation(kv.Key, kv.Value))
                request.Content?.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }
        if (headers.TryGetValue("Content-Type", out var contentType) && request.Content is not null)
            request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);

        HttpResponseMessage response;
        try
        {
            response = await ForwardClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            await WriteSimpleErrorAsync(clientStream, 504, "Gateway Timeout", "This page took too long to answer.", false, ct).ConfigureAwait(false);
            return;
        }

        using (response)
        {
            var headOnly = method == "HEAD";
            var contentLength = response.Content.Headers.ContentLength;
            var useChunked = !headOnly && !contentLength.HasValue;
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append((int)response.StatusCode).Append(' ').Append(Reason((int)response.StatusCode)).Append("\r\n");
            foreach (var header in response.Headers)
            {
                if (SiteLocalClient.IsHopByHop(header.Key) || header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var value in header.Value) sb.Append(header.Key).Append(": ").Append(value).Append("\r\n");
            }
            foreach (var header in response.Content.Headers)
            {
                if (SiteLocalClient.IsHopByHop(header.Key) || header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var value in header.Value) sb.Append(header.Key).Append(": ").Append(value).Append("\r\n");
            }
            if (contentLength.HasValue) sb.Append("Content-Length: ").Append(contentLength.Value).Append("\r\n");
            else if (headOnly) sb.Append("Content-Length: 0\r\n");
            if (useChunked) sb.Append("Transfer-Encoding: chunked\r\n");
            sb.Append("Connection: close\r\n\r\n");
            await clientStream.WriteAsync(Encoding.UTF8.GetBytes(sb.ToString()), ct).ConfigureAwait(false);

            if (headOnly) return;
            await using var responseStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new byte[81920];
            if (useChunked)
            {
                while (true)
                {
                    var read = await responseStream.ReadAsync(buffer, ct).ConfigureAwait(false);
                    if (read == 0) break;
                    var prefix = Encoding.ASCII.GetBytes(read.ToString("x") + "\r\n");
                    await clientStream.WriteAsync(prefix, ct).ConfigureAwait(false);
                    await clientStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    await clientStream.WriteAsync("\r\n"u8.ToArray(), ct).ConfigureAwait(false);
                }
                await clientStream.WriteAsync("0\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
            }
            else
            {
                await responseStream.CopyToAsync(clientStream, ct).ConfigureAwait(false);
            }
            await clientStream.FlushAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Returns true when a host belongs to Sure DNS. .sure names always do. For other allowed TLDs,
    /// a signed Sure record must exist: checked locally first, then with one short network lookup
    /// (cached in memory). Real web domains without a Sure record go to the normal internet.
    /// </summary>
    private async Task<bool> IsSureDomainAsync(string domain, CancellationToken ct)
    {
        if (Domains.GetTld(domain) == Domains.Suffix) return true;
        if (_node.Registry.GetLatest(domain) is not null) return true;
        var now = DateTime.UtcNow;
        if (_sureDomainCache.TryGetValue(domain, out var cached) && cached.ExpiresUtc > now) return cached.Found;
        var found = false;
        var cacheSeconds = 10;
        if (_node.GetStats().Running)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
            try
            {
                var chains = await _node.QueryNetworkChainsAsync(domain, 3, timeout.Token).ConfigureAwait(false);
                foreach (var chain in chains) _node.Registry.MergeChain(chain);
                found = _node.Registry.GetLatest(domain) is not null;
                if (found) cacheSeconds = 120;
            }
            catch (OperationCanceledException)
            {
                cacheSeconds = 5;
            }
            catch
            {
            }
        }
        _sureDomainCache[domain] = (found, DateTime.UtcNow.AddSeconds(cacheSeconds));
        return found;
    }

    private async Task HandleSureAsync(NetworkStream clientStream, string method, string target, Uri? uri,
        Dictionary<string, string> headers, byte[] body, string domain, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(domain) || !Domains.TryNormalizeDomain(domain, out domain))
        {
            await WriteSimpleErrorAsync(clientStream, 400, "Bad Request", "That is not a valid Sure address. Use a name with one of the Sure DNS TLDs.", method == "HEAD", ct).ConfigureAwait(false);
            return;
        }

        string path;
        if (uri is not null) path = uri.PathAndQuery;
        else path = target.StartsWith('/') ? target : "/" + target;

        var request = new SiteHttpRequest
        {
            Method = method,
            Path = path,
            BodyBase64 = body.Length > 0 ? Convert.ToBase64String(body) : "",
        };
        foreach (var kv in headers)
        {
            if (!SureRequestHeaderAllowList.Contains(kv.Key)) continue;
            var limit = kv.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ? 8192 : 2048;
            request.Headers[kv.Key] = kv.Value.Length > limit ? kv.Value[..limit] : kv.Value;
        }

        SiteHttpResponse response;
        try
        {
            var local = await _hosting.TryFetchLocalAsync(domain, request, ct).ConfigureAwait(false);
            response = local ?? await _node.FetchSiteAsync(domain, request, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            response = SiteHttpResponse.FromText(504, Pages.Error("The site took too long to answer."));
        }
        catch (Exception)
        {
            response = SiteHttpResponse.FromText(502, Pages.Error("The site could not be reached."));
        }

        byte[] responseBody;
        try { responseBody = string.IsNullOrEmpty(response.BodyBase64) ? Array.Empty<byte>() : Convert.FromBase64String(response.BodyBase64); }
        catch (FormatException) { responseBody = Array.Empty<byte>(); }

        if (!string.IsNullOrEmpty(response.Error) && responseBody.Length == 0)
        {
            responseBody = Encoding.UTF8.GetBytes(Pages.Error(response.Error));
            response.Status = 502;
            response.Headers["Content-Type"] = "text/html; charset=utf-8";
        }
        if (!response.Headers.ContainsKey("Content-Type"))
            response.Headers["Content-Type"] = "text/html; charset=utf-8";

        await WriteRawResponseAsync(clientStream, response.Status, Reason(response.Status), response.Headers, responseBody, method == "HEAD", ct).ConfigureAwait(false);
    }

    private static async Task WriteRawResponseAsync(NetworkStream stream, int status, string reason,
        Dictionary<string, string> headers, byte[] body, bool headOnly, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 ").Append(status).Append(' ').Append(reason).Append("\r\n");
        foreach (var kv in headers)
        {
            if (kv.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                kv.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                kv.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
                kv.Key.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase)) continue;
            if (kv.Value.Contains('\n'))
            {
                foreach (var part in kv.Value.Split('\n'))
                    if (!string.IsNullOrWhiteSpace(part)) sb.Append(kv.Key).Append(": ").Append(part.Trim()).Append("\r\n");
            }
            else
            {
                sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            }
        }
        sb.Append("Content-Length: ").Append(body.Length).Append("\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n");
        await stream.WriteAsync(Encoding.UTF8.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
        if (!headOnly && body.Length > 0) await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task WriteSimpleErrorAsync(NetworkStream stream, int status, string reason, string message, bool headOnly, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes(Pages.Error(message));
        var headers = new Dictionary<string, string> { ["Content-Type"] = "text/html; charset=utf-8" };
        await WriteRawResponseAsync(stream, status, reason, headers, body, headOnly, ct).ConfigureAwait(false);
    }

    private static async Task<string?> ReadHeaderAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new List<byte>(2048);
        var one = new byte[1];
        while (buffer.Count < 65536)
        {
            var read = await stream.ReadAsync(one, ct).ConfigureAwait(false);
            if (read == 0) return null;
            buffer.Add(one[0]);
            var n = buffer.Count;
            if (n >= 4 && buffer[n - 4] == 13 && buffer[n - 3] == 10 && buffer[n - 2] == 13 && buffer[n - 1] == 10)
                return Encoding.UTF8.GetString(buffer.ToArray());
        }
        return null;
    }

    private static async Task<byte[]> ReadBodyAsync(NetworkStream stream, Dictionary<string, string> headers, CancellationToken ct)
    {
        if (headers.TryGetValue("Transfer-Encoding", out var te) && te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            return await ReadChunkedAsync(stream, ct).ConfigureAwait(false);
        if (headers.TryGetValue("Content-Length", out var cl) && int.TryParse(cl, out var length) && length > 0)
        {
            if (length > MaxBodyBytes) throw new InvalidOperationException("Body too large.");
            var buffer = new byte[length];
            await stream.ReadExactlyAsync(buffer, ct).ConfigureAwait(false);
            return buffer;
        }
        return Array.Empty<byte>();
    }

    private static async Task<byte[]> ReadChunkedAsync(NetworkStream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        while (true)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false) ?? throw new IOException("Unexpected end of chunked body.");
            var semi = line.IndexOf(';');
            if (semi >= 0) line = line[..semi];
            if (!int.TryParse(line.Trim(), System.Globalization.NumberStyles.HexNumber, null, out var size) || size < 0)
                throw new IOException("Invalid chunk size.");
            if (size == 0)
            {
                while (true)
                {
                    var trailer = await ReadLineAsync(stream, ct).ConfigureAwait(false);
                    if (string.IsNullOrEmpty(trailer)) break;
                }
                break;
            }
            if (ms.Length + size > MaxBodyBytes) throw new InvalidOperationException("Body too large.");
            var chunk = new byte[size];
            await stream.ReadExactlyAsync(chunk, ct).ConfigureAwait(false);
            ms.Write(chunk, 0, size);
            await ReadLineAsync(stream, ct).ConfigureAwait(false);
        }
        return ms.ToArray();
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new List<byte>(32);
        var one = new byte[1];
        while (bytes.Count < 4096)
        {
            var read = await stream.ReadAsync(one, ct).ConfigureAwait(false);
            if (read == 0) return bytes.Count == 0 ? null : Encoding.ASCII.GetString(bytes.ToArray());
            if (one[0] == 10)
            {
                if (bytes.Count > 0 && bytes[^1] == 13) bytes.RemoveAt(bytes.Count - 1);
                return Encoding.ASCII.GetString(bytes.ToArray());
            }
            bytes.Add(one[0]);
        }
        throw new IOException("Line too long.");
    }

    private static string StripPort(string hostHeader)
    {
        hostHeader = hostHeader.Trim();
        if (hostHeader.StartsWith('['))
        {
            var end = hostHeader.IndexOf(']');
            return end > 0 ? hostHeader[1..end] : hostHeader;
        }
        var colon = hostHeader.LastIndexOf(':');
        return colon > 0 ? hostHeader[..colon] : hostHeader;
    }

    private static string StripBrackets(string host) => host.Trim().Trim('[', ']');

    private static string Reason(int status) => status switch
    {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    };

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        if (_loop is not null)
        {
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
    }
}
