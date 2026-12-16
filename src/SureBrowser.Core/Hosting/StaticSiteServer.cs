using System.Net;
using System.Net.Sockets;
using System.Text;
using SureBrowser.Core.Dns;

namespace SureBrowser.Core.Hosting;

/// <summary>A small static file server used when a hosted site has HTML files and no start command.</summary>
public sealed class StaticSiteServer : IAsyncDisposable
{
    private static readonly Dictionary<string, string> MimeTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        [".html"] = "text/html; charset=utf-8",
        [".htm"] = "text/html; charset=utf-8",
        [".css"] = "text/css; charset=utf-8",
        [".js"] = "text/javascript; charset=utf-8",
        [".mjs"] = "text/javascript; charset=utf-8",
        [".json"] = "application/json; charset=utf-8",
        [".txt"] = "text/plain; charset=utf-8",
        [".md"] = "text/markdown; charset=utf-8",
        [".svg"] = "image/svg+xml",
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".gif"] = "image/gif",
        [".webp"] = "image/webp",
        [".ico"] = "image/x-icon",
        [".bmp"] = "image/bmp",
        [".woff"] = "font/woff",
        [".woff2"] = "font/woff2",
        [".ttf"] = "font/ttf",
        [".otf"] = "font/otf",
        [".mp3"] = "audio/mpeg",
        [".wav"] = "audio/wav",
        [".ogg"] = "audio/ogg",
        [".mp4"] = "video/mp4",
        [".webm"] = "video/webm",
        [".pdf"] = "application/pdf",
        [".xml"] = "application/xml; charset=utf-8",
        [".wasm"] = "application/wasm",
        [".zip"] = "application/zip",
    };

    private readonly string _root;
    private readonly string _rootFull;
    private readonly int _preferredPort;
    private readonly CancellationTokenSource _cts = new();
    private TcpListener? _listener;
    private Task? _loop;

    public int Port { get; private set; }

    public StaticSiteServer(string folder, int preferredPort)
    {
        _root = folder;
        _rootFull = Path.GetFullPath(folder);
        _preferredPort = preferredPort;
    }

    public Task StartAsync()
    {
        if (!Directory.Exists(_root)) throw new DirectoryNotFoundException("The selected site folder does not exist.");
        var started = false;
        for (var attempt = 0; attempt < 30 && !started; attempt++)
        {
            var port = _preferredPort == 0 ? 0 : _preferredPort + attempt;
            var listener = new TcpListener(IPAddress.Loopback, port);
            try
            {
                listener.Start();
                _listener = listener;
                Port = ((IPEndPoint)listener.LocalEndpoint).Port;
                started = true;
            }
            catch (SocketException)
            {
                listener.Stop();
            }
        }
        if (!started) throw new IOException("No local port is free for the site.");
        _loop = Task.Run(() => AcceptLoopAsync(_cts.Token));
        return Task.CompletedTask;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(ct).ConfigureAwait(false);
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
            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using var stream = client.GetStream();
                var header = await ReadHeaderAsync(stream, ct).ConfigureAwait(false);
                if (header is null) return;
                var lines = header.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                if (lines.Length == 0) return;
                var parts = lines[0].Split(' ', 3);
                if (parts.Length < 2) return;
                var method = parts[0].ToUpperInvariant();
                var target = parts[1];
                if (method is not ("GET" or "HEAD"))
                {
                    await WriteResponseAsync(stream, 405, "Method Not Allowed", "text/html; charset=utf-8",
                        Encoding.UTF8.GetBytes(Pages.Error("This static site accepts GET and HEAD requests.")), false, ct).ConfigureAwait(false);
                    return;
                }

                var path = target;
                if (Uri.TryCreate(target, UriKind.Absolute, out var abs)) path = abs.AbsolutePath;
                var queryIndex = path.IndexOfAny(new[] { '?', '#' });
                if (queryIndex >= 0) path = path[..queryIndex];
                string decoded;
                try { decoded = Uri.UnescapeDataString(path); } catch { decoded = path; }
                var relative = decoded.TrimStart('/').Replace('/', Path.DirectorySeparatorChar);
                if (relative.Length == 0 || relative.EndsWith(Path.DirectorySeparatorChar)) relative = Path.Combine(relative, "index.html");

                var candidate = ResolveSafe(relative);
                if (candidate is null)
                {
                    await WriteResponseAsync(stream, 403, "Forbidden", "text/html; charset=utf-8",
                        Encoding.UTF8.GetBytes(Pages.Error("That path is not available.")), method == "HEAD", ct).ConfigureAwait(false);
                    return;
                }
                if (Directory.Exists(candidate)) candidate = ResolveSafe(Path.Combine(relative, "index.html"));
                if (candidate is null || !File.Exists(candidate))
                {
                    var htmlCandidate = ResolveSafe(relative + ".html");
                    if (htmlCandidate is not null && File.Exists(htmlCandidate)) candidate = htmlCandidate;
                }
                if (candidate is null || !File.Exists(candidate))
                {
                    await WriteResponseAsync(stream, 404, "Not Found", "text/html; charset=utf-8",
                        Encoding.UTF8.GetBytes(NotFoundPage), method == "HEAD", ct).ConfigureAwait(false);
                    return;
                }

                var info = new FileInfo(candidate);
                if (info.Length > 64 * 1024 * 1024)
                {
                    await WriteResponseAsync(stream, 413, "Payload Too Large", "text/plain; charset=utf-8",
                        Encoding.UTF8.GetBytes("File is too large to serve."), method == "HEAD", ct).ConfigureAwait(false);
                    return;
                }
                var bytes = await File.ReadAllBytesAsync(candidate, ct).ConfigureAwait(false);
                var mime = MimeTypes.TryGetValue(Path.GetExtension(candidate), out var m) ? m : "application/octet-stream";
                await WriteResponseAsync(stream, 200, "OK", mime, bytes, method == "HEAD", ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private string? ResolveSafe(string relative)
    {
        try
        {
            var full = Path.GetFullPath(Path.Combine(_rootFull, relative));
            if (!full.StartsWith(_rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(full, _rootFull, StringComparison.OrdinalIgnoreCase)) return null;
            return full;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string?> ReadHeaderAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new List<byte>(1024);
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

    private static async Task WriteResponseAsync(Stream stream, int status, string reason, string contentType, byte[] body, bool headOnly, CancellationToken ct)
    {
        var header = $"HTTP/1.1 {status} {reason}\r\nContent-Type: {contentType}\r\nContent-Length: {body.Length}\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
        var headerBytes = Encoding.UTF8.GetBytes(header);
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        if (!headOnly && body.Length > 0) await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private const string NotFoundPage = """
        <!doctype html><html><head><meta charset="utf-8"><title>Page not found</title>
        <style>body{font-family:"Segoe UI",system-ui,sans-serif;background:#f3f6fb;color:#18202b;display:grid;place-items:center;min-height:100vh;margin:0}
        .card{background:#fff;border:1px solid #e2e7ef;border-radius:20px;padding:36px 40px;max-width:480px;margin:24px}
        h1{margin:0 0 10px;font-size:26px}p{margin:0;color:#5b6675;line-height:1.6}code{background:#eef2f7;color:#0f6cbd;padding:2px 6px;border-radius:6px}</style></head>
        <body><div class="card"><h1>Page not found</h1><p>This file is not in the hosted site folder. Check the address, or add an <code>index.html</code> file.</p></div></body></html>
        """;

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { _listener?.Stop(); } catch { }
        if (_loop is not null)
        {
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
    }
}
