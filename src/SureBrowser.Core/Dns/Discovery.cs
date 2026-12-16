using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace SureBrowser.Core.Dns;

internal static class Bencode
{
    public static object Decode(byte[] data)
    {
        var index = 0;
        return DecodeAt(data, ref index);
    }

    private static object DecodeAt(byte[] d, ref int i)
    {
        if (i >= d.Length) throw new FormatException("Unexpected end of bencode.");
        var c = (char)d[i];
        if (c == 'i')
        {
            i++;
            var start = i;
            while (i < d.Length && d[i] != (byte)'e') i++;
            if (i >= d.Length) throw new FormatException("Bad integer.");
            var value = long.Parse(Encoding.ASCII.GetString(d, start, i - start));
            i++;
            return value;
        }
        if (c == 'l')
        {
            i++;
            var list = new List<object>();
            while (i < d.Length && d[i] != (byte)'e') list.Add(DecodeAt(d, ref i));
            if (i >= d.Length) throw new FormatException("Bad list.");
            i++;
            return list;
        }
        if (c == 'd')
        {
            i++;
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            while (i < d.Length && d[i] != (byte)'e')
            {
                var keyBytes = (byte[])DecodeAt(d, ref i);
                var key = Encoding.UTF8.GetString(keyBytes);
                dict[key] = DecodeAt(d, ref i);
            }
            if (i >= d.Length) throw new FormatException("Bad dict.");
            i++;
            return dict;
        }
        if (c is >= '0' and <= '9')
        {
            var start = i;
            while (i < d.Length && d[i] != (byte)':') i++;
            if (i >= d.Length) throw new FormatException("Bad string length.");
            var len = int.Parse(Encoding.ASCII.GetString(d, start, i - start));
            i++;
            if (len < 0 || i + len > d.Length) throw new FormatException("Bad string.");
            var bytes = new byte[len];
            Buffer.BlockCopy(d, i, bytes, 0, len);
            i += len;
            return bytes;
        }
        throw new FormatException("Unknown bencode token.");
    }

    public static byte[] Encode(object? value)
    {
        using var ms = new MemoryStream();
        EncodeTo(ms, value);
        return ms.ToArray();
    }

    private static void EncodeTo(Stream s, object? value)
    {
        switch (value)
        {
            case null:
                WriteAscii(s, "0:");
                break;
            case byte[] bytes:
                WriteAscii(s, bytes.Length + ":");
                s.Write(bytes, 0, bytes.Length);
                break;
            case string text:
                var utf8 = Encoding.UTF8.GetBytes(text);
                WriteAscii(s, utf8.Length + ":");
                s.Write(utf8, 0, utf8.Length);
                break;
            case bool flag:
                WriteAscii(s, flag ? "i1e" : "i0e");
                break;
            case int number:
                WriteAscii(s, "i" + number + "e");
                break;
            case long number:
                WriteAscii(s, "i" + number + "e");
                break;
            case IDictionary<string, object> dict:
                WriteAscii(s, "d");
                foreach (var kv in dict.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    EncodeTo(s, kv.Key);
                    EncodeTo(s, kv.Value);
                }
                WriteAscii(s, "e");
                break;
            case System.Collections.IEnumerable list:
                WriteAscii(s, "l");
                foreach (var item in list) EncodeTo(s, item);
                WriteAscii(s, "e");
                break;
            default:
                throw new NotSupportedException("Unsupported bencode value.");
        }
    }

    private static void WriteAscii(Stream s, string text)
    {
        var b = Encoding.ASCII.GetBytes(text);
        s.Write(b, 0, b.Length);
    }
}

/// <summary>
/// Best-effort peer discovery through the public BitTorrent DHT swarm. Only a random DHT id
/// and the encrypted peer port are announced. No user data, domains, or browsing history are sent.
/// </summary>
internal sealed class DhtDiscovery : IDisposable
{
    private sealed class DhtNode
    {
        public byte[] Id = Array.Empty<byte>();
        public IPEndPoint EndPoint = null!;
        public DateTime LastSeenUtc;
    }

    private static readonly (string Host, int Port)[] Routers =
    {
        ("router.bittorrent.com", 6881),
        ("router.utorrent.com", 6881),
        ("dht.transmissionbt.com", 6881),
        ("router.bitcomet.com", 6881),
        ("dht.libtorrent.org", 25401),
    };

    private readonly int _tcpPort;
    private readonly Action<string, int> _onPeer;
    private readonly UdpClient _udp;
    private readonly CancellationTokenSource _cts = new();
    private readonly byte[] _ourId = RandomNumberGenerator.GetBytes(20);
    private readonly byte[] _infoHash = SHA1.HashData("sure-browser-network-v1"u8.ToArray());
    private readonly ConcurrentDictionary<string, TaskCompletionSource<Dictionary<string, object>>> _pending = new();
    private readonly ConcurrentDictionary<string, DhtNode> _nodes = new(StringComparer.Ordinal);
    private int _tid;

    public DhtDiscovery(int tcpPort, Action<string, int> onPeer)
    {
        _tcpPort = tcpPort;
        _onPeer = onPeer;
        _udp = new UdpClient(AddressFamily.InterNetwork);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
    }

    public void Start()
    {
        _ = Task.Run(() => ReceiveLoopAsync(_cts.Token));
        _ = Task.Run(() => RunLoopAsync(_cts.Token));
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        try
        {
            await BootstrapAsync(ct).ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                await SearchAsync(ct).ConfigureAwait(false);
                await Task.Delay(TimeSpan.FromSeconds(75), ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
    }

    private async Task BootstrapAsync(CancellationToken ct)
    {
        foreach (var router in Routers)
        {
            IPAddress[] addresses;
            try
            {
                addresses = await System.Net.Dns.GetHostAddressesAsync(router.Host, ct).ConfigureAwait(false);
            }
            catch
            {
                continue;
            }
            foreach (var address in addresses.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Take(2))
            {
                var ep = new IPEndPoint(address, router.Port);
                var response = await QueryAsync(ep, "find_node", new Dictionary<string, object>
                {
                    ["id"] = _ourId,
                    ["target"] = _ourId,
                }, ct).ConfigureAwait(false);
                if (response is not null && response.TryGetValue("nodes", out var compact) && compact is byte[] nodeBytes)
                    AddCompactNodes(nodeBytes);
            }
        }
    }

    private async Task SearchAsync(CancellationToken ct)
    {
        if (_nodes.IsEmpty) await BootstrapAsync(ct).ConfigureAwait(false);
        var queried = new HashSet<string>(StringComparer.Ordinal);
        var tokens = new List<(IPEndPoint EndPoint, byte[] Token)>();
        for (var round = 0; round < 2; round++)
        {
            var closest = _nodes.Values
                .OrderBy(n => XorDistance(n.Id, _infoHash))
                .Where(n => !queried.Contains(Key(n.EndPoint)))
                .Take(10)
                .ToList();
            if (closest.Count == 0) break;

            var tasks = closest.Select(async node =>
            {
                queried.Add(Key(node.EndPoint));
                var response = await QueryAsync(node.EndPoint, "get_peers", new Dictionary<string, object>
                {
                    ["id"] = _ourId,
                    ["info_hash"] = _infoHash,
                }, ct).ConfigureAwait(false);
                return (node.EndPoint, response);
            }).ToList();

            foreach (var task in tasks)
            {
                var (endPoint, response) = await task.ConfigureAwait(false);
                if (response is null) continue;
                if (response.TryGetValue("nodes", out var compact) && compact is byte[] nodeBytes) AddCompactNodes(nodeBytes);
                if (response.TryGetValue("values", out var values) && values is List<object> list)
                {
                    foreach (var value in list)
                    {
                        if (value is byte[] peer && peer.Length >= 6)
                        {
                            var ip = new IPAddress(peer.AsSpan(0, 4));
                            var port = (peer[4] << 8) | peer[5];
                            if (port > 0 && port <= 65535 && !IPAddress.IsLoopback(ip)) _onPeer(ip.ToString(), port);
                        }
                    }
                }
                if (response.TryGetValue("token", out var tokenObj) && tokenObj is byte[] token && token.Length <= 64)
                    tokens.Add((endPoint, token));
            }
        }

        foreach (var (endPoint, token) in tokens.Take(12))
        {
            await QueryAsync(endPoint, "announce_peer", new Dictionary<string, object>
            {
                ["id"] = _ourId,
                ["info_hash"] = _infoHash,
                ["port"] = (long)_tcpPort,
                ["token"] = token,
            }, ct).ConfigureAwait(false);
        }
    }

    private async Task<Dictionary<string, object>?> QueryAsync(
        IPEndPoint endPoint, string method, Dictionary<string, object> args, CancellationToken ct)
    {
        var n = Interlocked.Increment(ref _tid);
        var tid = new[] { (byte)(n >> 8), (byte)n };
        var key = Convert.ToHexString(tid);
        var tcs = new TaskCompletionSource<Dictionary<string, object>>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[key] = tcs;
        var query = new Dictionary<string, object>
        {
            ["t"] = tid,
            ["y"] = "q",
            ["q"] = method,
            ["a"] = args,
        };
        try
        {
            await _udp.SendAsync(Bencode.Encode(query), endPoint, ct).ConfigureAwait(false);
            return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(2.5), ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
        finally
        {
            _pending.TryRemove(key, out _);
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                if (result.Buffer.Length > 8192) continue;
                if (Bencode.Decode(result.Buffer) is not Dictionary<string, object> msg) continue;
                var y = msg.TryGetValue("y", out var yObj) && yObj is byte[] yb ? Encoding.ASCII.GetString(yb) : "";
                if (y == "r" && msg.TryGetValue("r", out var rObj) && rObj is Dictionary<string, object> r &&
                    msg.TryGetValue("t", out var tObj) && tObj is byte[] t)
                {
                    var key = Convert.ToHexString(t);
                    if (_pending.TryRemove(key, out var tcs)) tcs.TrySetResult(r);
                }
                else if (y == "q" && msg.TryGetValue("t", out var qt) && qt is byte[] qtBytes &&
                         msg.TryGetValue("q", out var qObj) && qObj is byte[] qBytes)
                {
                    var q = Encoding.ASCII.GetString(qBytes);
                    var response = new Dictionary<string, object> { ["id"] = _ourId };
                    if (q == "get_peers")
                    {
                        response["token"] = RandomNumberGenerator.GetBytes(4);
                        response["nodes"] = Array.Empty<byte>();
                    }
                    else if (q == "find_node")
                    {
                        response["nodes"] = Array.Empty<byte>();
                    }
                    else if (q != "ping")
                    {
                        continue;
                    }
                    var reply = new Dictionary<string, object> { ["t"] = qtBytes, ["y"] = "r", ["r"] = response };
                    await _udp.SendAsync(Bencode.Encode(reply), result.RemoteEndPoint, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Ignore malformed or unrelated UDP packets.
            }
        }
    }

    private void AddCompactNodes(byte[] bytes)
    {
        for (var i = 0; i + 26 <= bytes.Length; i += 26)
        {
            var id = bytes.AsSpan(i, 20).ToArray();
            var ip = new IPAddress(bytes.AsSpan(i + 20, 4));
            var port = (bytes[i + 24] << 8) | bytes[i + 25];
            if (port <= 0 || port > 65535 || ip.Equals(IPAddress.Any)) continue;
            if (_nodes.Count > 500 && !_nodes.ContainsKey(Convert.ToHexString(id))) continue;
            _nodes[Convert.ToHexString(id)] = new DhtNode { Id = id, EndPoint = new IPEndPoint(ip, port), LastSeenUtc = DateTime.UtcNow };
        }
    }

    private static byte[] XorDistance(byte[] a, byte[] b)
    {
        var d = new byte[Math.Min(a.Length, b.Length)];
        for (var i = 0; i < d.Length; i++) d[i] = (byte)(a[i] ^ b[i]);
        return d;
    }

    private static string Key(IPEndPoint ep) => ep.Address + ":" + ep.Port;

    public void Dispose()
    {
        _cts.Cancel();
        try { _udp.Dispose(); } catch { }
        foreach (var kv in _pending) kv.Value.TrySetCanceled();
        _pending.Clear();
        _cts.Dispose();
    }
}

/// <summary>Finds other Sure Browser nodes on the same local network using a UDP broadcast.</summary>
internal sealed class LanDiscovery : IDisposable
{
    private const int DiscoveryPort = 43812;
    private readonly int _tcpPort;
    private readonly Action<string, int> _onPeer;
    private readonly UdpClient _udp;
    private readonly CancellationTokenSource _cts = new();

    public LanDiscovery(int tcpPort, Action<string, int> onPeer)
    {
        _tcpPort = tcpPort;
        _onPeer = onPeer;
        _udp = new UdpClient();
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(new IPEndPoint(IPAddress.Any, DiscoveryPort));
        _udp.EnableBroadcast = true;
    }

    public void Start()
    {
        _ = Task.Run(() => ReceiveLoopAsync(_cts.Token));
        _ = Task.Run(() => BroadcastLoopAsync(_cts.Token));
    }

    private async Task BroadcastLoopAsync(CancellationToken ct)
    {
        var message = JsonSerializer.SerializeToUtf8Bytes(new { sure = "discover", port = _tcpPort });
        var target = new IPEndPoint(IPAddress.Broadcast, DiscoveryPort);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _udp.SendAsync(message, target, ct).ConfigureAwait(false);
            }
            catch
            {
            }
            try { await Task.Delay(TimeSpan.FromSeconds(12), ct).ConfigureAwait(false); } catch { break; }
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var result = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                if (result.Buffer.Length > 512) continue;
                using var doc = JsonDocument.Parse(result.Buffer);
                if (Wire.Str(doc.RootElement, "sure") is not { } kind) continue;
                var port = Wire.Int(doc.RootElement, "port");
                if (port <= 0 || port > 65535) continue;
                if (kind == "discover")
                {
                    if (port == _tcpPort) continue;
                    var reply = JsonSerializer.SerializeToUtf8Bytes(new { sure = "here", port = _tcpPort });
                    await _udp.SendAsync(reply, result.RemoteEndPoint, ct).ConfigureAwait(false);
                }
                else if (kind == "here" && port != _tcpPort)
                {
                    _onPeer(result.RemoteEndPoint.Address.ToString(), port);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
            }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _udp.Dispose(); } catch { }
        _cts.Dispose();
    }
}

/// <summary>Best-effort UPnP port mapping so a home PC can accept volunteer peer connections.</summary>
internal sealed class UpnpPortMapper : IDisposable
{
    private readonly int _port;
    private readonly CancellationTokenSource _cts = new();
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(4) };
    private volatile bool _mapped;

    public bool Mapped => _mapped;

    public UpnpPortMapper(int port)
    {
        _port = port;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    _mapped = await TryMapAsync(ct).ConfigureAwait(false);
                }
                catch
                {
                    _mapped = false;
                }
                await Task.Delay(TimeSpan.FromMinutes(20), ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task<bool> TryMapAsync(CancellationToken ct)
    {
        var locations = await DiscoverGatewaysAsync(ct).ConfigureAwait(false);
        foreach (var location in locations.Take(4))
        {
            try
            {
                var xml = await _http.GetStringAsync(location, ct).ConfigureAwait(false);
                var doc = XDocument.Parse(xml);
                var urlBaseText = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "URLBase")?.Value;
                var baseUri = Uri.TryCreate(urlBaseText, UriKind.Absolute, out var ub) ? ub : location;
                foreach (var service in doc.Descendants().Where(e => e.Name.LocalName == "service"))
                {
                    var serviceType = service.Elements().FirstOrDefault(e => e.Name.LocalName == "serviceType")?.Value ?? "";
                    if (!serviceType.Contains("WANIPConnection") && !serviceType.Contains("WANPPPConnection")) continue;
                    var controlUrl = service.Elements().FirstOrDefault(e => e.Name.LocalName == "controlURL")?.Value;
                    if (string.IsNullOrWhiteSpace(controlUrl)) continue;
                    var controlUri = new Uri(baseUri, controlUrl);
                    var localIp = LocalAddressFor(controlUri.Host);
                    if (localIp is null) continue;
                    if (await AddMappingAsync(controlUri, serviceType, localIp, ct).ConfigureAwait(false)) return true;
                }
            }
            catch
            {
            }
        }
        return false;
    }

    private static async Task<List<Uri>> DiscoverGatewaysAsync(CancellationToken ct)
    {
        var results = new List<Uri>();
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
        var request = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        var bytes = Encoding.ASCII.GetBytes(request);
        var target = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
        await udp.SendAsync(bytes, target, ct).ConfigureAwait(false);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMilliseconds(2200));
        while (!timeout.IsCancellationRequested)
        {
            try
            {
                var response = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
                var text = Encoding.ASCII.GetString(response.Buffer);
                foreach (var line in text.Split("\r\n"))
                {
                    if (!line.StartsWith("LOCATION:", StringComparison.OrdinalIgnoreCase)) continue;
                    var value = line["LOCATION:".Length..].Trim();
                    if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && !results.Contains(uri)) results.Add(uri);
                }
                if (results.Count >= 4) break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
        }
        return results;
    }

    private static string? LocalAddressFor(string routerHost)
    {
        try
        {
            var routerIp = System.Net.Dns.GetHostAddresses(routerHost).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            if (routerIp is null) return null;
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(routerIp, 1900);
            if (socket.LocalEndPoint is IPEndPoint local && !IPAddress.IsLoopback(local.Address))
                return local.Address.ToString();
        }
        catch
        {
        }
        return null;
    }

    private async Task<bool> AddMappingAsync(Uri controlUri, string serviceType, string localIp, CancellationToken ct)
    {
        var body = $"""
            <?xml version="1.0"?>
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
              <s:Body>
                <u:AddPortMapping xmlns:u="{serviceType}">
                  <NewRemoteHost></NewRemoteHost>
                  <NewExternalPort>{_port}</NewExternalPort>
                  <NewProtocol>TCP</NewProtocol>
                  <NewInternalPort>{_port}</NewInternalPort>
                  <NewInternalClient>{localIp}</NewInternalClient>
                  <NewEnabled>1</NewEnabled>
                  <NewPortMappingDescription>Sure Browser DNS</NewPortMappingDescription>
                  <NewLeaseDuration>3600</NewLeaseDuration>
                </u:AddPortMapping>
              </s:Body>
            </s:Envelope>
            """;
        using var content = new StringContent(body, Encoding.UTF8, "text/xml");
        content.Headers.ContentType = new MediaTypeHeaderValue("text/xml");
        using var request = new HttpRequestMessage(HttpMethod.Post, controlUri) { Content = content };
        request.Headers.TryAddWithoutValidation("SOAPAction", $"\"{serviceType}#AddPortMapping\"");
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        return response.IsSuccessStatusCode;
    }

    public void Dispose()
    {
        _cts.Cancel();
        _http.Dispose();
        _cts.Dispose();
    }
}
