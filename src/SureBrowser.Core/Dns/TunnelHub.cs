using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SureBrowser.Core.Hosting;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

/// <summary>
/// A gateway-side incoming tunnel. The host opened this connection outbound, so the host IP is
/// never part of any signed record. Requests are opaque sealed boxes; the gateway cannot read them.
/// </summary>
internal sealed class TunnelSession : IDisposable
{
    private readonly TlsConnection _conn;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<string>> _pending = new();
    private readonly Action<TunnelSession> _onClosed;
    public string TunnelId { get; }

    public TunnelSession(string tunnelId, TlsConnection conn, Action<TunnelSession> onClosed)
    {
        TunnelId = tunnelId;
        _conn = conn;
        _onClosed = onClosed;
    }

    public void Start() => _ = Task.Run(ReadLoopAsync);

    public async Task<string?> ForwardAsync(string blob, CancellationToken ct)
    {
        var reqId = Ecies.RandomHex(10);
        var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[reqId] = tcs;
        try
        {
            await _conn.WriteAsync(new { type = "tunnel-request", reqId, blob }, ct).ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(25));
            return await tcs.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        finally
        {
            _pending.TryRemove(reqId, out _);
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var frame = await _conn.ReadAsync(_cts.Token).ConfigureAwait(false);
                var type = Wire.Str(frame, "type");
                if (type == "tunnel-response")
                {
                    var reqId = Wire.Str(frame, "reqId");
                    var blob = Wire.Str(frame, "blob");
                    if (reqId is not null && blob is not null && _pending.TryRemove(reqId, out var tcs))
                        tcs.TrySetResult(blob);
                }
            }
        }
        catch
        {
            // The host closed the tunnel or the connection failed.
        }
        finally
        {
            foreach (var kv in _pending) kv.Value.TrySetCanceled();
            _pending.Clear();
            _onClosed(this);
            Dispose();
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _conn.Dispose();
        _cts.Dispose();
    }
}

/// <summary>Gateway-side store of active host tunnels, addressed by random tunnel ID.</summary>
public sealed class TunnelHub
{
    private readonly ConcurrentDictionary<string, TunnelSession> _tunnels = new();

    public async Task HandleIncomingAsync(TlsConnection conn, string tunnelId, CancellationToken ct)
    {
        var session = new TunnelSession(tunnelId, conn, closed =>
        {
            if (_tunnels.TryGetValue(tunnelId, out var current) && ReferenceEquals(current, closed))
                _tunnels.TryRemove(tunnelId, out _);
        });
        if (_tunnels.TryGetValue(tunnelId, out var old)) old.Dispose();
        _tunnels[tunnelId] = session;
        try
        {
            await conn.WriteAsync(new { type = "tunnel-ok" }, ct).ConfigureAwait(false);
            session.Start();
        }
        catch
        {
            if (_tunnels.TryGetValue(tunnelId, out var current) && ReferenceEquals(current, session))
                _tunnels.TryRemove(tunnelId, out _);
            session.Dispose();
            throw;
        }
    }

    public async Task<string?> ForwardAsync(string tunnelId, string blob, CancellationToken ct)
    {
        if (!_tunnels.TryGetValue(tunnelId, out var session)) return null;
        return await session.ForwardAsync(blob, ct).ConfigureAwait(false);
    }

    public int Count => _tunnels.Count;

    public void CloseAll()
    {
        foreach (var kv in _tunnels) kv.Value.Dispose();
        _tunnels.Clear();
    }
}

/// <summary>
/// Host-side outbound tunnel to one volunteer gateway. It reconnects as needed and handles
/// encrypted site requests with a caller-supplied handler.
/// </summary>
public sealed class HostTunnelConnection : IAsyncDisposable
{
    private readonly PeerEndpoint _gateway;
    private readonly string _tunnelId;
    private readonly Func<string, CancellationToken, Task<string>> _handler;
    private readonly X509Certificate2 _clientCertificate;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;
    private volatile bool _connected;

    public PeerEndpoint Gateway => _gateway;
    public string TunnelId => _tunnelId;
    public bool Connected => _connected;

    public HostTunnelConnection(
        PeerEndpoint gateway, string tunnelId, Func<string, CancellationToken, Task<string>> handler, X509Certificate2 clientCertificate)
    {
        _gateway = gateway;
        _tunnelId = tunnelId;
        _handler = handler;
        _clientCertificate = clientCertificate;
    }

    public void Start()
    {
        _loop ??= Task.Run(LoopAsync);
    }

    private async Task LoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TlsConnection? conn = null;
            try
            {
                conn = await TlsHelper.ConnectAsync(_gateway.Host, _gateway.Port, _gateway.NodeId, _clientCertificate, _cts.Token).ConfigureAwait(false);
                await conn.WriteAsync(new { type = "tunnel-open", tunnelId = _tunnelId }, _cts.Token).ConfigureAwait(false);
                var ack = await conn.ReadAsync(_cts.Token).ConfigureAwait(false);
                if (Wire.Str(ack, "type") != "tunnel-ok") throw new IOException("Tunnel was not accepted.");
                _connected = true;
                while (!_cts.IsCancellationRequested)
                {
                    var frame = await conn.ReadAsync(_cts.Token).ConfigureAwait(false);
                    if (Wire.Str(frame, "type") == "tunnel-request")
                    {
                        var reqId = Wire.Str(frame, "reqId");
                        var blob = Wire.Str(frame, "blob");
                        if (reqId is not null && blob is not null)
                            _ = Task.Run(() => HandleRequestAsync(conn, reqId, blob));
                    }
                }
            }
            catch
            {
                // Reconnect below.
            }
            finally
            {
                _connected = false;
                conn?.Dispose();
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(3), _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task HandleRequestAsync(TlsConnection conn, string reqId, string blob)
    {
        string responseBlob;
        try
        {
            responseBlob = await _handler(blob, _cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var errorResponse = new SiteHttpResponse { Status = 502, Error = "Local site error: " + ex.Message };
            responseBlob = "ERR:" + JsonSerializer.Serialize(errorResponse, JsonDefaults.Wire);
        }
        try
        {
            await conn.WriteAsync(new { type = "tunnel-response", reqId, blob = responseBlob }, _cts.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        if (_loop is not null)
        {
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
    }
}
