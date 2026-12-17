using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using SureBrowser.Core.Hosting;
using SureBrowser.Core.Platform;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

public sealed class SureNodeOptions
{
    public required NodeIdentity Identity { get; init; }
    public required RegistryService Registry { get; init; }
    public int ListenPort { get; set; } = 43811;
    public int MaxOutboundPeers { get; set; } = 8;
    public bool EnableDiscovery { get; set; } = true;
    public bool EnableUpnp { get; set; } = true;
    public bool EnableLanDiscovery { get; set; } = true;
    public List<PeerEndpoint> BootstrapPeers { get; set; } = new();
    public PlatformRegistry? Platform { get; init; }
}

/// <summary>
/// A volunteer Sure DNS node. It listens for encrypted peer connections, stores and relays signed
/// .sure registry chains, answers DNS lookups as an onion exit when requested, and relays opaque
/// site traffic. It never exposes or displays another user's IP address or plaintext data.
/// </summary>
public sealed class SureNode : IAsyncDisposable
{
    private sealed class Candidate
    {
        public string Host = "";
        public int Port;
        public string? ExpectedNodeId;
        public int Failures;
        public DateTime NextAttemptUtc = DateTime.MinValue;
        public bool Bootstrap;
        public int InFlight;
    }

    internal sealed class PeerConnection
    {
        public TlsConnection Conn = null!;
        public bool IsOutbound;
        public PeerEndpoint Endpoint = new();
        public int ListenPort;
        public string Key = Guid.NewGuid().ToString("N");
        public volatile bool Alive = true;

        public Task WriteAsync(object message, CancellationToken ct = default) => Conn.WriteAsync(message, ct);

        public void Close()
        {
            Alive = false;
            Conn.Dispose();
        }
    }

    private readonly SureNodeOptions _options;
    private readonly NodeIdentity _identity;
    private readonly RegistryService _registry;
    private readonly PlatformRegistry _platform;
    private volatile string _observedHost = "";
    private volatile bool _volunteerEnabled = true;
    private long _lastPlatformSyncTicks;
    private CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, PeerConnection> _peers = new();
    private readonly ConcurrentDictionary<string, PeerEndpoint> _reachable = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Candidate> _candidates = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly TunnelHub _tunnelHub = new();

    private TcpListener? _listener;
    private Task? _acceptLoop;
    private Task? _maintenanceLoop;
    private DhtDiscovery? _dht;
    private LanDiscovery? _lan;
    private UpnpPortMapper? _upnp;
    private volatile bool _running;
    private DateTimeOffset _startedAtUtc;

    private long _dnsAnswers;
    private long _relayedRequests;
    private long _siteForwarded;
    private long _localQueries;
    private long _bytesRelayed;

    public NodeIdentity Identity => _identity;
    public RegistryService Registry => _registry;
    public TunnelHub TunnelHub => _tunnelHub;
    public PlatformRegistry Platform => _platform;
    public int ActualPort { get; private set; }
    public bool IsRunning => _running;

    /// <summary>When false this node still connects to the network as a client, but serves no onion DNS, relay, or tunnel work.</summary>
    public bool VolunteerEnabled
    {
        get => _volunteerEnabled;
        set => _volunteerEnabled = value;
    }

    /// <summary>Best address other peers can use to reach this node. Updated from peer feedback.</summary>
    public string GetAdvertisedHost() => string.IsNullOrEmpty(_observedHost) ? "127.0.0.1" : _observedHost;

    public SureNode(SureNodeOptions options)
    {
        _options = options;
        _identity = options.Identity;
        _registry = options.Registry;
        _platform = options.Platform ?? new PlatformRegistry(null);
    }

    public async Task StartAsync()
    {
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_running) return;
            if (_cts.IsCancellationRequested)
            {
                _cts.Dispose();
                _cts = new CancellationTokenSource();
            }

            TcpListener? listener = null;
            var startPort = _options.ListenPort;
            var attempts = startPort == 0 ? 1 : 12;
            for (var i = 0; i < attempts; i++)
            {
                var port = startPort == 0 ? 0 : startPort + i;
                try
                {
                    var candidateListener = new TcpListener(IPAddress.Any, port);
                    candidateListener.Start();
                    listener = candidateListener;
                    break;
                }
                catch (SocketException)
                {
                    // Try the next port.
                }
            }
            if (listener is null) throw new IOException("Sure DNS could not open a local network port.");

            _listener = listener;
            ActualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            _startedAtUtc = DateTimeOffset.UtcNow;
            _running = true;

            foreach (var bp in _options.BootstrapPeers)
                AddCandidate(bp.Host, bp.Port, string.IsNullOrEmpty(bp.NodeId) ? null : bp.NodeId, bootstrap: true);

            _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
            _maintenanceLoop = Task.Run(() => MaintenanceLoopAsync(_cts.Token));

            if (_options.EnableDiscovery)
            {
                try
                {
                    _dht = new DhtDiscovery(ActualPort, (host, port) => AddCandidate(host, port, null, false));
                    _dht.Start();
                }
                catch
                {
                    _dht = null;
                }

                if (_options.EnableLanDiscovery)
                {
                    try
                    {
                        _lan = new LanDiscovery(ActualPort, (host, port) => AddCandidate(host, port, null, false));
                        _lan.Start();
                    }
                    catch
                    {
                        _lan = null;
                    }
                }

                if (_options.EnableUpnp)
                {
                    try
                    {
                        _upnp = new UpnpPortMapper(ActualPort);
                        var token = _cts.Token;
                        _ = Task.Run(() => _upnp.RunAsync(token), token);
                    }
                    catch
                    {
                        _upnp = null;
                    }
                }
            }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public async Task StopAsync()
    {
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!_running) return;
            _running = false;
            _cts.Cancel();
            try { _listener?.Stop(); } catch { }
            try { _dht?.Dispose(); } catch { }
            try { _lan?.Dispose(); } catch { }
            try { _upnp?.Dispose(); } catch { }
            _dht = null;
            _lan = null;
            _upnp = null;

            foreach (var peer in _peers.Values) peer.Close();
            _peers.Clear();
            _reachable.Clear();
            _candidates.Clear();
            _observedHost = "";
            _tunnelHub.CloseAll();

            try { if (_acceptLoop is not null) await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            try { if (_maintenanceLoop is not null) await _maintenanceLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    public void AddBootstrapEndpoint(string host, int port) => AddCandidate(host, port, null, bootstrap: true);

    public NetworkStats GetStats() => new()
    {
        Running = _running,
        PeerCount = _peers.Values.Count(p => p.Alive),
        ReachablePeerCount = GetReachablePeers().Count,
        DnsAnswersServed = Interlocked.Read(ref _dnsAnswers),
        RelayedRequests = Interlocked.Read(ref _relayedRequests),
        SiteRequestsForwarded = Interlocked.Read(ref _siteForwarded),
        LocalQueries = Interlocked.Read(ref _localQueries),
        BytesRelayed = Interlocked.Read(ref _bytesRelayed),
        ListenPort = ActualPort,
        PortMapped = _upnp?.Mapped ?? false,
        StartedAtUtc = _startedAtUtc,
    };

    public IReadOnlyList<PeerEndpoint> GetReachablePeers()
    {
        return _peers.Values
            .Where(p => p.Alive && p.IsOutbound && !string.IsNullOrEmpty(p.Endpoint.EncryptionPublicKey))
            .Select(p => new PeerEndpoint
            {
                NodeId = p.Endpoint.NodeId,
                Host = p.Endpoint.Host,
                Port = p.Endpoint.Port,
                EncryptionPublicKey = p.Endpoint.EncryptionPublicKey,
            })
            .GroupBy(p => p.NodeId, StringComparer.Ordinal)
            .Select(g => g.First())
            .ToList();
    }

    // ---------------------------------------------------------------------
    // Peer connections and registry gossip
    // ---------------------------------------------------------------------

    private void AddCandidate(string host, int port, string? expectedNodeId, bool bootstrap)
    {
        if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535) return;
        if (_candidates.Count > 300 && !_candidates.ContainsKey(host + ":" + port)) return;
        var key = host + ":" + port;
        _candidates.AddOrUpdate(key,
            _ => new Candidate { Host = host, Port = port, ExpectedNodeId = expectedNodeId, Bootstrap = bootstrap },
            (_, existing) =>
            {
                existing.Failures = 0;
                existing.NextAttemptUtc = DateTime.MinValue;
                if (bootstrap) existing.Bootstrap = true;
                if (!string.IsNullOrEmpty(expectedNodeId)) existing.ExpectedNodeId = expectedNodeId;
                return existing;
            });
    }

    private async Task MaintenanceLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var outbound = _peers.Values.Count(p => p.Alive && p.IsOutbound);
                if (outbound < _options.MaxOutboundPeers)
                {
                    var now = DateTime.UtcNow;
                    var picks = _candidates.Values
                        .Where(c => c.NextAttemptUtc <= now)
                        .OrderBy(c => c.Failures)
                        .ThenBy(_ => Random.Shared.Next())
                        .Take(_options.MaxOutboundPeers - outbound + 4)
                        .ToList();
                    foreach (var candidate in picks)
                    {
                        if (Interlocked.Exchange(ref candidate.InFlight, 1) == 0)
                            _ = Task.Run(() => TryCandidateAsync(candidate, ct), ct);
                    }
                }
            }
            catch
            {
            }
            if (_running && _volunteerEnabled && _peers.Count > 0)
            {
                var nowTicks = Environment.TickCount64;
                var last = Interlocked.Read(ref _lastPlatformSyncTicks);
                if (nowTicks - last > 8000 && Interlocked.CompareExchange(ref _lastPlatformSyncTicks, nowTicks, last) == last)
                    _ = Task.Run(() => SyncModerationFromNetworkAsync(ct), ct);
            }
            await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
        }
    }

    private async Task TryCandidateAsync(Candidate candidate, CancellationToken ct)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(9));
            await ConnectOutboundAsync(candidate.Host, candidate.Port, candidate.ExpectedNodeId, timeout.Token).ConfigureAwait(false);
            candidate.Failures = 0;
            candidate.NextAttemptUtc = DateTime.UtcNow.AddSeconds(30);
        }
        catch
        {
            candidate.Failures++;
            candidate.NextAttemptUtc = DateTime.UtcNow.AddSeconds(candidate.Bootstrap ? 3 : Math.Min(60, 1 << Math.Min(candidate.Failures, 5)));
            if (!candidate.Bootstrap && candidate.Failures >= 5)
            {
                var key = candidate.Host + ":" + candidate.Port;
                if (_candidates.TryGetValue(key, out var cur) && ReferenceEquals(cur, candidate))
                    _candidates.TryRemove(key, out _);
            }
        }
        finally
        {
            Interlocked.Exchange(ref candidate.InFlight, 0);
        }
    }

    private async Task ConnectOutboundAsync(string host, int port, string? expectedNodeId, CancellationToken ct)
    {
        if (_peers.Values.Count(p => p.Alive && p.IsOutbound) >= _options.MaxOutboundPeers + 2) return;
        var conn = await TlsHelper.ConnectAsync(host, port, expectedNodeId, _identity.Certificate, ct).ConfigureAwait(false);
        var handedOff = false;
        try
        {
            await conn.WriteAsync(new
            {
                type = "hello",
                version = 1,
                nodeId = _identity.NodeId,
                encryptionPublicKey = _identity.EncryptionPublicKeyB64,
                listenPort = ActualPort,
                dialedHost = host,
            }, ct).ConfigureAwait(false);
            var welcome = await conn.ReadAsync(ct).ConfigureAwait(false);
            if (Wire.Str(welcome, "type") != "welcome") throw new IOException("Peer did not welcome this node.");
            var nodeId = Wire.Str(welcome, "nodeId");
            var encPub = Wire.Str(welcome, "encryptionPublicKey");
            if (string.IsNullOrEmpty(nodeId) || string.IsNullOrEmpty(encPub) ||
                !string.Equals(nodeId, conn.RemoteNodeId, StringComparison.Ordinal) ||
                string.Equals(nodeId, _identity.NodeId, StringComparison.Ordinal))
                throw new IOException("Peer identity is invalid.");
            var observed = Wire.Str(welcome, "observedHost");
            if (IsUsableHostAddress(observed)) _observedHost = observed!;

            if (_peers.Values.Any(p => p.Alive && p.IsOutbound && string.Equals(p.Endpoint.NodeId, nodeId, StringComparison.Ordinal)))
                return;

            var peer = new PeerConnection
            {
                Conn = conn,
                IsOutbound = true,
                ListenPort = Wire.Int(welcome, "listenPort"),
                Endpoint = new PeerEndpoint
                {
                    NodeId = nodeId,
                    Host = host,
                    Port = port,
                    EncryptionPublicKey = encPub,
                },
            };
            RegisterPeer(peer);
            _reachable[nodeId] = peer.Endpoint;
            handedOff = true;
            await SendAllStateAsync(peer, ct).ConfigureAwait(false);
            _ = Task.Run(() => PeerReadLoopAsync(peer, _cts.Token));
        }
        finally
        {
            if (!handedOff) conn.Dispose();
        }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient tcp;
            try
            {
                tcp = await _listener!.AcceptTcpClientAsync(ct).ConfigureAwait(false);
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
                await Task.Delay(100, ct).ConfigureAwait(false);
                continue;
            }
            _ = Task.Run(() => HandleIncomingClientAsync(tcp, ct), ct);
        }
    }

    private async Task HandleIncomingClientAsync(TcpClient tcp, CancellationToken ct)
    {
        TlsConnection? conn = null;
        var handedOff = false;
        try
        {
            conn = await TlsHelper.AcceptAsync(tcp, _identity.Certificate, ct).ConfigureAwait(false);
            using var firstTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            firstTimeout.CancelAfter(TimeSpan.FromSeconds(12));
            var first = await conn.ReadAsync(firstTimeout.Token).ConfigureAwait(false);
            var type = Wire.Str(first, "type");
            switch (type)
            {
                case "hello":
                    handedOff = await HandleHelloAsync(conn, first, ct).ConfigureAwait(false);
                    break;
                case "tunnel-open":
                    if (!_volunteerEnabled) break;
                    var tunnelId = Wire.Str(first, "tunnelId");
                    if (!string.IsNullOrEmpty(tunnelId) && tunnelId.Length <= 80)
                    {
                        handedOff = true;
                        await _tunnelHub.HandleIncomingAsync(conn, tunnelId, ct).ConfigureAwait(false);
                    }
                    break;
                case "onion":
                    if (!_volunteerEnabled) break;
                    var layer = Wire.Str(first, "layer");
                    if (!string.IsNullOrEmpty(layer))
                    {
                        var payload = await ProcessOnionHopAsync(layer, ct).ConfigureAwait(false);
                        await conn.WriteAsync(new { type = "onion-reply", payload }, ct).ConfigureAwait(false);
                    }
                    break;
            }
        }
        catch
        {
            // Invalid or interrupted connection.
        }
        finally
        {
            if (!handedOff) conn?.Dispose();
        }
    }

    private async Task<bool> HandleHelloAsync(TlsConnection conn, JsonElement hello, CancellationToken ct)
    {
        var nodeId = Wire.Str(hello, "nodeId");
        var encPub = Wire.Str(hello, "encryptionPublicKey");
        if (string.IsNullOrEmpty(nodeId) || string.IsNullOrEmpty(encPub)) return false;
        // Remember the address a peer used to reach this node. Site routes use it only when this
        // node itself acts as a site gateway.
        var dialedHost = Wire.Str(hello, "dialedHost");
        if (IsUsableHostAddress(dialedHost)) _observedHost = dialedHost!;
        if (!string.Equals(nodeId, conn.RemoteNodeId, StringComparison.Ordinal) ||
            string.Equals(nodeId, _identity.NodeId, StringComparison.Ordinal)) return false;
        if (_peers.Values.Count(p => p.Alive && !p.IsOutbound) >= 64) return false;

        var observedHost = (conn.Tcp.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "";
        await conn.WriteAsync(new
        {
            type = "welcome",
            version = 1,
            nodeId = _identity.NodeId,
            encryptionPublicKey = _identity.EncryptionPublicKeyB64,
            listenPort = ActualPort,
            observedHost,
        }, ct).ConfigureAwait(false);

        var peer = new PeerConnection
        {
            Conn = conn,
            IsOutbound = false,
            ListenPort = Wire.Int(hello, "listenPort"),
            Endpoint = new PeerEndpoint
            {
                NodeId = nodeId,
                Host = "",
                Port = Wire.Int(hello, "listenPort"),
                EncryptionPublicKey = encPub,
            },
        };
        RegisterPeer(peer);
        _ = Task.Run(() => PeerReadLoopAsync(peer, _cts.Token));
        _ = Task.Run(async () =>
        {
            try { await SendAllStateAsync(peer, _cts.Token).ConfigureAwait(false); } catch { }
        }, _cts.Token);
        return true;
    }

    private static bool IsUsableHostAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (!IPAddress.TryParse(value.Trim(), out var address)) return false;
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) || address.IsIPv6Multicast) return false;
        return true;
    }

    private void RegisterPeer(PeerConnection peer) => _peers[peer.Key] = peer;

    private void UnregisterPeer(PeerConnection peer)
    {
        peer.Alive = false;
        _peers.TryRemove(peer.Key, out _);
        if (peer.IsOutbound)
        {
            var stillConnected = _peers.Values.Any(p => p.Alive && p.IsOutbound &&
                string.Equals(p.Endpoint.NodeId, peer.Endpoint.NodeId, StringComparison.Ordinal));
            if (!stillConnected) _reachable.TryRemove(peer.Endpoint.NodeId, out _);
            var key = peer.Endpoint.Host + ":" + peer.Endpoint.Port;
            if (_candidates.TryGetValue(key, out var candidate))
                candidate.NextAttemptUtc = DateTime.UtcNow.AddSeconds(2);
        }
        peer.Close();
    }

    private async Task PeerReadLoopAsync(PeerConnection peer, CancellationToken ct)
    {
        try
        {
            while (peer.Alive && !ct.IsCancellationRequested)
            {
                var frame = await peer.Conn.ReadAsync(ct).ConfigureAwait(false);
                var type = Wire.Str(frame, "type");
                if (type == "chain")
                {
                    var chain = ParseRecords(frame, "records");
                    if (chain.Count > 0 && _registry.MergeChain(chain))
                    {
                        var latest = _registry.GetChain(chain[0].Domain);
                        if (latest.Count > 0) BroadcastChainInternal(latest, peer.Key);
                    }
                }
                else if (type == "chains" && frame.TryGetProperty("chains", out var chainsEl) && chainsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in chainsEl.EnumerateArray())
                    {
                        var chain = ParseRecords(item, "records");
                        if (chain.Count > 0 && _registry.MergeChain(chain))
                        {
                            var latest = _registry.GetChain(chain[0].Domain);
                            if (latest.Count > 0) BroadcastChainInternal(latest, peer.Key);
                        }
                    }
                }
                else if (type == "account")
                {
                    var account = ParseObject<AccountRecord>(frame, "record");
                    if (account is not null && _platform.MergeAccount(account))
                        BroadcastAccountInternal(account, peer.Key);
                }
                else if (type == "accounts")
                {
                    var accounts = ParseList<AccountRecord>(frame, "accounts");
                    foreach (var account in accounts)
                    {
                        if (_platform.MergeAccount(account)) BroadcastAccountInternal(account, peer.Key);
                    }
                }
                else if (type == "moderation")
                {
                    var moderation = ParseObject<ModerationRecord>(frame, "record");
                    if (moderation is not null && _platform.MergeModeration(moderation))
                        BroadcastModerationInternal(moderation, peer.Key);
                }
                else if (type == "moderations")
                {
                    var moderations = ParseList<ModerationRecord>(frame, "moderations");
                    foreach (var moderation in moderations)
                    {
                        if (_platform.MergeModeration(moderation)) BroadcastModerationInternal(moderation, peer.Key);
                    }
                }
            }
        }
        catch
        {
        }
        finally
        {
            UnregisterPeer(peer);
        }
    }

    private static List<DomainRecord> ParseRecords(JsonElement parent, string property)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(property, out var arr) || arr.ValueKind != JsonValueKind.Array)
            return new();
        try
        {
            return arr.Deserialize<List<DomainRecord>>(JsonDefaults.Wire) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    private static T? ParseObject<T>(JsonElement parent, string property) where T : class
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(property, out var el) || el.ValueKind != JsonValueKind.Object)
            return null;
        try { return el.Deserialize<T>(JsonDefaults.Wire); } catch (JsonException) { return null; }
    }

    private static List<T> ParseList<T>(JsonElement parent, string property)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(property, out var arr) || arr.ValueKind != JsonValueKind.Array)
            return new();
        try { return arr.Deserialize<List<T>>(JsonDefaults.Wire) ?? new(); } catch (JsonException) { return new(); }
    }

    private async Task SendAllStateAsync(PeerConnection peer, CancellationToken ct)
    {
        var bundles = new List<object>();
        var chains = _registry.GetAllChains()
            .Where(c => c.Count > 0)
            .Select(c => new ChainBundle { Domain = c[0].Domain, Records = c })
            .ToList();
        if (chains.Count > 0) bundles.Add(new { type = "chains", chains });

        var accounts = _platform.GetAccounts();
        if (accounts.Count > 0) bundles.Add(new { type = "accounts", accounts });

        var moderations = _platform.GetModerations();
        if (moderations.Count > 0) bundles.Add(new { type = "moderations", moderations });

        foreach (var message in bundles)
            await peer.WriteAsync(message, ct).ConfigureAwait(false);
    }

    public bool BroadcastAccount(AccountRecord record)
    {
        if (record is null || !record.HasValidSignature()) return false;
        _platform.MergeAccount(record);
        BroadcastAccountInternal(record, null);
        return true;
    }

    private void BroadcastAccountInternal(AccountRecord record, string? exceptPeerKey)
    {
        var message = new { type = "account", record };
        BroadcastToPeers(message, exceptPeerKey);
    }

    public bool BroadcastModeration(ModerationRecord record)
    {
        if (record is null || !record.HasValidSignature()) return false;
        _platform.MergeModeration(record);
        BroadcastModerationInternal(record, null);
        return true;
    }

    private void BroadcastModerationInternal(ModerationRecord record, string? exceptPeerKey)
    {
        var message = new { type = "moderation", record };
        BroadcastToPeers(message, exceptPeerKey);
    }

    private void BroadcastToPeers(object message, string? exceptPeerKey)
    {
        var token = _cts.Token;
        _ = Task.Run(async () =>
        {
            foreach (var peer in _peers.Values.ToList())
            {
                if (!peer.Alive || peer.Key == exceptPeerKey) continue;
                try
                {
                    await peer.WriteAsync(message, token).ConfigureAwait(false);
                }
                catch
                {
                    UnregisterPeer(peer);
                }
            }
        }, token);
    }

    public void BroadcastChain(string domain)
    {
        var chain = _registry.GetChain(domain);
        if (chain.Count > 0) BroadcastChainInternal(chain, null);
    }

    private void BroadcastChainInternal(List<DomainRecord> chain, string? exceptPeerKey)
    {
        if (chain.Count == 0) return;
        var message = new { type = "chain", domain = chain[0].Domain, records = chain };
        var token = _cts.Token;
        _ = Task.Run(async () =>
        {
            foreach (var peer in _peers.Values.ToList())
            {
                if (!peer.Alive || peer.Key == exceptPeerKey) continue;
                try
                {
                    await peer.WriteAsync(message, token).ConfigureAwait(false);
                }
                catch
                {
                    UnregisterPeer(peer);
                }
            }
        }, token);
    }

    // ---------------------------------------------------------------------
    // Onion DNS and site routing
    // ---------------------------------------------------------------------

    private async Task<string> ProcessOnionHopAsync(string layerJson, CancellationToken ct)
    {
        var box = Ecies.Deserialize(layerJson);
        var (plain, _) = Ecies.Decrypt(_identity.EncryptionKey, box);
        var layer = JsonSerializer.Deserialize<HopLayer>(plain, JsonDefaults.Wire) ?? throw new InvalidDataException("Bad onion layer.");

        if (!string.IsNullOrEmpty(layer.NextHost) && layer.NextPort > 0 &&
            !string.IsNullOrEmpty(layer.NextNodeId) && !string.IsNullOrEmpty(layer.Inner))
        {
            if (!_volunteerEnabled) throw new InvalidOperationException("This node is not volunteering.");
            Interlocked.Increment(ref _relayedRequests);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            using var next = await TlsHelper.ConnectAsync(layer.NextHost, layer.NextPort, layer.NextNodeId, _identity.Certificate, timeout.Token).ConfigureAwait(false);
            await next.WriteAsync(new { type = "onion", layer = layer.Inner }, timeout.Token).ConfigureAwait(false);
            var reply = await next.ReadAsync(timeout.Token).ConfigureAwait(false);
            if (Wire.Str(reply, "type") != "onion-reply") throw new IOException("Relay did not reply.");
            var payload = Wire.Str(reply, "payload") ?? throw new IOException("Relay reply is empty.");
            Interlocked.Add(ref _bytesRelayed, payload.Length);
            return payload;
        }

        if (string.IsNullOrEmpty(layer.Final)) throw new InvalidDataException("Onion layer has no destination.");
        var final = JsonSerializer.Deserialize<OnionFinalRequest>(Convert.FromBase64String(layer.Final), JsonDefaults.Wire)
                    ?? throw new InvalidDataException("Bad onion request.");
        var result = await ProcessFinalAsync(final, ct).ConfigureAwait(false);
        var resultBytes = JsonSerializer.SerializeToUtf8Bytes(result, JsonDefaults.Wire);
        var replyBox = Ecies.EncryptTo(final.ReplyPub, resultBytes).Box;
        return Ecies.Serialize(replyBox);
    }

    private async Task<OnionResult> ProcessFinalAsync(OnionFinalRequest final, CancellationToken ct)
    {
        try
        {
            if (!_volunteerEnabled) return new OnionResult { Ok = false, Error = "This relay is not volunteering." };
            if (final.Op == "resolve")
            {
                if (!Domains.TryNormalizeDomain(final.Domain ?? "", out var domain))
                    return new OnionResult { Ok = false, Error = "Invalid domain." };
                Interlocked.Increment(ref _dnsAnswers);
                var chain = _registry.GetChain(domain);
                if (chain.Count > 0 && _platform.IsDomainUnavailable(domain, chain)) chain = new();
                return new OnionResult { Ok = true, Chain = chain.Count > 0 ? chain : null };
            }
            if (final.Op == "site-fetch")
            {
                if (string.IsNullOrEmpty(final.TunnelId) || string.IsNullOrEmpty(final.Blob))
                    return new OnionResult { Ok = false, Error = "Invalid site request." };
                var blob = await _tunnelHub.ForwardAsync(final.TunnelId, final.Blob, ct).ConfigureAwait(false);
                if (blob is null)
                    return new OnionResult { Ok = false, Error = "This site is offline or its relay is unavailable." };
                Interlocked.Increment(ref _siteForwarded);
                return new OnionResult { Ok = true, Blob = blob };
            }
            if (final.Op == "account-get")
            {
                if (!AccountCrypto.IsValidUsernameHash(final.UsernameHash))
                    return new OnionResult { Ok = true };
                var account = _platform.GetAccountByHash(final.UsernameHash!);
                return new OnionResult { Ok = true, Account = account };
            }
            if (final.Op == "accounts-all")
            {
                return new OnionResult { Ok = true, Accounts = _platform.GetAccounts().ToList() };
            }
            if (final.Op == "moderation-all")
            {
                return new OnionResult { Ok = true, Moderations = _platform.GetModerations().ToList() };
            }
            if (final.Op == "registry-all")
            {
                var chains = _registry.GetAllChains()
                    .Where(c => c.Count > 0)
                    .Select(c => new ChainBundle { Domain = c[0].Domain, Records = c })
                    .ToList();
                return new OnionResult { Ok = true, Chains = chains };
            }
            return new OnionResult { Ok = false, Error = "Unknown operation." };
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException)
        {
            return new OnionResult { Ok = false, Error = "Request timed out." };
        }
    }

    private static List<PeerEndpoint> BuildPathToExit(PeerEndpoint exit, IReadOnlyList<PeerEndpoint> peers, string?[]? excludeNodeIds = null)
    {
        var excluded = new HashSet<string>(StringComparer.Ordinal) { exit.NodeId };
        if (excludeNodeIds is not null)
        {
            foreach (var id in excludeNodeIds)
                if (!string.IsNullOrEmpty(id)) excluded.Add(id);
        }
        var intermediates = peers
            .Where(p => !excluded.Contains(p.NodeId))
            .OrderBy(_ => Random.Shared.Next())
            .Take(2)
            .ToList();
        intermediates.Add(exit);
        return intermediates;
    }

    private async Task<OnionResult?> OnionCallAsync(IReadOnlyList<PeerEndpoint> path, OnionFinalRequest final, CancellationToken ct)
    {
        if (path.Count == 0) return null;
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        final.ReplyPub = Convert.ToBase64String(replyKey.ExportSubjectPublicKeyInfo());
        var finalBytes = JsonSerializer.SerializeToUtf8Bytes(final, JsonDefaults.Wire);

        var finalLayer = new HopLayer { Final = Convert.ToBase64String(finalBytes) };
        var exitBox = Ecies.EncryptTo(path[^1].EncryptionPublicKey, JsonSerializer.SerializeToUtf8Bytes(finalLayer, JsonDefaults.Wire)).Box;
        var layerJson = Ecies.Serialize(exitBox);
        for (var i = path.Count - 2; i >= 0; i--)
        {
            var inner = new HopLayer
            {
                NextNodeId = path[i + 1].NodeId,
                NextHost = path[i + 1].Host,
                NextPort = path[i + 1].Port,
                NextEncPubKey = path[i + 1].EncryptionPublicKey,
                Inner = layerJson,
            };
            var innerBytes = JsonSerializer.SerializeToUtf8Bytes(inner, JsonDefaults.Wire);
            var layerBox = Ecies.EncryptTo(path[i].EncryptionPublicKey, innerBytes).Box;
            layerJson = Ecies.Serialize(layerBox);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(22));
        using var conn = await TlsHelper.ConnectAsync(path[0].Host, path[0].Port, path[0].NodeId, _identity.Certificate, timeout.Token).ConfigureAwait(false);
        await conn.WriteAsync(new { type = "onion", layer = layerJson }, timeout.Token).ConfigureAwait(false);
        var reply = await conn.ReadAsync(timeout.Token).ConfigureAwait(false);
        if (Wire.Str(reply, "type") != "onion-reply") return null;
        var payload = Wire.Str(reply, "payload");
        if (string.IsNullOrEmpty(payload)) return null;
        var replyBox = Ecies.Deserialize(payload);
        var (plain, _) = Ecies.Decrypt(replyKey, replyBox);
        return JsonSerializer.Deserialize<OnionResult>(plain, JsonDefaults.Wire);
    }

    /// <summary>Asks up to maxExits volunteer DNS nodes through onion paths. Valid chains are returned; callers may merge them.</summary>
    public async Task<List<List<DomainRecord>>> QueryNetworkChainsAsync(string domain, int maxExits = 3, CancellationToken ct = default)
    {
        var results = new List<List<DomainRecord>>();
        if (!Domains.TryNormalizeDomain(domain, out var normalized)) return results;
        var peers = GetReachablePeers();
        if (peers.Count == 0) return results;

        var exits = peers.OrderBy(_ => Random.Shared.Next()).Take(Math.Min(Math.Max(1, maxExits), peers.Count)).ToList();
        var tasks = exits.Select(exit => Task.Run(async () =>
        {
            try
            {
                Interlocked.Increment(ref _localQueries);
                var path = BuildPathToExit(exit, peers);
                return await OnionCallAsync(path, new OnionFinalRequest { Op = "resolve", Domain = normalized }, ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }, ct)).ToList();

        OnionResult?[] responses;
        try
        {
            responses = await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(18), ct).ConfigureAwait(false);
        }
        catch
        {
            return results;
        }

        foreach (var response in responses)
        {
            if (response is null || !response.Ok || response.Chain is null || response.Chain.Count == 0) continue;
            var chain = response.Chain.OrderBy(r => r.Seq).ToList();
            if (RegistryService.IsWellFormedChain(chain) &&
                chain.All(r => string.Equals(r.Domain, normalized, StringComparison.OrdinalIgnoreCase)))
            {
                if (!results.Any(c => string.Equals(c[0].Hash, chain[0].Hash, StringComparison.Ordinal) &&
                                      string.Equals(c[^1].Hash, chain[^1].Hash, StringComparison.Ordinal)))
                    results.Add(chain);
            }
        }
        return results;
    }

    private async Task<OnionResult?[]> DispatchOnionAsync(OnionFinalRequest final, int maxExits, CancellationToken ct)
    {
        var peers = GetReachablePeers();
        if (peers.Count == 0) return Array.Empty<OnionResult?>();
        var exits = peers.OrderBy(_ => Random.Shared.Next()).Take(Math.Min(Math.Max(1, maxExits), peers.Count)).ToList();
        var tasks = exits.Select(exit => Task.Run(async () =>
        {
            try
            {
                Interlocked.Increment(ref _localQueries);
                var path = BuildPathToExit(exit, peers);
                var request = new OnionFinalRequest
                {
                    Op = final.Op, Domain = final.Domain, UsernameHash = final.UsernameHash,
                    TunnelId = final.TunnelId, Blob = final.Blob,
                };
                return await OnionCallAsync(path, request, ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }, ct)).ToList();
        try
        {
            return await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(18), ct).ConfigureAwait(false);
        }
        catch
        {
            return Array.Empty<OnionResult?>();
        }
    }

    /// <summary>Asks relays for one account record by username. Merges the result locally.</summary>
    public async Task<AccountRecord?> QueryAccountAsync(string username, CancellationToken ct = default)
    {
        var hash = AccountCrypto.UsernameHash(username);
        if (string.IsNullOrEmpty(hash)) return null;
        if (!_running) return _platform.GetAccountByHash(hash);
        var responses = await DispatchOnionAsync(new OnionFinalRequest { Op = "account-get", UsernameHash = hash }, 2, ct).ConfigureAwait(false);
        foreach (var response in responses)
        {
            if (response is null || !response.Ok || response.Account is null) continue;
            if (string.Equals(response.Account.UsernameHash, hash, StringComparison.Ordinal))
                _platform.MergeAccount(response.Account);
        }
        return _platform.GetAccountByHash(hash);
    }

    /// <summary>Asks relays for all accounts. Merges valid records locally and returns them.</summary>
    public async Task<List<AccountRecord>> QueryAllAccountsAsync(int maxExits = 3, CancellationToken ct = default)
    {
        if (_running)
        {
            var responses = await DispatchOnionAsync(new OnionFinalRequest { Op = "accounts-all" }, maxExits, ct).ConfigureAwait(false);
            foreach (var response in responses)
            {
                if (response?.Accounts is null) continue;
                foreach (var account in response.Accounts) _platform.MergeAccount(account);
            }
        }
        return _platform.GetAccounts().ToList();
    }

    /// <summary>Asks relays for moderation records. Merges valid records locally and returns them.</summary>
    public async Task<List<ModerationRecord>> QueryModerationsAsync(int maxExits = 2, CancellationToken ct = default)
    {
        if (_running)
        {
            var responses = await DispatchOnionAsync(new OnionFinalRequest { Op = "moderation-all" }, maxExits, ct).ConfigureAwait(false);
            foreach (var response in responses)
            {
                if (response?.Moderations is null) continue;
                foreach (var mod in response.Moderations)
                {
                    if (_platform.MergeModeration(mod) && maxExits > 0)
                        BroadcastModerationInternal(mod, null);
                }
            }
        }
        return _platform.GetModerations().ToList();
    }

    private async Task SyncModerationFromNetworkAsync(CancellationToken ct)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));
            await QueryModerationsAsync(2, timeout.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    /// <summary>Asks relays for every domain chain they hold. Merges valid chains locally.</summary>
    public async Task<List<List<DomainRecord>>> QueryAllChainsAsync(int maxExits = 3, CancellationToken ct = default)
    {
        if (_running)
        {
            var responses = await DispatchOnionAsync(new OnionFinalRequest { Op = "registry-all" }, maxExits, ct).ConfigureAwait(false);
            foreach (var response in responses)
            {
                if (response?.Chains is null) continue;
                foreach (var bundle in response.Chains)
                {
                    if (bundle.Records is { Count: > 0 }) _registry.MergeChain(bundle.Records);
                }
            }
        }
        return _registry.GetAllChains();
    }

    /// <summary>Resolves a .sure domain locally and via the volunteer DNS network, then returns the merged record.</summary>
    public async Task<DomainRecord?> ResolveDomainAsync(string domain, CancellationToken ct = default)
    {
        if (!Domains.TryParseHost(domain, out var normalized)) return null;
        if (_running)
        {
            var chains = await QueryNetworkChainsAsync(normalized, 3, ct).ConfigureAwait(false);
            foreach (var chain in chains) _registry.MergeChain(chain);
        }
        var current = _registry.GetChain(normalized);
        if (current.Count == 0) return null;
        if (_platform.IsDomainUnavailable(normalized, current)) return null;
        return current[^1];
    }

    /// <summary>Fetches a page from a hosted .sure site through an onion circuit and an encrypted tunnel.</summary>
    public async Task<SiteHttpResponse> FetchSiteAsync(string domain, SiteHttpRequest request, CancellationToken ct = default)
    {
        if (!Domains.TryParseHost(domain, out var normalized))
            return SiteHttpResponse.FromText(404, Pages.NotFoundPage());

        var record = await ResolveDomainAsync(normalized, ct).ConfigureAwait(false);
        if (record is null)
            return SiteHttpResponse.FromText(404, Pages.NotClaimed(normalized));
        if (record.Site is null || record.Site.Gateways.Count == 0)
            return SiteHttpResponse.FromText(503, Pages.Offline(normalized, "The owner is not hosting this site right now."));

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonDefaults.Wire);
        string? lastError = null;

        foreach (var gateway in record.Site.Gateways.OrderBy(_ => Random.Shared.Next()))
        {
            try
            {
                var (box, key) = Ecies.EncryptTo(record.Site.EncryptionPublicKey, requestBytes);
                var blob = Ecies.Serialize(box);
                OnionResult? result;

                if (string.Equals(gateway.NodeId, _identity.NodeId, StringComparison.Ordinal))
                {
                    var localBlob = await _tunnelHub.ForwardAsync(gateway.TunnelId, blob, ct).ConfigureAwait(false);
                    result = localBlob is null
                        ? new OnionResult { Ok = false, Error = "The site relay is unavailable." }
                        : new OnionResult { Ok = true, Blob = localBlob };
                }
                else
                {
                    var peers = GetReachablePeers();
                    var candidates = peers
                        .Where(p => !string.Equals(p.NodeId, gateway.NodeId, StringComparison.Ordinal) &&
                                    !string.Equals(p.NodeId, record.OwnerNodeId, StringComparison.Ordinal))
                        .OrderBy(_ => Random.Shared.Next())
                        .Take(2)
                        .ToList();
                    var gatewayEndpoint = new PeerEndpoint
                    {
                        NodeId = gateway.NodeId,
                        Host = gateway.Host,
                        Port = gateway.Port,
                        EncryptionPublicKey = gateway.EncryptionPublicKey,
                    };
                    var path = new List<PeerEndpoint>(candidates) { gatewayEndpoint };
                    result = await OnionCallAsync(path, new OnionFinalRequest
                    {
                        Op = "site-fetch",
                        TunnelId = gateway.TunnelId,
                        Blob = blob,
                    }, ct).ConfigureAwait(false);
                }

                if (result is null || !result.Ok || string.IsNullOrEmpty(result.Blob))
                {
                    lastError = result?.Error ?? "The volunteer relay did not answer.";
                    continue;
                }

                string responseBlob = result.Blob;
                SiteHttpResponse? response;
                if (responseBlob.StartsWith("ERR:", StringComparison.Ordinal))
                {
                    response = JsonSerializer.Deserialize<SiteHttpResponse>(responseBlob[4..], JsonDefaults.Wire)
                               ?? SiteHttpResponse.FromText(502, Pages.Error("The site returned an invalid response."));
                }
                else
                {
                    var responseBox = Ecies.Deserialize(responseBlob);
                    var plain = Ecies.DecryptWithKey(key, responseBox);
                    response = JsonSerializer.Deserialize<SiteHttpResponse>(plain, JsonDefaults.Wire)
                               ?? SiteHttpResponse.FromText(502, Pages.Error("The site returned an invalid response."));
                }
                if (!string.IsNullOrEmpty(response.Error) && response.Status >= 500 && string.IsNullOrEmpty(response.BodyBase64))
                    response = SiteHttpResponse.FromText(502, Pages.Error(response.Error));
                return response;
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or CryptographicException or JsonException or FormatException)
            {
                lastError = ex is OperationCanceledException ? "The request timed out." : "The site could not be reached.";
            }
        }

        return SiteHttpResponse.FromText(502, Pages.Offline(normalized, lastError ?? "No volunteer relay answered."));
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _cts.Dispose();
        _lifecycle.Dispose();
    }
}

/// <summary>Small HTML pages shown inside the browser for Sure DNS errors.</summary>
public static class Pages
{
    public const string NotFound = "Cannot find records for the URL";

    private static string Wrap(string title, string body) => $$$"""
        <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{{{title}}}</title><style>
        :root{color-scheme:light dark}body{margin:0;font-family:"Segoe UI Variable","Segoe UI",system-ui,sans-serif;background:#f3f6fb;color:#18202b;display:grid;place-items:center;min-height:100vh}
        @media(prefers-color-scheme:dark){body{background:#1d2025;color:#eef2f7}.card{background:#282c33!important;border-color:#3a404a!important}}
        .card{max-width:560px;margin:24px;padding:38px 40px;background:#fff;border:1px solid #e2e7ef;border-radius:20px;box-shadow:0 18px 50px rgba(15,40,80,.10)}
        .badge{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#0f6cbd;background:#e8f3fd;padding:6px 12px;border-radius:99px}
        h1{font-size:28px;margin:18px 0 10px;letter-spacing:-.02em}p{line-height:1.6;color:#5b6675;margin:0 0 12px}code{background:#eef2f7;padding:2px 6px;border-radius:6px;color:#0f6cbd;font-weight:600}
        @media(prefers-color-scheme:dark){code{background:#333944}}
        a{color:#0f6cbd}</style></head><body><div class="card"><span class="badge">Sure DNS</span>{{{body}}}</div></body></html>
        """;

    public static string NotFoundPage() => Wrap(NotFound, $"""
        <h1>{NotFound}</h1>
        <p>Sure Browser only opens sites hosted on Sure DNS. Open the browser menu, choose <strong>Site Hosting</strong>, claim a domain, and start hosting your site.</p>
        """);

    public static string NotClaimed(string domain) => Wrap(NotFound, $"""
        <h1>{NotFound}</h1>
        <p>No one has claimed <code>{System.Net.WebUtility.HtmlEncode(domain)}</code> on Sure DNS yet. Open the browser menu, choose <strong>Site Hosting</strong>, and claim it for yourself.</p>
        """);

    public static string Offline(string domain, string detail) => Wrap("Site offline", $"""
        <h1><code>{System.Net.WebUtility.HtmlEncode(domain)}</code> is offline</h1>
        <p>The domain is claimed, but its owner is not hosting the site right now.</p>
        <p>{System.Net.WebUtility.HtmlEncode(detail)}</p>
        """);

    public static string Error(string detail) => Wrap("Sure DNS", $"""
        <h1>This page could not be loaded</h1>
        <p>{System.Net.WebUtility.HtmlEncode(detail)}</p>
        """);
}
