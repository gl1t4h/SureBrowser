using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Hosting;

/// <summary>
/// Claims Sure DNS domains (any TLD in Domains.Tlds), starts local sites (static HTML or a user command), and publishes them
/// through encrypted volunteer relays. All configuration and logs stay local.
/// </summary>
public sealed class SiteHostingService : IAsyncDisposable
{
    private readonly string _storePath;
    private readonly UserIdentity _identity;
    private readonly RegistryService _registry;
    private readonly SureNode _node;
    private readonly object _lock = new();
    private HostingStore _store = new();
    private readonly Dictionary<string, SiteRuntime> _runtimes = new(StringComparer.OrdinalIgnoreCase);

    public event Action? SitesChanged;

    public SiteHostingService(string storePath, UserIdentity identity, RegistryService registry, SureNode node)
    {
        _storePath = storePath;
        _identity = identity;
        _registry = registry;
        _node = node;
        _store = SecureStore.Load<HostingStore>(storePath) ?? new HostingStore();
    }

    public IReadOnlyList<HostedSite> Sites
    {
        get
        {
            lock (_lock) return _store.Sites.Select(CloneSite).ToList();
        }
    }

    public bool IsActive(string siteId)
    {
        lock (_lock) return _runtimes.ContainsKey(siteId);
    }

    public SiteRuntimeStatus GetStatus(string siteId)
    {
        SiteRuntime? runtime;
        lock (_lock) runtime = _runtimes.GetValueOrDefault(siteId);
        return runtime?.GetStatus() ?? new SiteRuntimeStatus();
    }

    public async Task<SiteHttpResponse?> TryFetchLocalAsync(string domain, SiteHttpRequest request, CancellationToken ct)
    {
        SiteRuntime? runtime;
        lock (_lock)
        {
            runtime = _runtimes.Values.FirstOrDefault(r =>
                r.Active && string.Equals(r.Domain, domain, StringComparison.OrdinalIgnoreCase));
        }
        if (runtime is null) return null;
        return await runtime.FetchLocalAsync(request, ct).ConfigureAwait(false);
    }

    public Task<DomainCheckResult> CheckDomainAsync(string input, CancellationToken ct = default) =>
        CheckDomainAsync(input, Domains.DefaultTld, ct);

    public async Task<DomainCheckResult> CheckDomainAsync(string input, string? tld, CancellationToken ct = default)
    {
        if (!Domains.TryNormalizeLabel(input, out var label) || !Domains.TryNormalizeTld(tld ?? Domains.DefaultTld, out var normalizedTld))
            return new DomainCheckResult { Available = false, Message = "Use 1-32 letters, numbers, or hyphens, and choose a TLD from the list. Reserved names cannot be claimed." };

        var domain = Domains.ToDomain(label, normalizedTld);
        var takenByOther = false;
        var owned = false;

        var local = _registry.GetLatest(domain);
        if (local is not null)
        {
            if (string.Equals(local.OwnerPublicKey, _identity.OwnerPublicKeyB64, StringComparison.Ordinal)) owned = true;
            else takenByOther = true;
        }

        List<List<DomainRecord>> chains;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(4));
            try
            {
                chains = await _node.QueryNetworkChainsAsync(domain, 3, timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                chains = new();
            }
        }

        foreach (var chain in chains)
        {
            if (chain.Count == 0) continue;
            var latest = chain[^1];
            if (!string.Equals(latest.Domain, domain, StringComparison.OrdinalIgnoreCase)) continue;
            if (string.Equals(latest.OwnerPublicKey, _identity.OwnerPublicKeyB64, StringComparison.Ordinal)) owned = true;
            else takenByOther = true;
        }

        if (owned) return new DomainCheckResult { OwnedByYou = true, Message = $"You already own {domain}." };
        if (takenByOther) return new DomainCheckResult { Message = $"{domain} is already claimed by another user." };
        return new DomainCheckResult { Available = true, Message = $"{domain} is available." };
    }

    public Task<ClaimResult> ClaimDomainAsync(string input, CancellationToken ct = default) =>
        ClaimDomainAsync(input, Domains.DefaultTld, ct);

    public async Task<ClaimResult> ClaimDomainAsync(string input, string? tld, CancellationToken ct = default)
    {
        if (!Domains.TryNormalizeLabel(input, out var label) || !Domains.TryNormalizeTld(tld ?? Domains.DefaultTld, out var normalizedTld))
            return new ClaimResult { Success = false, Message = "Use 1-32 letters, numbers, or hyphens, and choose a TLD from the list. Reserved names cannot be claimed." };

        var domain = Domains.ToDomain(label, normalizedTld);
        var check = await CheckDomainAsync(label, normalizedTld, ct).ConfigureAwait(false);
        if (check.OwnedByYou)
        {
            var existing = EnsureSite(domain);
            return new ClaimResult { Success = true, Message = $"You already own {domain}.", Site = existing };
        }
        if (!check.Available)
            return new ClaimResult { Success = false, Message = check.Message };

        var local = _registry.GetLatest(domain);
        if (local is not null)
        {
            if (!string.Equals(local.OwnerPublicKey, _identity.OwnerPublicKeyB64, StringComparison.Ordinal))
                return new ClaimResult { Success = false, Message = $"{domain} is already claimed by another user." };
        }
        else
        {
            var record = _registry.CreateClaim(_identity, domain, _node.Identity.NodeId);
            if (record is null)
                return new ClaimResult { Success = false, Message = "This domain was just claimed. Try another name." };
            _node.BroadcastChain(domain);
        }

        var site = EnsureSite(domain);
        return new ClaimResult
        {
            Success = true,
            Message = $"{domain} is now yours. Choose your website files, then start hosting.",
            Site = site,
        };
    }

    public SiteActionResult UpdateSite(string siteId, string folder, string command, int port)
    {
        if (port < 1 || port > 65535) return new SiteActionResult { Success = false, Message = "Enter a local port from 1 to 65535." };
        lock (_lock)
        {
            var site = _store.Sites.FirstOrDefault(s => s.Id == siteId);
            if (site is null) return new SiteActionResult { Success = false, Message = "Site not found." };
            if (_runtimes.ContainsKey(siteId))
                return new SiteActionResult { Success = false, Message = "Stop hosting before you change files, port, or command." };
            site.Folder = folder.Trim();
            site.Command = command.Trim();
            site.Port = port;
            Save();
        }
        SitesChanged?.Invoke();
        return new SiteActionResult { Success = true, Message = "Site settings saved." };
    }

    public async Task<SiteActionResult> StartSiteAsync(string siteId, CancellationToken ct = default)
    {
        HostedSite site;
        lock (_lock)
        {
            if (_runtimes.ContainsKey(siteId)) return new SiteActionResult { Success = true, Message = "Already hosting." };
            var stored = _store.Sites.FirstOrDefault(s => s.Id == siteId);
            if (stored is null) return new SiteActionResult { Success = false, Message = "Site not found." };
            site = CloneSite(stored);
        }

        StaticSiteServer? server = null;
        Process? process = null;
        var logLines = new ConcurrentQueue<string>();
        try
        {
            if (string.IsNullOrWhiteSpace(site.Folder) || !Directory.Exists(site.Folder))
                return new SiteActionResult { Success = false, Message = "Choose a folder that contains your website files." };

            int localPort;
            if (string.IsNullOrWhiteSpace(site.Command))
            {
                server = new StaticSiteServer(site.Folder, site.Port);
                await server.StartAsync().ConfigureAwait(false);
                localPort = server.Port;
            }
            else
            {
                localPort = site.Port;
                if (!IsPortFree(localPort))
                    return new SiteActionResult { Success = false, Message = $"Port {localPort} is already in use. Pick another local port." };
                process = StartCommand(site, line =>
                {
                    logLines.Enqueue(line);
                    while (logLines.Count > 40) logLines.TryDequeue(out _);
                });
                var ready = await SiteLocalClient.WaitForPortAsync(localPort, 25000, () => process.HasExited, ct).ConfigureAwait(false);
                if (!ready)
                {
                    var reason = process.HasExited
                        ? $"The command exited with code {process.ExitCode}."
                        : $"The command did not open port {localPort} within 25 seconds.";
                    var tail = string.Join(" | ", logLines.TakeLast(4));
                    try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
                    try { if (server is not null) await server.DisposeAsync().ConfigureAwait(false); } catch { }
                    return new SiteActionResult { Success = false, Message = tail.Length > 0 ? $"{reason} Log: {tail}" : reason };
                }
            }

            var runtime = new SiteRuntime(this, site, localPort, server, process, logLines);
            server = null;
            process = null;
            lock (_lock) _runtimes[siteId] = runtime;
            await runtime.InitializeAsync(ct).ConfigureAwait(false);
            SitesChanged?.Invoke();
            var status = runtime.GetStatus();
            return new SiteActionResult
            {
                Success = true,
                Message = status.RelaysConnected > 0
                    ? $"Live at http://{site.Domain} through {status.RelaysConnected} volunteer relay{(status.RelaysConnected == 1 ? "" : "s")}."
                    : $"Local preview is ready at http://{site.Domain}. Waiting for a volunteer relay to publish it.",
            };
        }
        catch (Exception ex)
        {
            try { if (server is not null) await server.DisposeAsync().ConfigureAwait(false); } catch { }
            try { if (process is not null && !process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            return new SiteActionResult { Success = false, Message = "Could not start hosting: " + ex.Message };
        }
    }

    public async Task<SiteActionResult> StopSiteAsync(string siteId)
    {
        SiteRuntime? runtime;
        lock (_lock)
        {
            if (!_runtimes.Remove(siteId, out runtime))
                return new SiteActionResult { Success = true, Message = "This site is not hosting." };
        }
        await runtime.StopAsync(publishOffline: true).ConfigureAwait(false);
        SitesChanged?.Invoke();
        return new SiteActionResult { Success = true, Message = $"Stopped hosting {runtime.Domain}." };
    }

    private HostedSite EnsureSite(string domain)
    {
        bool added = false;
        HostedSite result;
        lock (_lock)
        {
            var existing = _store.Sites.FirstOrDefault(s => string.Equals(s.Domain, domain, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                existing = new HostedSite { Domain = domain, Port = 8080 };
                _store.Sites.Add(existing);
                Save();
                added = true;
            }
            result = CloneSite(existing);
        }
        if (added) SitesChanged?.Invoke();
        return result;
    }

    private static Process StartCommand(HostedSite site, Action<string> log)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /s /c \"{site.Command}\"",
            WorkingDirectory = site.Folder,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.Environment["PORT"] = site.Port.ToString();
        psi.Environment["SURE_SITE_PORT"] = site.Port.ToString();
        psi.Environment["HOST"] = "127.0.0.1";
        var process = new Process { StartInfo = psi };
        process.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) log(TrimLog(e.Data)); };
        process.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) log(TrimLog(e.Data)); };
        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    private static string TrimLog(string line) => line.Length > 260 ? line[..260] : line;

    private static bool IsPortFree(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private void Save()
    {
        try { SecureStore.Save(_storePath, _store); } catch (IOException) { }
    }

    private static HostedSite CloneSite(HostedSite s) => new()
    {
        Id = s.Id,
        Domain = s.Domain,
        Folder = s.Folder,
        Command = s.Command,
        Port = s.Port,
        CreatedAtUtc = s.CreatedAtUtc,
    };

    public async ValueTask DisposeAsync()
    {
        List<SiteRuntime> runtimes;
        lock (_lock)
        {
            runtimes = _runtimes.Values.ToList();
            _runtimes.Clear();
        }
        foreach (var runtime in runtimes)
        {
            try { await runtime.StopAsync(publishOffline: false).ConfigureAwait(false); } catch { }
        }
    }

    private sealed class SiteRuntime
    {
        private readonly SiteHostingService _owner;
        private readonly HostedSite _site;
        private readonly int _localPort;
        private readonly StaticSiteServer? _server;
        private readonly Process? _process;
        private readonly ConcurrentQueue<string> _logs;
        private readonly CancellationTokenSource _cts = new();
        private readonly object _tunnelLock = new();
        private readonly List<HostTunnelConnection> _tunnels = new();
        private Task? _loop;
        private string _publishedSignature = "\0";
        private DateTime _lastRebuildUtc = DateTime.MinValue;
        private volatile bool _active;
        private volatile string _message = "Starting...";
        private volatile string? _lastError;

        public string Domain => _site.Domain;
        public bool Active => _active;

        public SiteRuntime(SiteHostingService owner, HostedSite site, int localPort,
            StaticSiteServer? server, Process? process, ConcurrentQueue<string> logs)
        {
            _owner = owner;
            _site = site;
            _localPort = localPort;
            _server = server;
            _process = process;
            _logs = logs;
            while (_logs.Count > 12 && _logs.TryDequeue(out _)) { }
        }

        public SiteRuntimeStatus GetStatus()
        {
            int connected;
            int planned;
            lock (_tunnelLock)
            {
                connected = _tunnels.Count(t => t.Connected);
                planned = _tunnels.Count;
            }
            return new SiteRuntimeStatus
            {
                Active = _active,
                Published = _publishedSignature != "\0",
                LocalPort = _localPort,
                RelaysConnected = connected,
                RelaysPlanned = planned,
                Message = _message,
                LastError = _lastError,
                LogTail = string.Join("\n", _logs.ToArray().TakeLast(12)),
            };
        }

        public async Task InitializeAsync(CancellationToken ct)
        {
            _active = true;
            await PublishRoundAsync(ct).ConfigureAwait(false);
            _loop = Task.Run(MaintenanceLoopAsync);
        }

        private async Task MaintenanceLoopAsync()
        {
            var token = _cts.Token;
            while (!token.IsCancellationRequested && _active)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), token).ConfigureAwait(false);
                    await PublishRoundAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _lastError = ex.Message;
                }
            }
        }

        private async Task PublishRoundAsync(CancellationToken ct)
        {
            if (!_active) return;
            List<HostTunnelConnection> connected;
            int planned;
            lock (_tunnelLock) connected = _tunnels.Where(t => t.Connected).ToList();

            if (connected.Count == 0 && DateTime.UtcNow - _lastRebuildUtc > TimeSpan.FromSeconds(10))
            {
                var peers = _owner._node.GetReachablePeers()
                    .OrderBy(_ => Random.Shared.Next())
                    .Take(2)
                    .ToList();
                if (peers.Count > 0)
                {
                    List<HostTunnelConnection> old;
                    lock (_tunnelLock)
                    {
                        old = _tunnels.ToList();
                        _tunnels.Clear();
                        _lastRebuildUtc = DateTime.UtcNow;
                    }
                    foreach (var oldTunnel in old)
                    {
                        try { await oldTunnel.DisposeAsync().ConfigureAwait(false); } catch { }
                    }
                    foreach (var peer in peers)
                    {
                        var tunnelId = Ecies.RandomHex(16);
                        var tunnel = new HostTunnelConnection(peer, tunnelId, HandleBlobAsync, _owner._node.Identity.Certificate);
                        lock (_tunnelLock) _tunnels.Add(tunnel);
                        tunnel.Start();
                    }
                    var deadline = DateTime.UtcNow.AddMilliseconds(1600);
                    while (DateTime.UtcNow < deadline && _active && !ct.IsCancellationRequested)
                    {
                        lock (_tunnelLock) connected = _tunnels.Where(t => t.Connected).ToList();
                        if (connected.Count > 0) break;
                        await Task.Delay(100, ct).ConfigureAwait(false);
                    }
                }
            }

            lock (_tunnelLock)
            {
                connected = _tunnels.Where(t => t.Connected).ToList();
                planned = _tunnels.Count;
            }

            var signature = string.Join("|", connected
                .Select(t => t.Gateway.NodeId + ":" + t.TunnelId)
                .OrderBy(s => s, StringComparer.Ordinal));

            if (!string.Equals(signature, _publishedSignature, StringComparison.Ordinal))
            {
                var route = new SiteRoute
                {
                    EncryptionPublicKey = _owner._identity.SitePublicKeyB64,
                    Gateways = connected.Select(t => new SiteGateway
                    {
                        NodeId = t.Gateway.NodeId,
                        Host = t.Gateway.Host,
                        Port = t.Gateway.Port,
                        EncryptionPublicKey = t.Gateway.EncryptionPublicKey,
                        TunnelId = t.TunnelId,
                    }).ToList(),
                };
                var record = _owner._registry.AppendSite(_site.Domain, _owner._identity, _owner._node.Identity.NodeId, route);
                if (record is not null)
                {
                    _owner._node.BroadcastChain(_site.Domain);
                    _publishedSignature = signature;
                }
                else
                {
                    _lastError = "The domain claim record is missing on this device.";
                }
            }

            if (connected.Count > 0)
            {
                _message = $"Live on Sure DNS through {connected.Count} volunteer relay{(connected.Count == 1 ? "" : "s")}";
                _lastError = null;
            }
            else if (planned > 0)
            {
                _message = "Local preview ready · relay is connecting";
            }
            else
            {
                _message = "Local preview ready · waiting for a volunteer relay";
            }
        }

        public async Task<SiteHttpResponse> FetchLocalAsync(SiteHttpRequest request, CancellationToken ct) =>
            await SiteLocalClient.FetchAsync(_localPort, Domain, request, ct).ConfigureAwait(false);

        private async Task<string> HandleBlobAsync(string blob, CancellationToken ct)
        {
            try
            {
                var requestBox = Ecies.Deserialize(blob);
                var (plain, key) = Ecies.Decrypt(_owner._identity.SiteKey, requestBox);
                var request = JsonSerializer.Deserialize<SiteHttpRequest>(plain, JsonDefaults.Wire) ?? new SiteHttpRequest();
                var response = await FetchLocalAsync(request, ct).ConfigureAwait(false);
                var responseBytes = JsonSerializer.SerializeToUtf8Bytes(response, JsonDefaults.Wire);
                var responseBox = Ecies.EncryptWithKey(key, responseBytes);
                return Ecies.Serialize(responseBox);
            }
            catch (Exception ex)
            {
                return "ERR:" + JsonSerializer.Serialize(SiteHttpResponse.FromError("Local site error: " + ex.Message), JsonDefaults.Wire);
            }
        }

        public async Task StopAsync(bool publishOffline)
        {
            if (!_active && _loop is null && _publishedSignature == "\0") return;
            _active = false;
            _cts.Cancel();

            List<HostTunnelConnection> tunnels;
            lock (_tunnelLock)
            {
                tunnels = _tunnels.ToList();
                _tunnels.Clear();
            }
            foreach (var tunnel in tunnels)
            {
                try { await tunnel.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            if (_loop is not null)
            {
                try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            }
            if (_server is not null)
            {
                try { await _server.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            if (_process is not null)
            {
                try
                {
                    if (!_process.HasExited)
                    {
                        _process.Kill(entireProcessTree: true);
                        using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                        await _process.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                    }
                }
                catch
                {
                }
                try { _process.Dispose(); } catch { }
            }
            SiteLocalClient.ForgetPort(_localPort);

            if (publishOffline)
            {
                var record = _owner._registry.AppendSite(_site.Domain, _owner._identity, _owner._node.Identity.NodeId, null);
                if (record is not null) _owner._node.BroadcastChain(_site.Domain);
            }
            _cts.Dispose();
        }
    }
}
