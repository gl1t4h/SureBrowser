using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Platform;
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
    private readonly AccountService? _accounts;
    private readonly RegistryService _registry;
    private readonly SureNode _node;
    private readonly object _lock = new();
    private HostingStore _store = new();
    private readonly Dictionary<string, SiteRuntime> _runtimes = new(StringComparer.OrdinalIgnoreCase);

    public event Action? SitesChanged;

    public SiteHostingService(string storePath, UserIdentity identity, RegistryService registry, SureNode node)
        : this(storePath, identity, registry, node, null)
    {
    }

    public SiteHostingService(string storePath, UserIdentity identity, RegistryService registry, SureNode node, AccountService? accounts)
    {
        _storePath = storePath;
        _identity = identity;
        _registry = registry;
        _node = node;
        _accounts = accounts;
        _store = SecureStore.Load<HostingStore>(storePath) ?? new HostingStore();
    }

    private UserIdentity? SigningIdentity => _accounts is null ? _identity : _accounts.CurrentIdentity;

    private UserIdentity SigningIdentityOrDefault => SigningIdentity ?? _identity;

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
        var platform = _node.Platform;
        if (_accounts is not null) await _accounts.SyncModerationAsync(ct: ct).ConfigureAwait(false);
        if (platform.IsDomainBanned(domain))
            return new DomainCheckResult { Available = false, Message = $"{domain} is banned and can never be claimed." };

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
            if (platform.IsDomainUnavailable(domain, chain)) continue;
            _registry.MergeChain(chain);
        }

        var ownerKey = SigningIdentityOrDefault.OwnerPublicKeyB64;
        var localChain = _registry.GetChain(domain);
        if (localChain.Count == 0 || platform.IsDomainUnavailable(domain, localChain))
            return new DomainCheckResult { Available = true, Message = $"{domain} is available." };
        var latest = localChain[^1];
        if (string.Equals(latest.OwnerPublicKey, ownerKey, StringComparison.Ordinal))
            return new DomainCheckResult { OwnedByYou = true, Message = $"You already own {domain}." };
        return new DomainCheckResult { Message = $"{domain} is already claimed by another user." };
    }

    public Task<ClaimResult> ClaimDomainAsync(string input, CancellationToken ct = default) =>
        ClaimDomainAsync(input, Domains.DefaultTld, ct);

    public async Task<ClaimResult> ClaimDomainAsync(string input, string? tld, CancellationToken ct = default)
    {
        if (!Domains.TryNormalizeLabel(input, out var label) || !Domains.TryNormalizeTld(tld ?? Domains.DefaultTld, out var normalizedTld))
            return new ClaimResult { Success = false, Message = "Use 1-32 letters, numbers, or hyphens, and choose a TLD from the list. Reserved names cannot be claimed." };

        var domain = Domains.ToDomain(label, normalizedTld);
        if (_accounts is not null)
        {
            if (!_accounts.IsSignedIn || _accounts.CurrentIdentity is null)
                return new ClaimResult { Success = false, Message = "Guests cannot create domains. Create an account or sign in first." };
            await _accounts.SyncModerationAsync(force: true, ct: ct).ConfigureAwait(false);
            if (_accounts.IsCurrentUserBanned(out var banReason))
                return new ClaimResult { Success = false, Message = banReason + " This account cannot claim domains." };
        }

        var identity = SigningIdentityOrDefault;
        var platform = _node.Platform;
        var check = await CheckDomainAsync(label, normalizedTld, ct).ConfigureAwait(false);
        if (check.OwnedByYou)
        {
            var existing = EnsureSite(domain);
            return new ClaimResult { Success = true, Message = $"You already own {domain}.", Site = existing };
        }
        if (!check.Available)
            return new ClaimResult { Success = false, Message = check.Message };
        if (platform.IsDomainBanned(domain))
            return new ClaimResult { Success = false, Message = $"{domain} is banned and can never be claimed." };

        var chain = _registry.GetChain(domain);
        string? revocationProof = null;
        if (chain.Count > 0)
        {
            if (!platform.IsClaimRevoked(domain, chain))
                return new ClaimResult { Success = false, Message = $"{domain} is already claimed by another user." };
            revocationProof = platform.GetActiveRevocationProof(domain, chain);
            if (revocationProof is null)
                return new ClaimResult { Success = false, Message = $"{domain} was revoked. Try again in a moment." };
        }
        else
        {
            // This node may never have seen the old chain, but the revocation record is enough to
            // build a replacement root that other nodes accept over the revoked claim.
            revocationProof = platform.GetLatestDomainRevoke(domain)?.ToRevocationProof();
        }

        var record = _registry.CreateClaim(identity, domain, _node.Identity.NodeId, revocationProof);
        if (record is null)
            return new ClaimResult { Success = false, Message = "This domain was just claimed. Try another name." };
        _node.BroadcastChain(domain);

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

        var signingIdentity = SigningIdentity;
        if (_accounts is not null && signingIdentity is null)
            return new SiteActionResult { Success = false, Message = "Sign in to start hosting your site." };
        if (_accounts is not null)
        {
            await _accounts.SyncModerationAsync(ct: ct).ConfigureAwait(false);
            if (_accounts.IsCurrentUserBanned(out var startBanReason))
                return new SiteActionResult { Success = false, Message = startBanReason + " This account cannot host sites." };
        }
        signingIdentity ??= _identity;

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

            var runtime = new SiteRuntime(this, site, signingIdentity, localPort, server, process, logLines);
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
        private readonly UserIdentity _signingIdentity;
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

        public SiteRuntime(SiteHostingService owner, HostedSite site, UserIdentity signingIdentity, int localPort,
            StaticSiteServer? server, Process? process, ConcurrentQueue<string> logs)
        {
            _owner = owner;
            _site = site;
            _signingIdentity = signingIdentity;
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

        private async Task TearDownTunnelsAsync()
        {
            List<HostTunnelConnection> old;
            lock (_tunnelLock)
            {
                old = _tunnels.ToList();
                _tunnels.Clear();
            }
            foreach (var tunnel in old)
            {
                try { await tunnel.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }

        private async Task PublishRoundAsync(CancellationToken ct)
        {
            if (!_active) return;
            var node = _owner._node;
            string? accountPause = null;
            if (_owner._accounts is not null)
            {
                var current = _owner._accounts.CurrentIdentity;
                if (current is null) accountPause = "Hosting paused · sign in to publish your site";
                else if (!string.Equals(current.OwnerPublicKeyB64, _signingIdentity.OwnerPublicKeyB64, StringComparison.Ordinal))
                    accountPause = "Hosting paused · sign in with the account that owns this domain";
                else if (_owner._accounts.IsCurrentUserBanned(out _))
                    accountPause = "Hosting paused · this account is banned";
            }
            if (accountPause is not null)
            {
                var hadPublished = _publishedSignature != "\0";
                await TearDownTunnelsAsync().ConfigureAwait(false);
                if (hadPublished)
                {
                    var offline = _owner._registry.AppendSite(_site.Domain, _signingIdentity, node.Identity.NodeId, null);
                    if (offline is not null) node.BroadcastChain(_site.Domain);
                    _publishedSignature = "\0";
                }
                _message = accountPause;
                _lastError = null;
                _lastRebuildUtc = DateTime.MinValue;
                return;
            }
            if (!node.VolunteerEnabled || !node.IsRunning)
            {
                var hadPublished = _publishedSignature != "\0";
                await TearDownTunnelsAsync().ConfigureAwait(false);
                if (hadPublished)
                {
                    var offline = _owner._registry.AppendSite(_site.Domain, _signingIdentity, node.Identity.NodeId, null);
                    if (offline is not null) node.BroadcastChain(_site.Domain);
                    _publishedSignature = "\0";
                }
                _message = "Local preview ready · turn on Volunteer DNS to publish your site";
                _lastError = null;
                _lastRebuildUtc = DateTime.MinValue;
                return;
            }

            List<HostTunnelConnection> connected;
            int planned;
            lock (_tunnelLock) connected = _tunnels.Where(t => t.Connected).ToList();
            var hasSelf = connected.Any(t => string.Equals(t.Gateway.NodeId, node.Identity.NodeId, StringComparison.Ordinal));

            if ((connected.Count == 0 || !hasSelf) && DateTime.UtcNow - _lastRebuildUtc > TimeSpan.FromSeconds(10))
            {
                await TearDownTunnelsAsync().ConfigureAwait(false);
                _lastRebuildUtc = DateTime.UtcNow;

                var targets = new List<PeerEndpoint>();
                if (node.ActualPort > 0)
                {
                    targets.Add(new PeerEndpoint
                    {
                        NodeId = node.Identity.NodeId,
                        Host = "127.0.0.1",
                        Port = node.ActualPort,
                        EncryptionPublicKey = node.Identity.EncryptionPublicKeyB64,
                    });
                }
                targets.AddRange(node.GetReachablePeers()
                    .Where(p => !string.Equals(p.NodeId, node.Identity.NodeId, StringComparison.Ordinal))
                    .OrderBy(_ => Random.Shared.Next())
                    .Take(2));

                if (targets.Count > 0)
                {
                    foreach (var target in targets)
                    {
                        var tunnelId = Ecies.RandomHex(16);
                        var tunnel = new HostTunnelConnection(target, tunnelId, HandleBlobAsync, node.Identity.Certificate);
                        lock (_tunnelLock) _tunnels.Add(tunnel);
                        tunnel.Start();
                    }
                    var deadline = DateTime.UtcNow.AddMilliseconds(1600);
                    while (DateTime.UtcNow < deadline && _active && !ct.IsCancellationRequested)
                    {
                        lock (_tunnelLock) connected = _tunnels.Where(t => t.Connected).ToList();
                        if (connected.Count >= targets.Count) break;
                        await Task.Delay(100, ct).ConfigureAwait(false);
                    }
                }
            }

            List<SiteGateway> gateways;
            lock (_tunnelLock)
            {
                connected = _tunnels.Where(t => t.Connected).ToList();
                planned = _tunnels.Count;
            }
            gateways = connected.Select(t =>
            {
                var isSelf = string.Equals(t.Gateway.NodeId, node.Identity.NodeId, StringComparison.Ordinal);
                return new SiteGateway
                {
                    NodeId = t.Gateway.NodeId,
                    Host = isSelf ? node.GetAdvertisedHost() : t.Gateway.Host,
                    Port = t.Gateway.Port,
                    EncryptionPublicKey = t.Gateway.EncryptionPublicKey,
                    TunnelId = t.TunnelId,
                };
            }).ToList();

            var signature = string.Join("|", gateways
                .Select(g => g.NodeId + ":" + g.TunnelId + ":" + g.Host + ":" + g.Port)
                .OrderBy(s => s, StringComparer.Ordinal));

            if (!string.Equals(signature, _publishedSignature, StringComparison.Ordinal))
            {
                var route = new SiteRoute
                {
                    EncryptionPublicKey = _signingIdentity.SitePublicKeyB64,
                    Gateways = gateways,
                };
                var record = _owner._registry.AppendSite(_site.Domain, _signingIdentity, node.Identity.NodeId, route);
                if (record is not null)
                {
                    node.BroadcastChain(_site.Domain);
                    _publishedSignature = signature;
                }
                else
                {
                    _lastError = "The domain claim record is missing on this device.";
                }
            }

            if (connected.Count > 0)
            {
                var selfOnly = connected.Count == 1 && string.Equals(connected[0].Gateway.NodeId, node.Identity.NodeId, StringComparison.Ordinal);
                _message = selfOnly
                    ? "Live on Sure DNS through your volunteer relay"
                    : $"Live on Sure DNS through {connected.Count} volunteer relay{(connected.Count == 1 ? "" : "s")}";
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
                var (plain, key) = Ecies.Decrypt(_signingIdentity.SiteKey, requestBox);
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
                var record = _owner._registry.AppendSite(_site.Domain, _signingIdentity, _owner._node.Identity.NodeId, null);
                if (record is not null) _owner._node.BroadcastChain(_site.Domain);
            }
            _cts.Dispose();
        }
    }
}
