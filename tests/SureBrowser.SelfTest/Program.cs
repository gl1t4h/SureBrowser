using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SureBrowser.Core.App;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Hosting;
using SureBrowser.Core.Security;

namespace SureBrowser.SelfTest;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static async Task<int> Main()
    {
        Console.WriteLine("Sure Browser core self-tests");
        Console.WriteLine("=============================");

        await Run("DPAPI secure store hides data and round-trips", TestSecureStore);
        await Run("ECDH + AES-GCM and ECDSA cryptography", TestCrypto);
        await Run("Signed domain registry chain rules", TestRegistry);
        await Run("TLD rules for the hosting picker", TestTldRules);
        await Run("TLS mutual handshake and frame exchange", TestTlsHandshake);
        await Run("Four-node Sure DNS lookup, hosting, tunnel, and proxy", TestNetworkAndHosting);
        await Run("Hosted site on a chosen .xyz TLD through the proxy", TestTldHostingAndProxy);
        await Run("Command-hosted site on .sure domain", TestCommandHosting);
        await Run("Update version comparison", TestUpdateVersions);
        await Run("Download history encryption", TestDownloadHistory);

        Console.WriteLine();
        Console.WriteLine($"Result: {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private static async Task Run(string name, Func<Task> test)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            await test();
            sw.Stop();
            Interlocked.Increment(ref _passed);
            Console.WriteLine($"PASS  {name}  ({sw.ElapsedMilliseconds} ms)");
        }
        catch (Exception ex)
        {
            sw.Stop();
            Interlocked.Increment(ref _failed);
            Console.WriteLine($"FAIL  {name}  ({sw.ElapsedMilliseconds} ms)");
            Console.WriteLine("      " + ex.GetType().Name + ": " + ex.Message);
            Console.WriteLine("      " + ex.StackTrace?.Split('\n').FirstOrDefault()?.Trim());
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static string TempDir(string name)
    {
        var dir = Path.Combine(Path.GetTempPath(), "SureBrowserTests", name + "-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static Task TestSecureStore()
    {
        var dir = TempDir("store");
        var path = Path.Combine(dir, "settings.dat");
        var settings = new BrowserSettings { Homepage = "https://example.com/private-homepage" };
        SecureStore.Save(path, settings);
        var raw = File.ReadAllBytes(path);
        var rawText = Encoding.UTF8.GetString(raw);
        Assert(!rawText.Contains("private-homepage"), "Plaintext URL was found in the encrypted file.");
        var loaded = SecureStore.Load<BrowserSettings>(path);
        Assert(loaded is not null && loaded.Homepage == settings.Homepage, "Encrypted settings did not load correctly.");
        File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4 });
        Assert(SecureStore.Load<BrowserSettings>(path) is null, "Damaged encrypted file should load as null.");
        return Task.CompletedTask;
    }

    private static Task TestCrypto()
    {
        var dir = TempDir("crypto");
        var alice = UserIdentity.LoadOrCreate(Path.Combine(dir, "alice.dat"));
        var alice2 = UserIdentity.LoadOrCreate(Path.Combine(dir, "alice.dat"));
        Assert(alice.OwnerPublicKeyB64 == alice2.OwnerPublicKeyB64, "User identity did not persist.");
        Assert(alice.SitePublicKeyB64 == alice2.SitePublicKeyB64, "Site key did not persist.");

        var payload = Encoding.UTF8.GetBytes("secret site request");
        var (box, key) = Ecies.EncryptTo(alice.SitePublicKeyB64, payload);
        var (plain, key2) = Ecies.Decrypt(alice.SiteKey, box);
        Assert(Encoding.UTF8.GetString(plain) == "secret site request", "Ecies decrypt failed.");
        Assert(key.SequenceEqual(key2), "Shared key mismatch.");

        var reply = Ecies.EncryptWithKey(key2, Encoding.UTF8.GetBytes("secret reply"));
        Assert(Encoding.UTF8.GetString(Ecies.DecryptWithKey(key, reply)) == "secret reply", "Reply decryption failed.");
        var tampered = new SealedBox { P = box.P, N = box.N, C = Convert.ToBase64String(Convert.FromBase64String(box.C).Select((b, i) => i == 0 ? (byte)(b ^ 1) : b).ToArray()) };
        var threw = false;
        try { Ecies.Decrypt(alice.SiteKey, tampered); } catch (CryptographicException) { threw = true; }
        Assert(threw, "Tampered ciphertext was accepted.");

        var data = "sign me"u8.ToArray();
        var sig = alice.SignOwner(data);
        Assert(UserIdentity.VerifyOwner(alice.OwnerPublicKeyB64, data, sig), "Signature verify failed.");
        Assert(!UserIdentity.VerifyOwner(alice.OwnerPublicKeyB64, "sign ME"u8.ToArray(), sig), "Bad signature was accepted.");

        var nodePath = Path.Combine(dir, "node.dat");
        var node = NodeIdentity.LoadOrCreate(nodePath);
        var node2 = NodeIdentity.LoadOrCreate(nodePath);
        Assert(node.NodeId == node2.NodeId && node.NodeId.Length == 64, "Node identity did not persist.");
        alice.Dispose();
        alice2.Dispose();
        node.Dispose();
        node2.Dispose();
        return Task.CompletedTask;
    }

    private static async Task TestTlsHandshake()
    {
        var dir = TempDir("tls");
        var serverId = NodeIdentity.LoadOrCreate(Path.Combine(dir, "server.dat"));
        var clientId = NodeIdentity.LoadOrCreate(Path.Combine(dir, "client.dat"));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync();
            using var conn = await TlsHelper.AcceptAsync(tcp, serverId.Certificate, CancellationToken.None);
            var hello = await conn.ReadAsync();
            await conn.WriteAsync(new { type = "welcome", nodeId = serverId.NodeId, got = Wire.Str(hello, "type") });
        });
        try
        {
            using var client = await TlsHelper.ConnectAsync("127.0.0.1", port, serverId.NodeId, clientId.Certificate, CancellationToken.None);
            await client.WriteAsync(new { type = "hello", nodeId = clientId.NodeId });
            var reply = await client.ReadAsync();
            Assert(Wire.Str(reply, "type") == "welcome" && Wire.Str(reply, "got") == "hello", "TLS frame exchange failed.");
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch
        {
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception serverEx) when (serverEx is not TimeoutException) { throw new Exception("Server handshake error: " + serverEx.Message, serverEx); }
            throw;
        }
        finally
        {
            listener.Stop();
            serverId.Dispose();
            clientId.Dispose();
        }
    }

    private static Task TestRegistry()
    {
        var dir = TempDir("registry");
        var identity = UserIdentity.LoadOrCreate(Path.Combine(dir, "id.dat"));
        var other = UserIdentity.LoadOrCreate(Path.Combine(dir, "other.dat"));
        var regPath = Path.Combine(dir, "registry.dat");
        var reg = new RegistryService(regPath);
        var claim = reg.CreateClaim(identity, "coffee.sure", new string('a', 64));
        Assert(claim is not null && claim.Seq == 1 && claim.HasValidSignature(), "Claim was not created.");
        Assert(reg.CreateClaim(identity, "coffee.sure", new string('a', 64)) is null, "Duplicate claim should fail.");
        Assert(!Domains.TryNormalizeLabel("www", out _) && !Domains.TryNormalizeLabel("bad name", out _) && Domains.TryNormalizeDomain("www.Coffee.sure", out var normalized) && normalized == "coffee.sure", "Domain normalization failed.");

        var updated = reg.AppendSite("coffee.sure", identity, new string('a', 64), new SiteRoute { EncryptionPublicKey = identity.SitePublicKeyB64 });
        Assert(updated is not null && updated.Seq == 2 && updated.PrevHash == claim!.Hash, "Append did not chain.");
        Assert(reg.AppendSite("coffee.sure", other, new string('b', 64), null) is null, "Another identity appended to the chain.");
        Assert(reg.GetLatest("coffee.sure")!.Seq == 2, "Latest record is wrong.");

        var raw = Encoding.UTF8.GetString(File.ReadAllBytes(regPath));
        Assert(!raw.Contains("coffee.sure"), "Registry file contains plaintext domain.");

        var loaded = new RegistryService(regPath);
        Assert(loaded.GetChain("coffee.sure").Count == 2, "Encrypted registry did not reload.");

        // Concurrent first claims must converge deterministically.
        var regA = new RegistryService(Path.Combine(dir, "a.dat"));
        var regB = new RegistryService(Path.Combine(dir, "b.dat"));
        var recA = regA.CreateClaim(identity, "race.sure", new string('a', 64))!;
        var recB = regB.CreateClaim(other, "race.sure", new string('b', 64))!;
        regA.MergeChain(new[] { recB });
        regB.MergeChain(new[] { recA });
        Assert(regA.GetLatest("race.sure")!.Hash == regB.GetLatest("race.sure")!.Hash, "Concurrent claims did not converge.");

        // Broken chains must be rejected.
        var forged = new DomainRecord
        {
            Domain = updated!.Domain, Seq = updated.Seq, PrevHash = updated.PrevHash, OwnerPublicKey = updated.OwnerPublicKey,
            OwnerNodeId = updated.OwnerNodeId, Site = null, UpdatedAt = updated.UpdatedAt, Hash = updated.Hash, Signature = updated.Signature,
        };
        forged.Site = new SiteRoute { EncryptionPublicKey = "forged" };
        Assert(!forged.HasValidSignature(), "Modified record kept a valid signature.");
        Assert(!reg.MergeChain(new[] { forged }), "Forged chain was merged.");
        identity.Dispose();
        other.Dispose();
        return Task.CompletedTask;
    }

    private sealed class NodeBundle : IAsyncDisposable
    {
        public required SureNode Node;
        public required UserIdentity Identity;
        public required NodeIdentity NodeIdentity;
        public required RegistryService Registry;
        public required string Dir;

        public async ValueTask DisposeAsync()
        {
            await Node.DisposeAsync();
            Identity.Dispose();
            NodeIdentity.Dispose();
        }
    }

    private static async Task<NodeBundle> CreateNode(string root, string name)
    {
        var dir = Path.Combine(root, name);
        Directory.CreateDirectory(dir);
        var identity = UserIdentity.LoadOrCreate(Path.Combine(dir, "user.dat"));
        var nodeIdentity = NodeIdentity.LoadOrCreate(Path.Combine(dir, "node.dat"));
        var registry = new RegistryService(Path.Combine(dir, "registry.dat"));
        var node = new SureNode(new SureNodeOptions
        {
            Identity = nodeIdentity,
            Registry = registry,
            ListenPort = 0,
            MaxOutboundPeers = 8,
            EnableDiscovery = false,
            EnableUpnp = false,
            EnableLanDiscovery = false,
        });
        await node.StartAsync();
        return new NodeBundle { Node = node, Identity = identity, NodeIdentity = nodeIdentity, Registry = registry, Dir = dir };
    }

    private static async Task WaitUntil(Func<bool> condition, int timeoutMs, string message)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(100);
        }
        throw new TimeoutException(message);
    }

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task TestNetworkAndHosting()
    {
        var root = TempDir("network");
        var nodes = new List<NodeBundle>();
        try
        {
            for (var i = 0; i < 4; i++) nodes.Add(await CreateNode(root, "n" + i));

            // Full outbound mesh for the test.
            for (var i = 0; i < nodes.Count; i++)
                for (var j = 0; j < nodes.Count; j++)
                    if (i != j) nodes[i].Node.AddBootstrapEndpoint("127.0.0.1", nodes[j].Node.ActualPort);

            await WaitUntil(() => nodes.All(n => n.Node.GetReachablePeers().Count >= 3), 12000, "Nodes did not connect to each other.");
            await Task.Delay(300);

            // Host site files.
            var siteDir = Path.Combine(root, "site");
            Directory.CreateDirectory(siteDir);
            File.WriteAllText(Path.Combine(siteDir, "index.html"), "<!doctype html><html><body><h1>Hello from Sure Site</h1><link rel=\"stylesheet\" href=\"/style.css\"></body></html>");
            File.WriteAllText(Path.Combine(siteDir, "style.css"), "h1 { color: #0f6cbd; }");
            File.WriteAllText(Path.Combine(root, "secret.txt"), "do not serve");
            Directory.CreateDirectory(Path.Combine(siteDir, "sub"));
            File.WriteAllText(Path.Combine(siteDir, "sub", "page.html"), "sub page works");

            var host = nodes[0];
            var hosting = new SiteHostingService(Path.Combine(host.Dir, "hosting.dat"), host.Identity, host.Registry, host.Node);
            var remoteHosting = new SiteHostingService(Path.Combine(nodes[3].Dir, "hosting.dat"), nodes[3].Identity, nodes[3].Registry, nodes[3].Node);

            var check = await hosting.CheckDomainAsync("coffee");
            Assert(check.Available, "Fresh domain should be available: " + check.Message);
            var claim = await hosting.ClaimDomainAsync("coffee");
            Assert(claim.Success && claim.Site is not null, "Claim failed: " + claim.Message);
            var site = claim.Site!;
            var port = GetFreePort();
            var update = hosting.UpdateSite(site.Id, siteDir, "", port);
            Assert(update.Success, "UpdateSite failed: " + update.Message);
            var start = await hosting.StartSiteAsync(site.Id);
            Assert(start.Success, "StartSite failed: " + start.Message);

            await WaitUntil(() => hosting.GetStatus(site.Id).RelaysConnected > 0, 8000, "Host did not connect to any gateway relay.");

            // Another node sees the domain as taken.
            var check2 = await remoteHosting.CheckDomainAsync("coffee");
            Assert(!check2.Available && !check2.OwnedByYou, "Remote check should say taken: " + check2.Message);
            var claim2 = await remoteHosting.ClaimDomainAsync("coffee");
            Assert(!claim2.Success, "Second user claimed an owned domain.");

            // Wait for registry propagation to visitor.
            DomainRecord? remoteRecord = null;
            await WaitUntil(() =>
            {
                remoteRecord = nodes[3].Registry.GetLatest("coffee.sure") ?? nodes[3].Node.ResolveDomainAsync("coffee.sure").GetAwaiter().GetResult();
                return remoteRecord?.Site is not null && remoteRecord.Site.Gateways.Count > 0;
            }, 12000, "Registry did not propagate the site record.");

            // Host local preview.
            var localResp = await hosting.TryFetchLocalAsync("coffee.sure", new SiteHttpRequest { Path = "/" }, CancellationToken.None);
            Assert(localResp is not null && localResp.Status == 200, "Local preview failed.");
            Assert(Encoding.UTF8.GetString(Convert.FromBase64String(localResp!.BodyBase64)).Contains("Hello from Sure Site"), "Local preview body is wrong.");

            // Remote visitor uses onion DNS + gateway tunnel.
            var fetched = await nodes[3].Node.FetchSiteAsync("coffee.sure", new SiteHttpRequest { Path = "/" }, CancellationToken.None);
            var fetchedBody = Encoding.UTF8.GetString(Convert.FromBase64String(fetched.BodyBase64));
            Assert(fetched.Status == 200 && fetchedBody.Contains("Hello from Sure Site"), $"Remote fetch failed: status {fetched.Status}, error {fetched.Error}, body {fetchedBody[..Math.Min(900, fetchedBody.Length)]}");
            var css = await nodes[3].Node.FetchSiteAsync("coffee.sure", new SiteHttpRequest { Path = "/style.css" }, CancellationToken.None);
            Assert(css.Status == 200 && Encoding.UTF8.GetString(Convert.FromBase64String(css.BodyBase64)).Contains("#0f6cbd"), "CSS asset fetch failed.");
            var sub = await nodes[2].Node.FetchSiteAsync("www.coffee.sure", new SiteHttpRequest { Path = "/sub/page.html" }, CancellationToken.None);
            Assert(sub.Status == 200 && Encoding.UTF8.GetString(Convert.FromBase64String(sub.BodyBase64)) == "sub page works", "Subpage fetch failed.");
            var missing = await nodes[3].Node.FetchSiteAsync("coffee.sure", new SiteHttpRequest { Path = "/missing.html" }, CancellationToken.None);
            Assert(missing.Status == 404, "Missing page should return 404.");
            var escape = await nodes[3].Node.FetchSiteAsync("coffee.sure", new SiteHttpRequest { Path = "/../secret.txt" }, CancellationToken.None);
            Assert(!Encoding.UTF8.GetString(Convert.FromBase64String(escape.BodyBase64)).Contains("do not serve"), "Path traversal exposed a file outside the site.");

            var unknown = await nodes[3].Node.FetchSiteAsync("nobody.sure", new SiteHttpRequest { Path = "/" }, CancellationToken.None);
            Assert(unknown.Status == 404, "Unknown domain should return 404.");

            // Local proxy: .sure routing works, and every outside site is blocked.
            var proxy = new LocalProxyServer(nodes[3].Node, remoteHosting);
            try
            {
                using var handler = new SocketsHttpHandler
                {
                    Proxy = new WebProxy($"http://127.0.0.1:{proxy.Port}") { BypassProxyOnLocal = false },
                    UseProxy = true,
                    AllowAutoRedirect = false,
                    UseCookies = false,
                };
                using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(40) };
                var proxied = await client.GetAsync("http://coffee.sure/");
                var proxiedBody = await proxied.Content.ReadAsStringAsync();
                Assert(proxied.StatusCode == HttpStatusCode.OK && proxiedBody.Contains("Hello from Sure Site"), $"Proxied .sure fetch failed: {(int)proxied.StatusCode} {proxiedBody[..Math.Min(120, proxiedBody.Length)]}");

                // A local HTTP server stands in for a normal website. The proxy must never contact it.
                var testServer = new TcpListener(IPAddress.Loopback, 0);
                testServer.Start();
                var testPort = ((IPEndPoint)testServer.LocalEndpoint).Port;
                var testServerHits = 0;
                var testServerCts = new CancellationTokenSource();
                _ = Task.Run(async () =>
                {
                    while (!testServerCts.IsCancellationRequested)
                    {
                        TcpClient c;
                        try { c = await testServer.AcceptTcpClientAsync(testServerCts.Token); } catch { break; }
                        Interlocked.Increment(ref testServerHits);
                        _ = Task.Run(async () =>
                        {
                            using (c)
                            {
                                try
                                {
                                    using var s = c.GetStream();
                                    var buf = new byte[2048];
                                    await s.ReadAtLeastAsync(buf, 1);
                                    await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforwarded"));
                                }
                                catch { }
                            }
                        });
                    }
                });

                // Loopback HTTP must be blocked. The outside server must get zero connections.
                var blockedLocal = await client.GetAsync($"http://127.0.0.1:{testPort}/hello");
                var blockedLocalBody = await blockedLocal.Content.ReadAsStringAsync();
                Assert(blockedLocal.StatusCode == HttpStatusCode.OK && blockedLocalBody.Contains("Cannot find records for the URL"),
                    $"Local proxy did not block an outside HTTP site: {(int)blockedLocal.StatusCode} {blockedLocalBody[..Math.Min(160, blockedLocalBody.Length)]}");

                // A normal website address is blocked with the required message.
                var blockedCom = await client.GetAsync("http://example.com/");
                var blockedComBody = await blockedCom.Content.ReadAsStringAsync();
                Assert(blockedCom.StatusCode == HttpStatusCode.OK && blockedComBody.Contains("Cannot find records for the URL"),
                    $"Local proxy did not block example.com: {(int)blockedCom.StatusCode}");
                var blockedUnclaimed = await client.GetAsync("http://unclaimed.sure/");
                var blockedUnclaimedBody = await blockedUnclaimed.Content.ReadAsStringAsync();
                Assert(blockedUnclaimed.StatusCode == HttpStatusCode.OK && blockedUnclaimedBody.Contains("Cannot find records for the URL"),
                    $"Unclaimed .sure name did not show the not-found message: {(int)blockedUnclaimed.StatusCode} {blockedUnclaimedBody[..Math.Min(160, blockedUnclaimedBody.Length)]}");

                // CONNECT (HTTPS) to an outside site is refused and makes no upstream connection.
                using var raw = new TcpClient();
                await raw.ConnectAsync(IPAddress.Loopback, proxy.Port);
                using var ns = raw.GetStream();
                await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{testPort} HTTP/1.1\r\nHost: 127.0.0.1:{testPort}\r\n\r\n"));
                using var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                using var ms = new MemoryStream();
                var buf2 = new byte[4096];
                int n;
                while ((n = await ns.ReadAsync(buf2, connectCts.Token)) > 0) ms.Write(buf2, 0, n);
                var connectText = Encoding.UTF8.GetString(ms.ToArray());
                Assert(connectText.StartsWith("HTTP/1.1 403") && connectText.Contains("Cannot find records for the URL"),
                    "CONNECT to an outside site was not blocked: " + connectText[..Math.Min(200, connectText.Length)]);
                Assert(Volatile.Read(ref testServerHits) == 0, "The proxy contacted an outside HTTP server.");

                // CONNECT to a .sure name gets the http:// hint, never a tunnel.
                using var rawSure = new TcpClient();
                await rawSure.ConnectAsync(IPAddress.Loopback, proxy.Port);
                using var nsSure = rawSure.GetStream();
                await nsSure.WriteAsync(Encoding.ASCII.GetBytes("CONNECT coffee.sure:443 HTTP/1.1\r\nHost: coffee.sure:443\r\n\r\n"));
                using var msSure = new MemoryStream();
                while ((n = await nsSure.ReadAsync(buf2, connectCts.Token)) > 0) msSure.Write(buf2, 0, n);
                var connectSureText = Encoding.UTF8.GetString(msSure.ToArray());
                Assert(connectSureText.StartsWith("HTTP/1.1 502") && connectSureText.Contains("http://coffee.sure"),
                    "CONNECT to a .sure name was not refused with the http hint: " + connectSureText[..Math.Min(200, connectSureText.Length)]);

                testServerCts.Cancel();
                testServer.Stop();
            }
            finally
            {
                await proxy.DisposeAsync();
            }

            // Stats show real volunteer work on some node.
            var statsList = nodes.Select(n => n.Node.GetStats()).ToList();
            var totalDns = statsList.Sum(s => s.DnsAnswersServed);
            Console.WriteLine("      stats: " + string.Join(" | ", statsList.Select(s => $"peers={s.ReachablePeerCount} dns={s.DnsAnswersServed} relayed={s.RelayedRequests} site={s.SiteRequestsForwarded} q={s.LocalQueries}")));
            Assert(totalDns > 0, "Volunteer DNS answer counter did not increase.");
            Assert(nodes[3].Node.GetReachablePeers().Count == 3, "Unexpected peer count.");

            // Stop hosting: record should become offline and remote fetch should fail with 503.
            var stop = await hosting.StopSiteAsync(site.Id);
            Assert(stop.Success, "StopSite failed: " + stop.Message);
            await WaitUntil(() =>
            {
                var r = nodes[3].Node.ResolveDomainAsync("coffee.sure").GetAwaiter().GetResult();
                return r is not null && r.Site is null;
            }, 10000, "Offline record did not propagate.");
            var offline = await nodes[3].Node.FetchSiteAsync("coffee.sure", new SiteHttpRequest { Path = "/" }, CancellationToken.None);
            Assert(offline.Status == 503, $"Offline site should return 503, got {offline.Status}.");

            await hosting.DisposeAsync();
            await remoteHosting.DisposeAsync();
        }
        finally
        {
            foreach (var node in nodes) await node.DisposeAsync();
        }
    }

    private static Task TestTldRules()
    {
        var expected = new[] { ".com", ".net", ".site", ".sure", ".xyz", ".cc", ".you" };
        Assert(Domains.Tlds.SequenceEqual(expected), "TLD list does not match the hosting picker.");
        Assert(Domains.TryNormalizeTld("COM", out var com) && com == ".com", "TLD normalization failed.");
        Assert(!Domains.TryNormalizeTld(".biz", out _), "Unsupported TLD was accepted.");
        Assert(Domains.ToDomain("studio", ".you") == "studio.you" && Domains.ToDomain("studio") == "studio.sure", "ToDomain TLD selection failed.");
        foreach (var tld in expected)
        {
            Assert(Domains.TryNormalizeDomain("www.Studio" + tld.ToUpperInvariant(), out var normalized) && normalized == "studio" + tld,
                "Domain normalization failed for " + tld);
        }
        Assert(!Domains.TryNormalizeDomain("studio.biz", out _), "Unsupported TLD domain was accepted.");
        Assert(!Domains.TryNormalizeDomain("sure.com", out _), "Reserved label was accepted on another TLD.");
        Assert(!Domains.TryNormalizeDomain("www.com", out _), "Reserved www label was accepted.");
        Assert(Domains.GetTld("studio.xyz") == ".xyz" && Domains.GetTld("studio.biz") == "", "GetTld failed.");

        var dir = TempDir("tldreg");
        using var identity = UserIdentity.LoadOrCreate(Path.Combine(dir, "user.dat"));
        var reg = new RegistryService(Path.Combine(dir, "registry.dat"));
        foreach (var tld in expected)
        {
            var domain = "studio" + tld;
            Assert(reg.CreateClaim(identity, domain, new string('a', 64)) is not null, "Claim failed for " + domain);
            Assert(reg.GetLatest(domain)?.Domain == domain, "Registry did not store " + domain);
        }
        Assert(reg.GetLatest("studio.com")!.Seq == 1 && reg.GetLatest("studio.you")!.Seq == 1, "TLDs collided in the registry.");
        return Task.CompletedTask;
    }

    private static async Task TestTldHostingAndProxy()
    {
        var root = TempDir("tldhost");
        var nodes = new List<NodeBundle>();
        try
        {
            for (var i = 0; i < 4; i++) nodes.Add(await CreateNode(root, "n" + i));
            for (var i = 0; i < nodes.Count; i++)
                for (var j = 0; j < nodes.Count; j++)
                    if (i != j) nodes[i].Node.AddBootstrapEndpoint("127.0.0.1", nodes[j].Node.ActualPort);
            await WaitUntil(() => nodes.All(n => n.Node.GetReachablePeers().Count >= 3), 12000, "TLD test nodes did not connect.");

            var siteDir = Path.Combine(root, "site");
            Directory.CreateDirectory(siteDir);
            File.WriteAllText(Path.Combine(siteDir, "index.html"), "<!doctype html><html><body><h1>Hello from .xyz site</h1></body></html>");

            var host = nodes[0];
            var hosting = new SiteHostingService(Path.Combine(host.Dir, "hosting.dat"), host.Identity, host.Registry, host.Node);
            var check = await hosting.CheckDomainAsync("studio", ".xyz");
            Assert(check.Available, "Fresh .xyz domain should be available: " + check.Message);
            var claim = await hosting.ClaimDomainAsync("studio", ".xyz");
            Assert(claim.Success && claim.Site is not null && claim.Site.Domain == "studio.xyz", "TLD claim failed: " + claim.Message);
            var site = claim.Site!;
            var port = GetFreePort();
            Assert(hosting.UpdateSite(site.Id, siteDir, "", port).Success, "UpdateSite failed for .xyz site.");
            var start = await hosting.StartSiteAsync(site.Id);
            Assert(start.Success, "StartSite failed for .xyz site: " + start.Message);
            await WaitUntil(() => hosting.GetStatus(site.Id).RelaysConnected > 0, 8000, "Host did not connect to any relay.");

            // Another TLD with the same label stays free.
            var visitorA = new SiteHostingService(Path.Combine(nodes[2].Dir, "hosting.dat"), nodes[2].Identity, nodes[2].Registry, nodes[2].Node);
            var otherTld = await visitorA.CheckDomainAsync("studio", ".com");
            Assert(otherTld.Available, "studio.com should stay free when studio.xyz is claimed: " + otherTld.Message);

            // Remote fetch from a visitor with no local record.
            SiteHttpResponse? fetched = null;
            await WaitUntil(() =>
            {
                fetched = nodes[2].Node.FetchSiteAsync("studio.xyz", new SiteHttpRequest { Path = "/" }, CancellationToken.None).GetAwaiter().GetResult();
                return fetched.Status == 200;
            }, 12000, "Remote .xyz fetch did not succeed: " + fetched?.Status + " " + fetched?.Error);
            Assert(Encoding.UTF8.GetString(Convert.FromBase64String(fetched!.BodyBase64)).Contains("Hello from .xyz site"), "Remote .xyz fetch returned the wrong body.");
            var taken = await visitorA.CheckDomainAsync("studio", ".xyz");
            Assert(!taken.Available && !taken.OwnedByYou, "Remote check should say .xyz domain is taken: " + taken.Message);

            // Proxy on a fresh visitor with no local registry record: it must find the signed
            // Sure record through the network, then route the http request to the host.
            var visitorB = new SiteHostingService(Path.Combine(nodes[3].Dir, "hosting.dat"), nodes[3].Identity, nodes[3].Registry, nodes[3].Node);
            var proxy = new LocalProxyServer(nodes[3].Node, visitorB);
            try
            {
                using var handler = new SocketsHttpHandler
                {
                    Proxy = new WebProxy($"http://127.0.0.1:{proxy.Port}") { BypassProxyOnLocal = false },
                    UseProxy = true,
                    AllowAutoRedirect = false,
                    UseCookies = false,
                };
                using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
                HttpStatusCode status = 0;
                string body = "";
                await WaitUntil(() =>
                {
                    try
                    {
                        using var response = client.GetAsync("http://studio.xyz/").GetAwaiter().GetResult();
                        status = response.StatusCode;
                        body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                        return status == HttpStatusCode.OK && body.Contains("Hello from .xyz site");
                    }
                    catch
                    {
                        return false;
                    }
                }, 25000, "Proxy did not resolve the .xyz Sure site: " + (int)status + " " + body[..Math.Min(160, body.Length)]);
            }
            finally
            {
                await proxy.DisposeAsync();
                await visitorA.DisposeAsync();
                await visitorB.DisposeAsync();
            }
            await hosting.StopSiteAsync(site.Id);
            await hosting.DisposeAsync();
        }
        finally
        {
            foreach (var node in nodes) await node.DisposeAsync();
        }
    }

    private static async Task TestCommandHosting()
    {
        if (!File.Exists(@"C:\Program Files\nodejs\node.exe"))
        {
            Console.WriteLine("      (skipped: Node.js not found at the default path)");
            return;
        }

        var root = TempDir("command");
        var nodes = new List<NodeBundle>();
        try
        {
            nodes.Add(await CreateNode(root, "host"));
            nodes.Add(await CreateNode(root, "gateway"));
            nodes.Add(await CreateNode(root, "visitor"));
            for (var i = 0; i < nodes.Count; i++)
                for (var j = 0; j < nodes.Count; j++)
                    if (i != j) nodes[i].Node.AddBootstrapEndpoint("127.0.0.1", nodes[j].Node.ActualPort);
            await WaitUntil(() => nodes.All(n => n.Node.GetReachablePeers().Count == 2), 10000, "Command test nodes did not connect.");

            var siteDir = Path.Combine(root, "app");
            Directory.CreateDirectory(siteDir);
            File.WriteAllText(Path.Combine(siteDir, "server.js"), """
                const http = require('http');
                const port = Number(process.env.PORT || 8080);
                http.createServer((req, res) => {
                  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
                  res.end('<h1>Command site says ' + (req.url === '/api' ? 'api-ok' : 'hello') + '</h1>');
                }).listen(port, '127.0.0.1');
                """);

            var host = nodes[0];
            var hosting = new SiteHostingService(Path.Combine(host.Dir, "hosting.dat"), host.Identity, host.Registry, host.Node);
            var claim = await hosting.ClaimDomainAsync("nodeapp");
            Assert(claim.Success, "Claim failed: " + claim.Message);
            var port = GetFreePort();
            var cmd = "\"C:\\Program Files\\nodejs\\node.exe\" server.js";
            var update = hosting.UpdateSite(claim.Site!.Id, siteDir, cmd, port);
            Assert(update.Success, "Update failed: " + update.Message);
            var start = await hosting.StartSiteAsync(claim.Site.Id);
            Assert(start.Success, "Command site did not start: " + start.Message);
            await WaitUntil(() => hosting.GetStatus(claim.Site.Id).RelaysConnected > 0, 8000, "Command site has no gateway.");

            SiteHttpResponse? resp = null;
            await WaitUntil(() =>
            {
                resp = nodes[2].Node.FetchSiteAsync("nodeapp.sure", new SiteHttpRequest { Path = "/api" }, CancellationToken.None).GetAwaiter().GetResult();
                return resp.Status == 200;
            }, 10000, "Command site did not respond through Sure DNS.");
            Assert(Encoding.UTF8.GetString(Convert.FromBase64String(resp!.BodyBase64)).Contains("api-ok"), "Command site returned the wrong body.");

            var stop = await hosting.StopSiteAsync(claim.Site.Id);
            Assert(stop.Success, "Stop failed.");
            await Task.Delay(500);
            var portClosed = false;
            try
            {
                using var probe = new TcpClient();
                using var tcs = new CancellationTokenSource(700);
                await probe.ConnectAsync("127.0.0.1", port, tcs.Token);
            }
            catch
            {
                portClosed = true;
            }
            Assert(portClosed, "The user command process was not stopped with hosting.");
            await hosting.DisposeAsync();
        }
        finally
        {
            foreach (var n in nodes) await n.DisposeAsync();
        }
    }

    private static Task TestUpdateVersions()
    {
        Assert(UpdateService.IsNewer("v1.0.1", "1.0.0"), "1.0.1 should be newer than 1.0.0.");
        Assert(UpdateService.IsNewer("v1.2.0", "1.10.0") == false, "1.2.0 is not newer than 1.10.0.");
        Assert(UpdateService.IsNewer("2.0.0", "1.9.9"), "2.0.0 should be newer.");
        Assert(!UpdateService.IsNewer("1.0.0", "1.0.0"), "Same version is not newer.");
        Assert(UpdateService.ParseVersion("v1.4.2-beta.1") == new Version(1, 4, 2), "Prerelease tag parsing failed.");
        return Task.CompletedTask;
    }

    private static Task TestDownloadHistory()
    {
        var dir = TempDir("downloads");
        var path = Path.Combine(dir, "downloads.dat");
        var service = new DownloadHistoryService(path);
        service.Add(new DownloadRecord { FileName = "private-report.pdf", FilePath = @"C:\Users\someone\Downloads\private-report.pdf", State = "Completed", TotalBytes = 10, ReceivedBytes = 10 });
        var raw = Encoding.UTF8.GetString(File.ReadAllBytes(path));
        Assert(!raw.Contains("private-report"), "Download file name is stored in plaintext.");
        var loaded = new DownloadHistoryService(path);
        Assert(loaded.Items.Count == 1 && loaded.Items[0].FileName == "private-report.pdf", "Download history did not reload.");
        return Task.CompletedTask;
    }
}
