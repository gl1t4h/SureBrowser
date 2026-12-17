using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SureBrowser.Core.Dns;
using SureBrowser.Core.Platform;
using SureBrowser.Core.Security;

var port = 43900;
var noBrowser = false;
var dataDir = Environment.GetEnvironmentVariable("SUREBROWSER_ADMIN_DATA")
              ?? Path.Combine(Environment.CurrentDirectory, "data");
var keyPath = Environment.GetEnvironmentVariable("SUREBROWSER_ADMIN_KEY")
              ?? Path.Combine(Environment.CurrentDirectory, "admin-keys.dat");
var bootstraps = new List<PeerEndpoint>();
var envBootstrap = Environment.GetEnvironmentVariable("SUREBROWSER_ADMIN_BOOTSTRAP") ?? "";
foreach (var part in envBootstrap.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
    AddBootstrapPart(part, bootstraps);

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--port" when i + 1 < args.Length && int.TryParse(args[i + 1], out var parsedPort):
            port = parsedPort;
            i++;
            break;
        case "--data-dir" when i + 1 < args.Length:
            dataDir = args[++i];
            break;
        case "--keys" when i + 1 < args.Length:
            keyPath = args[++i];
            break;
        case "--bootstrap" when i + 1 < args.Length:
            AddBootstrapPart(args[++i], bootstraps);
            break;
        case "--no-browser":
            noBrowser = true;
            break;
    }
}

if (port < 1 || port > 65535)
{
    Console.Error.WriteLine("Invalid --port.");
    return 1;
}

AdminKeyBundle keyBundle;
try
{
    keyBundle = AdminKeys.LoadBundle(keyPath);
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    Console.Error.WriteLine("Keep admin-keys.dat in the Admin folder (created for this Windows user).");
    return 1;
}

Directory.CreateDirectory(dataDir);
var platform = new PlatformRegistry(Path.Combine(dataDir, "platform.dat"));
var registry = new RegistryService(Path.Combine(dataDir, "registry.dat"));
using var nodeIdentity = NodeIdentity.LoadOrCreate(Path.Combine(dataDir, "node-identity.dat"));
await using var node = new SureNode(new SureNodeOptions
{
    Identity = nodeIdentity,
    Registry = registry,
    Platform = platform,
    ListenPort = 43811,
    MaxOutboundPeers = 12,
    EnableDiscovery = true,
    EnableUpnp = true,
    EnableLanDiscovery = true,
    BootstrapPeers = bootstraps,
});
node.VolunteerEnabled = true;
await node.StartAsync();

using var signingKey = AdminKeys.LoadSigningKey(keyBundle);
using var encryptionKey = AdminKeys.LoadEncryptionKey(keyBundle);

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
var app = builder.Build();

var webDir = Path.Combine(AppContext.BaseDirectory, "web");
string WebFile(string name) => File.ReadAllText(Path.Combine(webDir, name));
var jsonOptions = new JsonSerializerOptions(JsonDefaults.Wire) { WriteIndented = false };

app.MapGet("/", () => Results.Content(WebFile("index.html"), "text/html; charset=utf-8"));
app.MapGet("/style.css", () => Results.Content(WebFile("style.css"), "text/css; charset=utf-8"));
app.MapGet("/app.js", () => Results.Content(WebFile("app.js"), "application/javascript; charset=utf-8"));

app.MapGet("/api/state", async () =>
{
    await RefreshFromRelaysAsync(node);
    var nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var accounts = platform.GetAccounts();
    var accountByOwner = new Dictionary<string, AccountRecord>(StringComparer.Ordinal);
    var secretsById = new Dictionary<string, AccountSecrets?>(StringComparer.Ordinal);
    foreach (var account in accounts)
    {
        accountByOwner.TryAdd(account.OwnerPublicKey, account);
        secretsById[account.AccountId] = AccountCrypto.DecryptSecrets(account, encryptionKey);
    }

    var userItems = new List<object>();
    foreach (var account in accounts)
    {
        var latest = platform.GetLatestUserAction(account.AccountId);
        var banned = platform.IsAccountBanned(account.AccountId, DateTime.UtcNow, out var banReason);
        var status = "active";
        long? untilUtc = null;
        if (banned && latest?.Type == ModerationTypes.UserBan) status = "permanently banned";
        else if (banned && latest?.Type == ModerationTypes.UserTempBan)
        {
            status = "temporarily banned";
            untilUtc = latest.UntilUtc;
        }
        var secrets = secretsById.GetValueOrDefault(account.AccountId);
        userItems.Add(new
        {
            accountId = account.AccountId,
            username = secrets?.Username ?? "(cannot decrypt)",
            password = secrets?.Password ?? "(cannot decrypt)",
            createdAtUtc = account.CreatedAtUtc,
            status,
            banned,
            permanent = banned && latest?.Type == ModerationTypes.UserBan,
            temporary = banned && latest?.Type == ModerationTypes.UserTempBan,
            banReason,
            banUntilUtc = untilUtc,
            lastActionType = latest?.Type ?? "",
        });
    }

    var chainGroups = node.Registry.GetAllChains()
        .Where(c => c.Count > 0)
        .GroupBy(c => c[0].Domain, StringComparer.OrdinalIgnoreCase)
        .Select(g => g.First())
        .ToList();
    var domainItems = new List<object>();
    foreach (var chain in chainGroups.OrderBy(c => c[0].Domain, StringComparer.Ordinal))
    {
        var domain = chain[0].Domain;
        var latest = chain[^1];
        var status = platform.GetDomainStatus(domain, chain);
        var rootOwner = chain[0].OwnerPublicKey;
        accountByOwner.TryGetValue(rootOwner, out var ownerAccount);
        if (ownerAccount is null)
            accountByOwner.TryGetValue(latest.OwnerPublicKey, out ownerAccount);
        var revoke = platform.GetLatestDomainRevoke(domain);
        var banned = platform.IsDomainBanned(domain);
        var revoked = platform.IsClaimRevoked(domain, chain);
        var ownerName = ownerAccount is not null && secretsById.TryGetValue(ownerAccount.AccountId, out var ownerSecrets)
            ? ownerSecrets?.Username ?? "(cannot decrypt)"
            : "(unknown)";
        domainItems.Add(new
        {
            domain,
            status,
            banned,
            revoked,
            ownerUsername = ownerName,
            ownerAccountId = ownerAccount?.AccountId ?? "",
            siteGatewayCount = latest.Site?.Gateways.Count ?? 0,
            claimedAtUtc = chain[0].UpdatedAt,
            updatedAtUtc = latest.UpdatedAt,
            revokedAtUtc = revoked ? revoke?.CreatedAtUtc : null,
        });
    }

    var stats = node.GetStats();
    var mode = stats.ReachablePeerCount > 0
        ? $"Connected to {stats.ReachablePeerCount} volunteer relay{(stats.ReachablePeerCount == 1 ? "" : "s")}"
        : "No other relays found — this Admin node is acting as a relay";
    var moderationItems = platform.GetModerations()
        .OrderByDescending(m => m.CreatedAtUtc)
        .ThenByDescending(m => m.ActionId, StringComparer.Ordinal)
        .Take(40)
        .Select(m => new
        {
            m.ActionId,
            m.Type,
            m.Target,
            Username = secretsById.TryGetValue(m.Target, out var modSecrets) ? modSecrets?.Username ?? m.Username : m.Username,
            m.UntilUtc,
            m.CreatedAtUtc,
        })
        .ToList();

    return Results.Json(new
    {
        nowUtc = nowSec,
        mode,
        running = stats.Running,
        listenPort = stats.ListenPort,
        peers = stats.ReachablePeerCount,
        accounts = userItems,
        domains = domainItems,
        moderation = moderationItems,
    }, jsonOptions);
});

app.MapPost("/api/users/ban", async (HttpRequest request) =>
{
    var body = await ReadJsonAsync<BanRequest>(request);
    if (body is null || string.IsNullOrWhiteSpace(body.AccountId))
        return Results.Json(new { error = "accountId is required." }, statusCode: 400);
    await RefreshFromRelaysAsync(node);
    var account = platform.GetAccountById(body.AccountId);
    if (account is null)
        return Results.Json(new { error = "Account not found." }, statusCode: 404);

    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var latest = platform.GetLatestUserAction(account.AccountId);
    var createdAt = Math.Max(now, (latest?.CreatedAtUtc ?? 0) + 1);
    ModerationRecord record;
    if (string.Equals(body.Mode, "temporary", StringComparison.OrdinalIgnoreCase))
    {
        long seconds;
        if (body.DurationSeconds is > 0) seconds = Math.Min(body.DurationSeconds.Value, 5L * 365 * 24 * 3600);
        else if (body.Hours is > 0) seconds = (long)Math.Ceiling(body.Hours.Value * 3600.0);
        else return Results.Json(new { error = "A temporary ban needs hours or durationSeconds." }, statusCode: 400);
        record = CreateSignedModeration(signingKey, ModerationTypes.UserTempBan, account.AccountId, "", now + seconds, createdAt);
    }
    else
    {
        record = CreateSignedModeration(signingKey, ModerationTypes.UserBan, account.AccountId, "", 0, createdAt);
    }
    node.BroadcastModeration(record);
    return Results.Json(new { ok = true, record }, jsonOptions);
});

app.MapPost("/api/users/unban", async (HttpRequest request) =>
{
    var body = await ReadJsonAsync<UnbanRequest>(request);
    if (body is null || string.IsNullOrWhiteSpace(body.AccountId))
        return Results.Json(new { error = "accountId is required." }, statusCode: 400);
    await RefreshFromRelaysAsync(node);
    var account = platform.GetAccountById(body.AccountId);
    if (account is null)
        return Results.Json(new { error = "Account not found." }, statusCode: 404);
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var latest = platform.GetLatestUserAction(account.AccountId);
    var createdAt = Math.Max(now, (latest?.CreatedAtUtc ?? 0) + 1);
    var record = CreateSignedModeration(signingKey, ModerationTypes.UserUnban, account.AccountId, "", 0, createdAt);
    node.BroadcastModeration(record);
    return Results.Json(new { ok = true, record }, jsonOptions);
});

app.MapPost("/api/domains/ban", async (HttpRequest request) =>
{
    var body = await ReadJsonAsync<DomainRequest>(request);
    if (body is null || !Domains.TryNormalizeDomain(body.Domain ?? "", out var domain))
        return Results.Json(new { error = "Enter a valid Sure domain." }, statusCode: 400);
    await RefreshFromRelaysAsync(node);
    if (platform.IsDomainBanned(domain))
        return Results.Json(new { error = "That domain is already banned." }, statusCode: 400);
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var record = CreateSignedModeration(signingKey, ModerationTypes.DomainBan, domain, "", 0, now);
    node.BroadcastModeration(record);
    return Results.Json(new { ok = true, record }, jsonOptions);
});

app.MapPost("/api/domains/revoke", async (HttpRequest request) =>
{
    var body = await ReadJsonAsync<DomainRequest>(request);
    if (body is null || !Domains.TryNormalizeDomain(body.Domain ?? "", out var domain))
        return Results.Json(new { error = "Enter a valid Sure domain." }, statusCode: 400);
    await RefreshFromRelaysAsync(node);
    if (platform.IsDomainBanned(domain))
        return Results.Json(new { error = "That domain is banned forever." }, statusCode: 400);
    var chain = node.Registry.GetChain(domain);
    if (chain.Count == 0 || platform.IsClaimRevoked(domain, chain))
        return Results.Json(new { error = "That domain is not currently claimed." }, statusCode: 400);
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var previous = platform.GetLatestDomainRevoke(domain);
    var createdAt = Math.Max(now, (previous?.CreatedAtUtc ?? 0) + 1);
    var record = CreateSignedModeration(signingKey, ModerationTypes.DomainRevoke, domain, "", 0, createdAt);
    node.BroadcastModeration(record);
    return Results.Json(new { ok = true, record }, jsonOptions);
});

app.Lifetime.ApplicationStarted.Register(() =>
{
    var url = $"http://127.0.0.1:{port}/";
    Console.WriteLine($"Sure Admin is running at {url}");
    Console.WriteLine(node.GetStats().ReachablePeerCount > 0
        ? $"Connected relays: {node.GetStats().ReachablePeerCount}"
        : "No other relays found yet — starting this node as a relay.");
    if (noBrowser) return;
    try
    {
        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }
    catch
    {
    }
});

await app.RunAsync();
return 0;

static async Task<T?> ReadJsonAsync<T>(HttpRequest request)
{
    try
    {
        return await request.ReadFromJsonAsync<T>();
    }
    catch
    {
        return default;
    }
}

static void AddBootstrapPart(string part, List<PeerEndpoint> list)
{
    var idx = part.LastIndexOf(':');
    if (idx <= 0 || idx == part.Length - 1) return;
    if (!int.TryParse(part[(idx + 1)..], out var p) || p <= 0 || p > 65535) return;
    list.Add(new PeerEndpoint { Host = part[..idx], Port = p, NodeId = "" });
}

static ModerationRecord CreateSignedModeration(ECDsa signingKey, string type, string target, string username, long untilUtc, long createdAtUtc)
{
    var record = new ModerationRecord
    {
        ActionId = Ecies.RandomHex(12),
        Type = type,
        Target = target,
        Username = username,
        UntilUtc = untilUtc,
        CreatedAtUtc = createdAtUtc,
    };
    record.Signature = AdminKeys.Sign(signingKey, Encoding.UTF8.GetBytes(record.SigningString()));
    return record;
}

static async Task RefreshFromRelaysAsync(SureNode node)
{
    if (!node.IsRunning || node.GetReachablePeers().Count == 0) return;
    try
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2.5));
        await Task.WhenAll(
            node.QueryAllAccountsAsync(2, cts.Token),
            node.QueryModerationsAsync(2, cts.Token),
            node.QueryAllChainsAsync(2, cts.Token));
    }
    catch
    {
        // Local state still answers the request when a relay is slow.
    }
}

sealed class BanRequest
{
    public string AccountId { get; set; } = "";
    public string Mode { get; set; } = "permanent";
    public double? Hours { get; set; }
    public long? DurationSeconds { get; set; }
}

sealed class UnbanRequest
{
    public string AccountId { get; set; } = "";
}

sealed class DomainRequest
{
    public string? Domain { get; set; }
}
