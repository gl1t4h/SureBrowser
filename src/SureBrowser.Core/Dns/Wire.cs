using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SureBrowser.Core.Security;

namespace SureBrowser.Core.Dns;

/// <summary>Length-prefixed JSON frames over TLS.</summary>
public static class Wire
{
    public const int MaxFrameBytes = 32 * 1024 * 1024;

    public static async Task WriteAsync(Stream stream, object message, SemaphoreSlim? gate, CancellationToken ct = default)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonDefaults.Wire);
        if (payload.Length > MaxFrameBytes) throw new InvalidOperationException("Frame is too large.");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
        if (gate is not null) await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(header, ct).ConfigureAwait(false);
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            gate?.Release();
        }
    }

    public static async Task<JsonElement> ReadAsync(Stream stream, CancellationToken ct = default)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length <= 0 || length > MaxFrameBytes) throw new InvalidDataException("Invalid frame length.");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(payload);
        return doc.RootElement.Clone();
    }

    public static string? Str(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    public static int Int(JsonElement obj, string name, int fallback = 0) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var v) ? v : fallback;

    public static bool Bool(JsonElement obj, string name, bool fallback = false) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var p) && (p.ValueKind == JsonValueKind.True || p.ValueKind == JsonValueKind.False) ? p.GetBoolean() : fallback;
}

/// <summary>An encrypted TCP stream with a single-writer gate.</summary>
public sealed class TlsConnection : IDisposable
{
    public TcpClient Tcp { get; }
    public SslStream Ssl { get; }
    public string RemoteNodeId { get; }
    public SemaphoreSlim WriteLock { get; } = new(1, 1);

    public TlsConnection(TcpClient tcp, SslStream ssl, string remoteNodeId)
    {
        Tcp = tcp;
        Ssl = ssl;
        RemoteNodeId = remoteNodeId;
    }

    public Task WriteAsync(object message, CancellationToken ct = default) => Wire.WriteAsync(Ssl, message, WriteLock, ct);
    public Task<JsonElement> ReadAsync(CancellationToken ct = default) => Wire.ReadAsync(Ssl, ct);

    public void Dispose()
    {
        try { Ssl.Dispose(); } catch { }
        try { Tcp.Dispose(); } catch { }
    }
}

public static class TlsHelper
{
    private static readonly List<SslApplicationProtocol> Alpn = new() { SslApplicationProtocol.Http11 };

    public static async Task<TlsConnection> ConnectAsync(
        string host, int port, string? expectedNodeId, X509Certificate2 clientCertificate, CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            await tcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            string? seenId = null;
            var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: true, (_, certificate, _, _) =>
            {
                if (certificate is null) return false;
                seenId = NodeIdentity.ComputeNodeId(certificate);
                return expectedNodeId is null || string.Equals(seenId, expectedNodeId, StringComparison.Ordinal);
            });
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "sure-node",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = Alpn,
                ClientCertificates = new X509CertificateCollection { clientCertificate },
            };
            await ssl.AuthenticateAsClientAsync(options, timeout.Token).ConfigureAwait(false);
            if (seenId is null || (expectedNodeId is not null && !string.Equals(seenId, expectedNodeId, StringComparison.Ordinal)))
            {
                ssl.Dispose();
                throw new AuthenticationException("Node identity mismatch.");
            }
            return new TlsConnection(tcp, ssl, seenId);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    public static async Task<TlsConnection> AcceptAsync(TcpClient tcp, X509Certificate2 serverCertificate, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        tcp.NoDelay = true;
        var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: true, (_, _, _, _) => true);
        try
        {
            var options = new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCertificate,
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = Alpn,
            };
            await ssl.AuthenticateAsServerAsync(options, timeout.Token).ConfigureAwait(false);
            if (ssl.RemoteCertificate is null) throw new AuthenticationException("Client certificate missing.");
            var remoteId = NodeIdentity.ComputeNodeId(ssl.RemoteCertificate);
            return new TlsConnection(tcp, ssl, remoteId);
        }
        catch
        {
            ssl.Dispose();
            tcp.Dispose();
            throw;
        }
    }
}

public sealed class PeerEndpoint
{
    public string NodeId { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string EncryptionPublicKey { get; set; } = "";
}

public sealed class HopLayer
{
    public string? NextNodeId { get; set; }
    public string? NextHost { get; set; }
    public int NextPort { get; set; }
    public string? NextEncPubKey { get; set; }
    public string? Inner { get; set; }
    public string? Final { get; set; }
}

public sealed class OnionFinalRequest
{
    public string Op { get; set; } = "";
    public string ReplyPub { get; set; } = "";
    public string? Domain { get; set; }
    public string? UsernameHash { get; set; }
    public string? TunnelId { get; set; }
    public string? Blob { get; set; }
}

public sealed class OnionResult
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public List<DomainRecord>? Chain { get; set; }
    public string? Blob { get; set; }
    public Platform.AccountRecord? Account { get; set; }
    public List<Platform.AccountRecord>? Accounts { get; set; }
    public List<Platform.ModerationRecord>? Moderations { get; set; }
    public List<ChainBundle>? Chains { get; set; }
}

public sealed class ChainBundle
{
    public string Domain { get; set; } = "";
    public List<DomainRecord> Records { get; set; } = new();
}

public sealed class NetworkStats
{
    public bool Running { get; set; }
    public int PeerCount { get; set; }
    public int ReachablePeerCount { get; set; }
    public long DnsAnswersServed { get; set; }
    public long RelayedRequests { get; set; }
    public long SiteRequestsForwarded { get; set; }
    public long LocalQueries { get; set; }
    public long BytesRelayed { get; set; }
    public int ListenPort { get; set; }
    public bool PortMapped { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; }
}
