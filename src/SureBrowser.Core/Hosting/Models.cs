using System.Text;
using System.Text.Json;

namespace SureBrowser.Core.Hosting;

public sealed class SiteHttpRequest
{
    public string Method { get; set; } = "GET";
    public string Path { get; set; } = "/";
    public Dictionary<string, string> Headers { get; set; } = new();
    public string BodyBase64 { get; set; } = "";
}

public sealed class SiteHttpResponse
{
    public int Status { get; set; } = 200;
    public Dictionary<string, string> Headers { get; set; } = new();
    public string BodyBase64 { get; set; } = "";
    public string? Error { get; set; }

    public static SiteHttpResponse FromText(int status, string text, string contentType = "text/html; charset=utf-8")
    {
        var resp = new SiteHttpResponse { Status = status, BodyBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(text)) };
        resp.Headers["Content-Type"] = contentType;
        return resp;
    }

    public static SiteHttpResponse FromError(string message, int status = 502) =>
        new() { Status = status, Error = message };
}

/// <summary>Saved configuration for a claimed domain. Only the creator can change it.</summary>
public sealed class HostedSite
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Domain { get; set; } = "";
    public string Folder { get; set; } = "";
    public string Command { get; set; } = "";
    public int Port { get; set; } = 8080;
    public long CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
}

public sealed class HostingStore
{
    public List<HostedSite> Sites { get; set; } = new();
}

public sealed class DomainCheckResult
{
    public bool Available { get; set; }
    public bool OwnedByYou { get; set; }
    public string Message { get; set; } = "";
}

public sealed class ClaimResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public HostedSite? Site { get; set; }
}

public sealed class SiteActionResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
}

public sealed class SiteRuntimeStatus
{
    public bool Active { get; set; }
    public bool Published { get; set; }
    public int LocalPort { get; set; }
    public int RelaysConnected { get; set; }
    public int RelaysPlanned { get; set; }
    public string Message { get; set; } = "Not hosting";
    public string? LastError { get; set; }
    public string LogTail { get; set; } = "";
}
