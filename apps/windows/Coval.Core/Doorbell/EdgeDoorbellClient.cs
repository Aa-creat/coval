using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

public sealed record EdgeTicketIssueRequest(
    [property: JsonPropertyName("fcmToken")] string FcmToken,
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("callerAuthPubHash")] string CallerAuthPubHash,
    [property: JsonPropertyName("ttlSec")] int? TtlSec = null);

public sealed record EdgeTicketIssueResponse(
    [property: JsonPropertyName("wakeTicket")] string WakeTicket,
    [property: JsonPropertyName("expMs")] long ExpMs);

public sealed record EdgeWakeRequest(
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("wakeTicket")] string WakeTicket,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("callerProofHex")] string CallerProofHex,
    [property: JsonPropertyName("e2eeDoorbellB64")] string E2eeDoorbellB64);

public sealed record EdgeWakeResult(int StatusCode, bool Accepted, int? RetryAfterSec);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeTicketIssueRequest))]
[JsonSerializable(typeof(EdgeTicketIssueResponse))]
[JsonSerializable(typeof(EdgeWakeRequest))]
internal sealed partial class EdgeJsonContext : JsonSerializerContext;

/// <summary>
/// Optional self-hosted Cloudflare Edge doorbell client (zero-reflection, PublishTrimmed safe).
/// </summary>
public sealed class EdgeDoorbellClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly X509Certificate2? _ownedCert;

    public EdgeDoorbellClient(HttpClient? httpClient = null, bool ownsHttp = false, X509Certificate2? ownedCert = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _ownsHttp = httpClient is null || ownsHttp;
        _ownedCert = ownedCert;
    }

    public static EdgeDoorbellClient CreateWithOptionalPfx(string? pfxPath, string password = "")
    {
        var handler = new HttpClientHandler();
        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(pfxPath) && File.Exists(pfxPath))
        {
            cert = X509CertificateLoader.LoadPkcs12FromFile(
                pfxPath,
                password,
                X509KeyStorageFlags.UserKeySet);
            handler.ClientCertificates.Add(cert);
        }
        var http = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(8) };
        return new EdgeDoorbellClient(http, ownsHttp: true, ownedCert: cert);
    }

    public static HttpClient CreateHttpClientWithOptionalPfx(string? pfxPath, string password = "")
    {
        var handler = new HttpClientHandler();
        if (!string.IsNullOrWhiteSpace(pfxPath) && File.Exists(pfxPath))
        {
            X509Certificate2 cert = X509CertificateLoader.LoadPkcs12FromFile(
                pfxPath,
                password,
                X509KeyStorageFlags.UserKeySet);
            handler.ClientCertificates.Add(cert);
        }
        return new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(8) };
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
        _ownedCert?.Dispose();
    }

    public static string ComputeCallerProofHex(
        string callerAuthPubHashHex,
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex)
    {
        byte[] key = Convert.FromHexString(callerAuthPubHashHex);
        byte[] msg = Encoding.UTF8.GetBytes($"coval-wake-v5|{targetDeviceIdHex.ToLowerInvariant()}|{timestampMs}|{nonceHex.ToLowerInvariant()}");
        byte[] mac = HMACSHA256.HashData(key, msg);
        return Convert.ToHexStringLower(mac);
    }

    public async Task<bool> CheckHealthAsync(Uri baseUri, string? bearerToken = null, CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        Uri target = new(EnsureTrailingSlash(baseUri), "health");
        using var req = new HttpRequestMessage(HttpMethod.Get, target);
        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken.Trim());
        }
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        return res.IsSuccessStatusCode;
    }

    public async Task<EdgeTicketIssueResponse?> IssueWakeTicketAsync(
        Uri baseUri,
        string issueBearerToken,
        EdgeTicketIssueRequest request,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        if (string.IsNullOrWhiteSpace(issueBearerToken))
        {
            throw new ArgumentException("Issue bearer token is required.", nameof(issueBearerToken));
        }

        Uri target = new(EnsureTrailingSlash(baseUri), "v1/ticket/issue");
        string json = JsonSerializer.Serialize(request, EdgeJsonContext.Default.EdgeTicketIssueRequest);
        using var msg = new HttpRequestMessage(HttpMethod.Post, target)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", issueBearerToken.Trim());

        using HttpResponseMessage res = await _http.SendAsync(msg, cancellationToken).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            return null;
        }
        string body = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize(body, EdgeJsonContext.Default.EdgeTicketIssueResponse);
    }

    public async Task<EdgeWakeResult> SendWakeAsync(
        Uri baseUri,
        string targetDeviceIdHex,
        string callerAuthPubHashHex,
        string wakeTicket,
        ReadOnlyMemory<byte> pairKey32,
        string wakeMessage,
        string? bearerToken = null,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[] nonceBytes = RandomNumberGenerator.GetBytes(16);
        string nonceHex = Convert.ToHexStringLower(nonceBytes);
        string proofHex = ComputeCallerProofHex(callerAuthPubHashHex, targetDeviceIdHex, nowMs, nonceHex);
        byte[] aad = Encoding.UTF8.GetBytes(targetDeviceIdHex.ToLowerInvariant());
        byte[] cipher = DoorbellCrypto.EncryptDoorbell(pairKey32.Span, Encoding.UTF8.GetBytes(wakeMessage), aad);

        var payload = new EdgeWakeRequest(
            targetDeviceIdHex.ToLowerInvariant(),
            wakeTicket,
            nowMs,
            nonceHex,
            proofHex,
            Convert.ToBase64String(cipher));

        Uri target = new(EnsureTrailingSlash(baseUri), "v1/wake");
        string json = JsonSerializer.Serialize(payload, EdgeJsonContext.Default.EdgeWakeRequest);
        using var req = new HttpRequestMessage(HttpMethod.Post, target)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken.Trim());
        }
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        int? retryAfter = res.Headers.RetryAfter?.Delta is TimeSpan ts ? (int)Math.Ceiling(ts.TotalSeconds) : null;
        return new EdgeWakeResult((int)res.StatusCode, res.IsSuccessStatusCode, retryAfter);
    }

    private static void EnsureHttps(Uri uri)
    {
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Edge endpoint must use HTTPS.", nameof(uri));
        }
    }

    private static Uri EnsureTrailingSlash(Uri uri) =>
        uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
}
