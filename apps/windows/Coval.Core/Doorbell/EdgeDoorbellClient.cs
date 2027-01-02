using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Coval.Core.Security;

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
    [property: JsonPropertyName("e2eeDoorbellB64")] string E2eeDoorbellB64,
    [property: JsonPropertyName("alg")] string? Alg = null,
    [property: JsonPropertyName("callerPubKeyB64")] string? CallerPubKeyB64 = null);

public sealed record EdgeWakeResponse(
    [property: JsonPropertyName("status")] string? Status = null,
    [property: JsonPropertyName("fcmDispatched")] bool? FcmDispatched = null);

public sealed record EdgeWakeResult(int StatusCode, bool Accepted, int? RetryAfterSec);

public sealed record EdgeTurnCredentialsResponse(
    [property: JsonPropertyName("iceUrls")] string[] IceUrls,
    [property: JsonPropertyName("ttlSec")] int? TtlSec = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeTicketIssueRequest))]
[JsonSerializable(typeof(EdgeTicketIssueResponse))]
[JsonSerializable(typeof(EdgeWakeRequest))]
[JsonSerializable(typeof(EdgeWakeResponse))]
[JsonSerializable(typeof(EdgeTurnCredentialsResponse))]
internal sealed partial class EdgeJsonContext : JsonSerializerContext;

/// <summary>
/// Per-request Proof-of-Possession (PoP) signer callback producing the 5 Coval Edge auth headers.
/// </summary>
public delegate EdgeDeviceRequestHeaders EdgeRequestPopSigner(string method, string path, ReadOnlySpan<byte> body);

/// <summary>
/// Optional self-hosted Cloudflare Edge doorbell client (zero-reflection, PublishTrimmed safe).
/// </summary>
public sealed class EdgeDoorbellClient : IDisposable
{
    private const int MaxTurnCacheEntries = 64;
    private sealed record CachedTurnEntry(string[] IceUrls, long ExpiresAtMonoMs);
    private static readonly ConcurrentDictionary<string, CachedTurnEntry> TurnCache = new(StringComparer.Ordinal);
    private static long _nextPopScopeId;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly X509Certificate2? _ownedCert;
    private readonly EdgeRequestPopSigner? _popSigner;
    private readonly string? _popCacheScope;

    public EdgeDoorbellClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        X509Certificate2? ownedCert = null,
        EdgeRequestPopSigner? popSigner = null,
        string? popCacheIdentity = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _ownsHttp = httpClient is null || ownsHttp;
        _ownedCert = ownedCert;
        _popSigner = popSigner;
        _popCacheScope = popSigner is null
            ? null
            : !string.IsNullOrWhiteSpace(popCacheIdentity)
                ? $"pop:{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(popCacheIdentity.Trim())))}"
                : $"pop:inst:{Interlocked.Increment(ref _nextPopScopeId)}";
    }

    public static void ClearTurnCache() => TurnCache.Clear();

    public static int ComputeTurnCacheTtlSec(int? rawTtlSec)
    {
        int ttl = rawTtlSec ?? 3600;
        if (ttl <= 0) return 0;
        int cacheSec = Math.Min(3000, ttl - 600);
        return cacheSec > 0 ? cacheSec : 0;
    }

    internal static bool IsWakeAccepted(int statusCode, string? responseBody)
    {
        if (statusCode is < 200 or > 299) return false;
        if (string.IsNullOrWhiteSpace(responseBody)) return true;
        try
        {
            EdgeWakeResponse? parsed = JsonSerializer.Deserialize(responseBody, EdgeJsonContext.Default.EdgeWakeResponse);
            if (parsed?.FcmDispatched == false) return false;
        }
        catch (JsonException)
        {
        }
        return true;
    }

    /// <summary>
    /// Optional platform hook for decrypting/migrating protected client PFX files
    /// (e.g., Windows CVDP1 DPAPI wrapper) before PKCS12 parsing.
    /// </summary>
    public static Func<string, byte[]>? ClientCertBytesLoader { get; set; }

    public static EdgeDoorbellClient CreateWithOptionalPfx(
        string? pfxPath,
        string password = "",
        EdgeRequestPopSigner? popSigner = null,
        string? popCacheIdentity = null)
    {
        (HttpClient http, X509Certificate2? cert) = CreateHttpClientAndCert(pfxPath, password);
        return new EdgeDoorbellClient(http, ownsHttp: true, ownedCert: cert, popSigner: popSigner, popCacheIdentity: popCacheIdentity);
    }

    public static HttpClient CreateHttpClientWithOptionalPfx(string? pfxPath, string password = "")
    {
        (HttpClient http, _) = CreateHttpClientAndCert(pfxPath, password);
        return http;
    }

    public static string? ResolveClientCertPath(string dataDir)
    {
        string pfx = Path.Combine(dataDir, "edge-client.pfx");
        if (File.Exists(pfx)) return pfx;
        string p12 = Path.Combine(dataDir, "edge-client.p12");
        if (File.Exists(p12)) return p12;
        return null;
    }

    public static X509Certificate2 LoadClientCertificate(string pfxPath, string password = "")
    {
        byte[] pfxBytes = ClientCertBytesLoader is not null
            ? ClientCertBytesLoader(pfxPath)
            : File.ReadAllBytes(pfxPath);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfxBytes, password, X509KeyStorageFlags.UserKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfxBytes);
        }
    }

    private static (HttpClient Http, X509Certificate2? Cert) CreateHttpClientAndCert(string? pfxPath, string password)
    {
        var handler = new HttpClientHandler { ClientCertificateOptions = ClientCertificateOption.Manual };
        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(pfxPath) && File.Exists(pfxPath))
        {
            cert = LoadClientCertificate(pfxPath, password);
            handler.ClientCertificates.Add(cert);
        }
        var http = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(15) };
        return (http, cert);
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
        _ownedCert?.Dispose();
    }

    public static string BuildWakeTranscript(
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex,
        string? alg = null) =>
        EdgeWakeProofCodec.BuildWakeTranscript(targetDeviceIdHex, timestampMs, nonceHex, alg);

    public static string ComputeCallerProofHex(
        string callerAuthPubHashHex,
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex) =>
        EdgeWakeProofCodec.ComputeHmacCallerProofHex(callerAuthPubHashHex, targetDeviceIdHex, timestampMs, nonceHex);

    public static (string Alg, string CallerPubKeyB64, string CallerProofHex) ComputeAsymmetricCallerProofHex(
        IIdentityKeyProvider callerIdentity,
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex) =>
        EdgeWakeProofCodec.ComputeAsymmetricCallerProofHex(callerIdentity, targetDeviceIdHex, timestampMs, nonceHex);

    public async Task<bool> CheckHealthAsync(Uri baseUri, string? bearerToken = null, CancellationToken cancellationToken = default)
    {
        (bool ok, _) = await CheckHealthDetailedAsync(baseUri, bearerToken, cancellationToken).ConfigureAwait(false);
        return ok;
    }

    public async Task<(bool Ok, int StatusCode)> CheckHealthDetailedAsync(Uri baseUri, string? bearerToken = null, CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        Uri target = new(EnsureTrailingSlash(baseUri), "health");
        using var req = new HttpRequestMessage(HttpMethod.Get, target);
        ApplyAuthHeaders(req, "GET", target.AbsolutePath, ReadOnlySpan<byte>.Empty, bearerToken);
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        return (res.IsSuccessStatusCode, (int)res.StatusCode);
    }

    public async Task<string[]> FetchTurnIceUrlsAsync(Uri baseUri, string? bearerToken = null, CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        Uri normalizedBase = EnsureTrailingSlash(baseUri);
        string cacheKey = BuildTurnCacheKey(normalizedBase, bearerToken, _ownedCert, _popCacheScope);
        long nowMonoMs = Environment.TickCount64;
        if (TurnCache.TryGetValue(cacheKey, out CachedTurnEntry? cached))
        {
            if (nowMonoMs < cached.ExpiresAtMonoMs)
            {
                return (string[])cached.IceUrls.Clone();
            }
            TurnCache.TryRemove(cacheKey, out _);
        }

        Uri target = new(normalizedBase, "v1/turn-credentials");
        using var req = new HttpRequestMessage(HttpMethod.Get, target);
        ApplyAuthHeaders(req, "GET", target.AbsolutePath, ReadOnlySpan<byte>.Empty, bearerToken);
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode) return [];
        string body = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        EdgeTurnCredentialsResponse? parsed = JsonSerializer.Deserialize(body, EdgeJsonContext.Default.EdgeTurnCredentialsResponse);
        string[] urls = parsed?.IceUrls ?? [];
        int cacheSec = ComputeTurnCacheTtlSec(parsed?.TtlSec);
        if (urls.Length > 0 && cacheSec > 0)
        {
            long writeNowMs = Environment.TickCount64;
            PruneTurnCache(writeNowMs);
            TurnCache[cacheKey] = new CachedTurnEntry((string[])urls.Clone(), writeNowMs + cacheSec * 1000L);
        }
        return urls;
    }

    private static void PruneTurnCache(long nowMonoMs)
    {
        foreach (KeyValuePair<string, CachedTurnEntry> kv in TurnCache)
        {
            if (nowMonoMs >= kv.Value.ExpiresAtMonoMs)
            {
                TurnCache.TryRemove(kv.Key, out _);
            }
        }
        if (TurnCache.Count < MaxTurnCacheEntries) return;
        foreach (KeyValuePair<string, CachedTurnEntry> kv in TurnCache)
        {
            TurnCache.TryRemove(kv.Key, out _);
            if (TurnCache.Count < MaxTurnCacheEntries) break;
        }
    }

    private static string BuildTurnCacheKey(
        Uri normalizedBase,
        string? bearerToken,
        X509Certificate2? clientCert,
        string? popCacheScope)
    {
        string trimmed = bearerToken?.Trim() ?? string.Empty;
        string tokenId = popCacheScope
            ?? (trimmed.Length == 0
                ? "anon"
                : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(trimmed))));
        string certId = clientCert is null
            ? "nocert"
            : clientCert.GetCertHashString(HashAlgorithmName.SHA256);
        return $"{normalizedBase.AbsoluteUri}|{tokenId}|{certId}";
    }

    private void ApplyAuthHeaders(
        HttpRequestMessage req,
        string method,
        string path,
        ReadOnlySpan<byte> body,
        string? bearerToken)
    {
        if (_popSigner is not null)
        {
            EdgeDeviceRequestHeaders pop = _popSigner(method, path, body);
            req.Headers.TryAddWithoutValidation(EdgeDeviceRequestHeaders.HeaderDeviceId, pop.DeviceId);
            req.Headers.TryAddWithoutValidation(EdgeDeviceRequestHeaders.HeaderKeyAlg, pop.Alg);
            req.Headers.TryAddWithoutValidation(
                EdgeDeviceRequestHeaders.HeaderTimestamp,
                pop.TimestampMs.ToString(System.Globalization.CultureInfo.InvariantCulture));
            req.Headers.TryAddWithoutValidation(EdgeDeviceRequestHeaders.HeaderNonce, pop.NonceHex);
            req.Headers.TryAddWithoutValidation(EdgeDeviceRequestHeaders.HeaderSignature, pop.SignatureB64Url);
            return;
        }
        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken.Trim());
        }
    }

    public async Task<EdgeTicketIssueResponse?> IssueWakeTicketAsync(
        Uri baseUri,
        string? issueBearerToken,
        EdgeTicketIssueRequest request,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        if (_popSigner is null && string.IsNullOrWhiteSpace(issueBearerToken))
        {
            throw new ArgumentException("Issue bearer token is required when no PoP signer is configured.", nameof(issueBearerToken));
        }

        Uri target = new(EnsureTrailingSlash(baseUri), "v1/ticket/issue");
        byte[] bodyBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request, EdgeJsonContext.Default.EdgeTicketIssueRequest));
        using var content = new ByteArrayContent(bodyBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var msg = new HttpRequestMessage(HttpMethod.Post, target) { Content = content };
        ApplyAuthHeaders(msg, "POST", target.AbsolutePath, bodyBytes, issueBearerToken);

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

        return await PostWakeRequestAsync(baseUri, payload, bearerToken, cancellationToken).ConfigureAwait(false);
    }

    public async Task<EdgeWakeResult> SendWakeAsync(
        Uri baseUri,
        string targetDeviceIdHex,
        IIdentityKeyProvider callerIdentity,
        string wakeTicket,
        ReadOnlyMemory<byte> pairKey32,
        string wakeMessage,
        string? bearerToken = null,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        ArgumentNullException.ThrowIfNull(callerIdentity);
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        string nonceHex = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        (string alg, string callerPubKeyB64, string proofHex) = ComputeAsymmetricCallerProofHex(
            callerIdentity, targetDeviceIdHex, nowMs, nonceHex);
        byte[] aad = Encoding.UTF8.GetBytes(targetDeviceIdHex.ToLowerInvariant());
        byte[] cipher = DoorbellCrypto.EncryptDoorbell(pairKey32.Span, Encoding.UTF8.GetBytes(wakeMessage), aad);

        var payload = new EdgeWakeRequest(
            targetDeviceIdHex.ToLowerInvariant(),
            wakeTicket,
            nowMs,
            nonceHex,
            proofHex,
            Convert.ToBase64String(cipher),
            alg,
            callerPubKeyB64);

        return await PostWakeRequestAsync(baseUri, payload, bearerToken, cancellationToken).ConfigureAwait(false);
    }

    private async Task<EdgeWakeResult> PostWakeRequestAsync(
        Uri baseUri,
        EdgeWakeRequest payload,
        string? bearerToken,
        CancellationToken cancellationToken)
    {
        Uri target = new(EnsureTrailingSlash(baseUri), "v1/wake");
        byte[] bodyBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, EdgeJsonContext.Default.EdgeWakeRequest));
        using var content = new ByteArrayContent(bodyBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var req = new HttpRequestMessage(HttpMethod.Post, target) { Content = content };
        ApplyAuthHeaders(req, "POST", target.AbsolutePath, bodyBytes, bearerToken);
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        int statusCode = (int)res.StatusCode;
        string? body = res.IsSuccessStatusCode
            ? await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
            : null;
        int? retryAfter = res.Headers.RetryAfter?.Delta is TimeSpan ts ? (int)Math.Ceiling(ts.TotalSeconds) : null;
        return new EdgeWakeResult(statusCode, IsWakeAccepted(statusCode, body), retryAfter);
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
