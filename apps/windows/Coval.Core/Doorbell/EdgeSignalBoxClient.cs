using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

public sealed record SignalBoxPostRequest(
    [property: JsonPropertyName("role")] string Role,
    [property: JsonPropertyName("blob")] string Blob);

public sealed record SignalBoxGetResponse(
    [property: JsonPropertyName("role")] string Role,
    [property: JsonPropertyName("blob")] string Blob);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(SignalBoxPostRequest))]
[JsonSerializable(typeof(SignalBoxGetResponse))]
internal sealed partial class SignalBoxJsonContext : JsonSerializerContext;

/// <summary>
/// E2EE ephemeral signaling client for Cloudflare RAM-only SignalBoxDO (/v1/signal/{rendezvousId}).
/// Zero-reflection Source Generator serialization; PublishTrimmed safe.
/// </summary>
public sealed class EdgeSignalBoxClient : IDisposable
{
    public const int MaxSignalBlobBytes = 16 * 1024;
    public const int BucketWindowSeconds = 60;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<string, string, byte[], EdgeDeviceRequestHeaders>? _popSigner;

    public EdgeSignalBoxClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        Func<string, string, byte[], EdgeDeviceRequestHeaders>? popSigner = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _ownsHttp = httpClient is null || ownsHttp;
        _popSigner = popSigner;
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }

    public static long ComputeTimeBucket(long unixTimeSeconds) => unixTimeSeconds / BucketWindowSeconds;

    public static string DeriveRendezvousIdForTime(ReadOnlySpan<byte> pairKey32, long unixTimeSeconds) =>
        DoorbellCrypto.DeriveRendezvousId(pairKey32, ComputeTimeBucket(unixTimeSeconds));

    public static string ValidateRendezvousId(string rendezvousId)
    {
        if (string.IsNullOrEmpty(rendezvousId) || rendezvousId.Length != 64)
        {
            throw new ArgumentException("rendezvousId must be 64 hex characters.", nameof(rendezvousId));
        }
        string normalized = rendezvousId.ToLowerInvariant();
        foreach (char c in normalized)
        {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok)
            {
                throw new ArgumentException("rendezvousId must be 64 hex characters.", nameof(rendezvousId));
            }
        }
        return normalized;
    }

    public static string EncryptSignalBlobB64(
        ReadOnlySpan<byte> pairKey32,
        string plaintextJson,
        string rendezvousId,
        string role)
    {
        string normalizedId = ValidateRendezvousId(rendezvousId);
        ValidateRole(role);
        if (pairKey32.Length != 32) throw new ArgumentException("pairKey must be 32 bytes.", nameof(pairKey32));

        byte[] plain = Encoding.UTF8.GetBytes(plaintextJson);
        byte[] output = new byte[DoorbellCrypto.NonceSize + DoorbellCrypto.TagSize + plain.Length];
        Span<byte> nonce = output.AsSpan(0, DoorbellCrypto.NonceSize);
        Span<byte> tag = output.AsSpan(DoorbellCrypto.NonceSize, DoorbellCrypto.TagSize);
        Span<byte> cipher = output.AsSpan(DoorbellCrypto.NonceSize + DoorbellCrypto.TagSize);
        RandomNumberGenerator.Fill(nonce);

        byte[] aad = BuildAad(normalizedId, role);
        using var aes = new AesGcm(pairKey32, DoorbellCrypto.TagSize);
        aes.Encrypt(nonce, plain, cipher, tag, aad);

        string b64 = Convert.ToBase64String(output);
        if (Encoding.UTF8.GetByteCount(b64) > MaxSignalBlobBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintextJson), "Encrypted signal blob exceeds 16 KiB limit.");
        }
        return b64;
    }

    public static string DecryptSignalBlobB64(
        ReadOnlySpan<byte> pairKey32,
        string blobB64,
        string rendezvousId,
        string role)
    {
        string normalizedId = ValidateRendezvousId(rendezvousId);
        ValidateRole(role);
        if (pairKey32.Length != 32) throw new ArgumentException("pairKey must be 32 bytes.", nameof(pairKey32));
        if (Encoding.UTF8.GetByteCount(blobB64) > MaxSignalBlobBytes)
        {
            throw new CryptographicException("Signal blob exceeds 16 KiB limit.");
        }

        byte[] raw = Convert.FromBase64String(blobB64);
        if (raw.Length < DoorbellCrypto.NonceSize + DoorbellCrypto.TagSize)
        {
            throw new CryptographicException("Signal blob truncated.");
        }

        ReadOnlySpan<byte> nonce = raw.AsSpan(0, DoorbellCrypto.NonceSize);
        ReadOnlySpan<byte> tag = raw.AsSpan(DoorbellCrypto.NonceSize, DoorbellCrypto.TagSize);
        ReadOnlySpan<byte> cipher = raw.AsSpan(DoorbellCrypto.NonceSize + DoorbellCrypto.TagSize);
        byte[] plain = new byte[cipher.Length];
        byte[] aad = BuildAad(normalizedId, role);

        using var aes = new AesGcm(pairKey32, DoorbellCrypto.TagSize);
        aes.Decrypt(nonce, cipher, tag, plain, aad);
        return Encoding.UTF8.GetString(plain);
    }

    public async Task<bool> PostSignalAsync(
        Uri baseUri,
        string rendezvousId,
        string role,
        ReadOnlyMemory<byte> pairKey32,
        string plaintextJson,
        string? bearerToken = null,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        string normalizedId = ValidateRendezvousId(rendezvousId);
        ValidateRole(role);
        string blob = EncryptSignalBlobB64(pairKey32.Span, plaintextJson, normalizedId, role);
        string json = JsonSerializer.Serialize(
            new SignalBoxPostRequest(role, blob),
            SignalBoxJsonContext.Default.SignalBoxPostRequest);

        Uri target = new(EnsureTrailingSlash(baseUri), $"v1/signal/{normalizedId}");
        byte[] bodyBytes = Encoding.UTF8.GetBytes(json);
        using var content = new ByteArrayContent(bodyBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var req = new HttpRequestMessage(HttpMethod.Post, target) { Content = content };
        ApplyAuthHeaders(req, "POST", target.AbsolutePath, bodyBytes, bearerToken);
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        return res.IsSuccessStatusCode;
    }

    public async Task<string?> FetchSignalAsync(
        Uri baseUri,
        string rendezvousId,
        string role,
        ReadOnlyMemory<byte> pairKey32,
        string? bearerToken = null,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        string normalizedId = ValidateRendezvousId(rendezvousId);
        ValidateRole(role);
        Uri target = new(EnsureTrailingSlash(baseUri), $"v1/signal/{normalizedId}?role={role}");
        using var req = new HttpRequestMessage(HttpMethod.Get, target);
        ApplyAuthHeaders(req, "GET", target.AbsolutePath, [], bearerToken);
        using HttpResponseMessage res = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        if (res.StatusCode == HttpStatusCode.NotFound) return null;
        if (!res.IsSuccessStatusCode) return null;

        string body = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        SignalBoxGetResponse? parsed = JsonSerializer.Deserialize(body, SignalBoxJsonContext.Default.SignalBoxGetResponse);
        if (parsed is null || string.IsNullOrWhiteSpace(parsed.Blob)) return null;
        return DecryptSignalBlobB64(pairKey32.Span, parsed.Blob, normalizedId, role);
    }

    /// <summary>
    /// Waits for an E2EE signal blob using WebSocket push first (GET /v1/signal/{id}?role=... with Upgrade: websocket)
    /// and seamlessly falls back to HTTP GET polling when WebSocket push is unavailable or interrupted.
    /// </summary>
    public async Task<string?> WaitForSignalAsync(
        Uri baseUri,
        string rendezvousId,
        string role,
        ReadOnlyMemory<byte> pairKey32,
        TimeSpan timeout,
        string? bearerToken = null,
        string? fallbackRendezvousId = null,
        X509Certificate2? clientCert = null,
        Func<Uri, IReadOnlyDictionary<string, string>, CancellationToken, Task<string?>>? wsRawReceiver = null,
        CancellationToken cancellationToken = default)
    {
        EnsureHttps(baseUri);
        string normalizedId = ValidateRendezvousId(rendezvousId);
        ValidateRole(role);
        string? normalizedFallback = string.IsNullOrWhiteSpace(fallbackRendezvousId)
            ? null
            : ValidateRendezvousId(fallbackRendezvousId);

        if (timeout <= TimeSpan.Zero)
        {
            return await FetchPairAsync(baseUri, normalizedId, normalizedFallback, role, pairKey32, bearerToken, cancellationToken)
                .ConfigureAwait(false);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        if (normalizedFallback is not null)
        {
            try
            {
                string? boundary = await FetchSignalAsync(
                    baseUri, normalizedFallback, role, pairKey32, bearerToken, timeoutCts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(boundary))
                {
                    return boundary;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Proceed to primary WebSocket subscription.
            }
        }

        bool wsErrored = false;
        try
        {
            string? pushed = await EdgeSignalBoxWebSocketSubscriber.SubscribeSignalAsync(
                baseUri,
                normalizedId,
                role,
                pairKey32,
                bearerToken: bearerToken,
                popSigner: _popSigner,
                clientCert: clientCert,
                rawReceiver: wsRawReceiver,
                cancellationToken: timeoutCts.Token).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(pushed))
            {
                return pushed;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch
        {
            wsErrored = true;
        }

        if (timeoutCts.IsCancellationRequested)
        {
            return null;
        }

        // Seamless HTTP fallback when WS push is unavailable or closed without payload.
        while (!timeoutCts.IsCancellationRequested)
        {
            try
            {
                string? fetched = await FetchPairAsync(
                    baseUri, normalizedId, normalizedFallback, role, pairKey32, bearerToken, timeoutCts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(fetched))
                {
                    return fetched;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            catch
            {
                // Retry until timeout expires.
            }

            if (!wsErrored)
            {
                return null;
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
        }

        return null;
    }

    private async Task<string?> FetchPairAsync(
        Uri baseUri,
        string primaryRendezvousId,
        string? fallbackRendezvousId,
        string role,
        ReadOnlyMemory<byte> pairKey32,
        string? bearerToken,
        CancellationToken cancellationToken)
    {
        string? primary = await FetchSignalAsync(baseUri, primaryRendezvousId, role, pairKey32, bearerToken, cancellationToken)
            .ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(primary) || fallbackRendezvousId is null)
        {
            return primary;
        }
        return await FetchSignalAsync(baseUri, fallbackRendezvousId, role, pairKey32, bearerToken, cancellationToken)
            .ConfigureAwait(false);
    }

    private void ApplyAuthHeaders(
        HttpRequestMessage req,
        string method,
        string path,
        byte[] body,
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

    private static byte[] BuildAad(string normalizedRendezvousId, string role) =>
        Encoding.UTF8.GetBytes($"coval-sig-v5|{normalizedRendezvousId}|{role}");

    private static void ValidateRole(string role)
    {
        if (role != "offer" && role != "answer")
        {
            throw new ArgumentException("Role must be 'offer' or 'answer'.", nameof(role));
        }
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
