using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record EdgeBrowserEnrollRequest(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("codeVerifier")] string CodeVerifier,
    [property: JsonPropertyName("redirectUri")] string RedirectUri,
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("devicePubKeyB64")] string DevicePubKeyB64,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("popSignatureB64Url")] string PopSignatureB64Url,
    [property: JsonPropertyName("label")] string? Label = null);

internal sealed record EdgeBrowserEnrollResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("deviceId")] string? DeviceId = null,
    [property: JsonPropertyName("alg")] string? Alg = null,
    [property: JsonPropertyName("enrolledAtMs")] long? EnrolledAtMs = null,
    [property: JsonPropertyName("subject")] string? Subject = null,
    [property: JsonPropertyName("email")] string? Email = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeBrowserEnrollRequest))]
[JsonSerializable(typeof(EdgeBrowserEnrollResponseDto))]
internal sealed partial class EdgeBrowserEnrollJsonContext : JsonSerializerContext;

/// <summary>
/// Zero-reflection client for PKCE browser enrollment completion (<c>POST /v1/auth/enroll/complete</c>),
/// exchanging a one-time Cloudflare Access callback authorization code + RFC 7636 verifier +
/// ES256 hardware key proof-of-possession without ever asking the user to copy/paste a JWT (#116).
/// </summary>
public sealed class EdgeBrowserEnrollClient : IDisposable
{
    public const string CompletePath = "/v1/auth/enroll/complete";
    private const int MaxErrorLength = 128;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Func<long> _clockMs;

    public EdgeBrowserEnrollClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        Func<long>? clockMs = null)
    {
        _http = httpClient ?? EdgeEnrollmentHttpClient.CreateDefaultHttpClient();
        _ownsHttp = httpClient is null || ownsHttp;
        _clockMs = clockMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public async Task<EdgeEnrollOutcome> CompleteEs256Async(
        string baseUrl,
        string authorizationCode,
        string codeVerifier,
        string redirectUri,
        ECDsa deviceIdentityKey,
        string? deviceLabel = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(deviceIdentityKey);
        using var provider = new EcdsaP256IdentityKeyProvider(deviceIdentityKey, ownsKey: false);
        return await CompleteAsync(
            baseUrl: baseUrl,
            authorizationCode: authorizationCode,
            codeVerifier: codeVerifier,
            redirectUri: redirectUri,
            deviceIdentity: provider,
            deviceLabel: deviceLabel,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<EdgeEnrollOutcome> CompleteAsync(
        string baseUrl,
        string authorizationCode,
        string codeVerifier,
        string redirectUri,
        IIdentityKeyProvider deviceIdentity,
        string? deviceLabel = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(deviceIdentity);
        if (string.IsNullOrWhiteSpace(authorizationCode))
            throw new ArgumentException("Authorization code must not be empty.", nameof(authorizationCode));
        if (!EdgeAccessAuthFlow.IsValidCodeVerifier(codeVerifier))
            throw new ArgumentException("Code verifier does not conform to RFC 7636.", nameof(codeVerifier));
        if (!EdgeAccessAuthFlow.IsAllowedRedirectUri(redirectUri))
            throw new ArgumentException("Redirect URI is not allowed.", nameof(redirectUri));

        Uri endpoint = BuildEndpointUrl(baseUrl, CompletePath);
        EdgeEnrollmentRequest signed = EdgeEnrollmentCodec.CreateEnrollRequest(
            deviceIdentity,
            _clockMs());

        var payload = new EdgeBrowserEnrollRequest(
            Code: authorizationCode.Trim(),
            CodeVerifier: codeVerifier,
            RedirectUri: redirectUri,
            DeviceId: signed.DeviceId,
            Alg: signed.Alg,
            DevicePubKeyB64: signed.DevicePubKeyB64,
            TimestampMs: signed.TimestampMs,
            NonceHex: signed.NonceHex,
            PopSignatureB64Url: signed.PopSignatureB64Url,
            Label: string.IsNullOrWhiteSpace(deviceLabel) ? null : deviceLabel.Trim());

        byte[] bodyBytes = JsonSerializer.SerializeToUtf8Bytes(
            payload,
            EdgeBrowserEnrollJsonContext.Default.EdgeBrowserEnrollRequest);

        using var msg = new HttpRequestMessage(HttpMethod.Post, endpoint);
        msg.Content = new ByteArrayContent(bodyBytes);
        msg.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8",
        };

        using HttpResponseMessage resp = await _http
            .SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        string raw = await EdgeEnrollmentHttpClient
            .ReadBoundedUtf8Async(resp.Content, EdgeEnrollmentHttpClient.MaxResponseBodyBytes, ct)
            .ConfigureAwait(false);

        EdgeBrowserEnrollResponseDto? dto = TryDeserialize(raw);
        int code = (int)resp.StatusCode;
        bool ok = resp.IsSuccessStatusCode && (dto?.Ok ?? false);
        int? retryAfter = ResolveRetryAfter(dto?.RetryAfterSec, resp);
        string? err = ok
            ? null
            : ResolveError(resp.IsSuccessStatusCode, code, dto is not null, dto?.Error);

        return new EdgeEnrollOutcome(
            code,
            ok,
            dto?.DeviceId,
            dto?.Alg,
            dto?.EnrolledAtMs,
            err,
            retryAfter);
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }

    private static Uri BuildEndpointUrl(string baseUrl, string path)
    {
        if (string.IsNullOrWhiteSpace(baseUrl) ||
            !Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !(string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/"))
        {
            throw new ArgumentException("Edge base URL must be a valid HTTPS root origin.", nameof(baseUrl));
        }

        string origin = uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        return new Uri(origin + path, UriKind.Absolute);
    }

    private static EdgeBrowserEnrollResponseDto? TryDeserialize(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        try
        {
            return JsonSerializer.Deserialize(raw, EdgeBrowserEnrollJsonContext.Default.EdgeBrowserEnrollResponseDto);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static int? ResolveRetryAfter(int? dtoRetryAfter, HttpResponseMessage resp)
    {
        if (dtoRetryAfter is > 0) return dtoRetryAfter;
        if (resp.Headers.RetryAfter?.Delta is { TotalSeconds: > 0 } delta)
            return (int)Math.Ceiling(delta.TotalSeconds);
        return null;
    }

    private static string ResolveError(bool isSuccessStatus, int statusCode, bool hasDto, string? dtoError)
    {
        if (!string.IsNullOrWhiteSpace(dtoError))
        {
            string trimmed = dtoError.Trim();
            return trimmed.Length <= MaxErrorLength ? trimmed : trimmed[..MaxErrorLength];
        }
        if (isSuccessStatus && !hasDto) return "invalid_response_json";
        return $"http_{statusCode.ToString(CultureInfo.InvariantCulture)}";
    }
}
