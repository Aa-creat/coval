using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

public sealed record EdgeEnrollRequest(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("devicePubKeyB64")] string DevicePubKeyB64,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("popSignatureB64Url")] string PopSignatureB64Url,
    [property: JsonPropertyName("label")] string? Label = null);

internal sealed record EdgeDirectoryEnrollResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("deviceId")] string? DeviceId = null,
    [property: JsonPropertyName("alg")] string? Alg = null,
    [property: JsonPropertyName("enrolledAtMs")] long? EnrolledAtMs = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec = null);

public sealed record EdgeEnrolledDeviceRecord(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("spkiBase64")] string SpkiBase64,
    [property: JsonPropertyName("subject")] string Subject,
    [property: JsonPropertyName("enrolledAtMs")] long EnrolledAtMs,
    [property: JsonPropertyName("revokedAtMs")] long? RevokedAtMs = null,
    [property: JsonPropertyName("revokeReason")] string? RevokeReason = null,
    [property: JsonPropertyName("label")] string? Label = null)
{
    public bool IsRevoked => RevokedAtMs.HasValue;
}

public sealed record EdgeDeviceListResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("subject")] string? Subject = null,
    [property: JsonPropertyName("devices")] EdgeEnrolledDeviceRecord[]? Devices = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec = null);

public sealed record EdgeRevokeDeviceRequest(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("reason")] string? Reason = null);

public sealed record EdgeRevokeDeviceResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("record")] EdgeEnrolledDeviceRecord? Record = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec = null);

public sealed record EdgeEnrollOutcome(
    int StatusCode,
    bool Ok,
    string? DeviceId = null,
    string? Alg = null,
    long? EnrolledAtMs = null,
    string? Error = null,
    int? RetryAfterSec = null);

public sealed record EdgeDeviceListOutcome(
    int StatusCode,
    bool Ok,
    string? Subject,
    EdgeEnrolledDeviceRecord[] Devices,
    string? Error = null,
    int? RetryAfterSec = null);

public sealed record EdgeRevokeOutcome(
    int StatusCode,
    bool Ok,
    EdgeEnrolledDeviceRecord? Record = null,
    string? Error = null,
    int? RetryAfterSec = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeEnrollRequest))]
[JsonSerializable(typeof(EdgeDirectoryEnrollResponseDto))]
[JsonSerializable(typeof(EdgeEnrolledDeviceRecord))]
[JsonSerializable(typeof(EdgeDeviceListResponseDto))]
[JsonSerializable(typeof(EdgeRevokeDeviceRequest))]
[JsonSerializable(typeof(EdgeRevokeDeviceResponseDto))]
internal sealed partial class EdgeAccountDirectoryJsonContext : JsonSerializerContext;

/// <summary>
/// Zero-reflection client for Coval Edge DeviceRegistryDO / AccountDirectoryDO routes:
/// POST /v1/enroll, GET /v1/devices, and POST /v1/devices/revoke.
/// </summary>
public sealed class EdgeAccountDirectoryClient : IDisposable
{
    public const string AccessJwtHeaderName = "Cf-Access-Jwt-Assertion";
    public const string EnrollPath = "/v1/enroll";
    public const string DevicesPath = "/v1/devices";
    public const string RevokePath = "/v1/devices/revoke";
    public const string RotatePath = "/v1/devices/rotate";
    public const int MaxReasonLength = 128;
    private const int MaxErrorLength = 128;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly EdgeRequestPopSigner? _defaultPopSigner;

    public EdgeAccountDirectoryClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        EdgeRequestPopSigner? defaultPopSigner = null)
    {
        _http = httpClient ?? EdgeEnrollmentHttpClient.CreateDefaultHttpClient();
        _ownsHttp = httpClient is null || ownsHttp;
        _defaultPopSigner = defaultPopSigner;
    }

    public async Task<EdgeEnrollOutcome> EnrollAsync(
        string baseUrl,
        string accessJwt,
        EdgeEnrollRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        Uri endpoint = BuildEndpointUrl(baseUrl, EnrollPath);
        string cleanJwt = ValidateAccessJwt(accessJwt);
        string normalizedDeviceId = ValidateHex64(request.DeviceId, nameof(request));
        EdgeEnrollRequest normalizedReq = normalizedDeviceId == request.DeviceId
            ? request
            : request with { DeviceId = normalizedDeviceId };

        byte[] bodyBytes = JsonSerializer.SerializeToUtf8Bytes(
            normalizedReq,
            EdgeAccountDirectoryJsonContext.Default.EdgeEnrollRequest);

        using var msg = new HttpRequestMessage(HttpMethod.Post, endpoint);
        msg.Headers.TryAddWithoutValidation(AccessJwtHeaderName, cleanJwt);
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
        var dto = TryDeserialize(raw, EdgeAccountDirectoryJsonContext.Default.EdgeDirectoryEnrollResponseDto);
        int code = (int)resp.StatusCode;
        bool ok = resp.IsSuccessStatusCode && (dto?.Ok ?? false);
        int? retryAfter = ResolveRetryAfter(dto?.RetryAfterSec, resp);
        return new EdgeEnrollOutcome(
            code,
            ok,
            dto?.DeviceId,
            dto?.Alg,
            dto?.EnrolledAtMs,
            ok ? null : ResolveError(resp.IsSuccessStatusCode, code, dto is not null, dto?.Error),
            retryAfter);
    }

    public async Task<EdgeDeviceListOutcome> ListDevicesAsync(
        string baseUrl,
        string? accessJwt = null,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        Uri endpoint = BuildEndpointUrl(baseUrl, DevicesPath);
        EdgeRequestPopSigner? effectiveSigner = popSigner ?? _defaultPopSigner;
        EnsureAuthProvided(accessJwt, effectiveSigner);

        using var msg = new HttpRequestMessage(HttpMethod.Get, endpoint);
        ApplyAuthHeaders(msg, "GET", DevicesPath, ReadOnlySpan<byte>.Empty, accessJwt, effectiveSigner);

        using HttpResponseMessage resp = await _http
            .SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        string raw = await EdgeEnrollmentHttpClient
            .ReadBoundedUtf8Async(resp.Content, EdgeEnrollmentHttpClient.MaxResponseBodyBytes, ct)
            .ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeAccountDirectoryJsonContext.Default.EdgeDeviceListResponseDto);
        int code = (int)resp.StatusCode;
        bool ok = resp.IsSuccessStatusCode && (dto?.Ok ?? false);
        int? retryAfter = ResolveRetryAfter(dto?.RetryAfterSec, resp);
        return new EdgeDeviceListOutcome(
            code,
            ok,
            dto?.Subject,
            dto?.Devices ?? [],
            ok ? null : ResolveError(resp.IsSuccessStatusCode, code, dto is not null, dto?.Error),
            retryAfter);
    }

    public async Task<EdgeRevokeOutcome> RevokeDeviceAsync(
        string baseUrl,
        string deviceId,
        string? reason = null,
        string? accessJwt = null,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        Uri endpoint = BuildEndpointUrl(baseUrl, RevokePath);
        string normalizedDeviceId = ValidateHex64(deviceId, nameof(deviceId));
        string? cleanReason = ValidateReason(reason);
        EdgeRequestPopSigner? effectiveSigner = popSigner ?? _defaultPopSigner;
        EnsureAuthProvided(accessJwt, effectiveSigner);

        var payload = new EdgeRevokeDeviceRequest(normalizedDeviceId, cleanReason);
        byte[] bodyBytes = JsonSerializer.SerializeToUtf8Bytes(
            payload,
            EdgeAccountDirectoryJsonContext.Default.EdgeRevokeDeviceRequest);

        using var msg = new HttpRequestMessage(HttpMethod.Post, endpoint);
        ApplyAuthHeaders(msg, "POST", RevokePath, bodyBytes, accessJwt, effectiveSigner);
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
        var dto = TryDeserialize(raw, EdgeAccountDirectoryJsonContext.Default.EdgeRevokeDeviceResponseDto);
        int code = (int)resp.StatusCode;
        bool ok = resp.IsSuccessStatusCode && (dto?.Ok ?? false);
        int? retryAfter = ResolveRetryAfter(dto?.RetryAfterSec, resp);
        return new EdgeRevokeOutcome(
            code,
            ok,
            dto?.Record,
            ok ? null : ResolveError(resp.IsSuccessStatusCode, code, dto is not null, dto?.Error),
            retryAfter);
    }

    public async Task<EdgeRotateDeviceOutcome> RotateDeviceKeyAsync(
        string baseUrl,
        EdgeRotateDeviceRequest request,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        Uri endpoint = BuildEndpointUrl(baseUrl, RotatePath);
        EdgeRotateDeviceRequest normalized = EdgeDeviceRotationCodec.ValidateRequest(request);
        EdgeRequestPopSigner? effectiveSigner = popSigner ?? _defaultPopSigner;
        if (effectiveSigner is null)
            throw new ArgumentException("POST /v1/devices/rotate requires single-device PoP authentication (popSigner).", nameof(popSigner));

        byte[] bodyBytes = JsonSerializer.SerializeToUtf8Bytes(
            normalized,
            EdgeDeviceRotationJsonContext.Default.EdgeRotateDeviceRequest);

        EdgeDeviceRequestHeaders pop = effectiveSigner("POST", RotatePath, bodyBytes);
        if (!string.Equals(pop.DeviceId?.Trim(), normalized.OldDeviceId, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Outer PoP X-Coval-Device-Id must match request.OldDeviceId.", nameof(popSigner));

        using var msg = new HttpRequestMessage(HttpMethod.Post, endpoint);
        foreach (KeyValuePair<string, string> kv in pop.ToHeaderDictionary())
            msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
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
        var dto = TryDeserialize(raw, EdgeDeviceRotationJsonContext.Default.EdgeRotateDeviceResponseDto);
        int code = (int)resp.StatusCode;
        bool rawOk = resp.IsSuccessStatusCode && (dto?.Ok ?? false);
        bool newIdMatches = string.Equals(dto?.NewDeviceId?.Trim(), normalized.NewDeviceId, StringComparison.OrdinalIgnoreCase);
        bool ok = rawOk && newIdMatches;
        string? error = ok
            ? null
            : (rawOk ? "response_new_device_id_mismatch" : ResolveError(resp.IsSuccessStatusCode, code, dto is not null, dto?.Error));
        int? retryAfter = ResolveRetryAfter(dto?.RetryAfterSec, resp);
        return new EdgeRotateDeviceOutcome(
            code,
            ok,
            dto?.OldDeviceId,
            dto?.NewDeviceId,
            dto?.Alg,
            dto?.RotatedAtMs,
            dto?.Record,
            error,
            ok ? null : retryAfter);
    }

    private static Uri BuildEndpointUrl(string baseUrl, string path)
    {
        Uri root = EdgeEnrollmentHttpClient.ValidateBaseUrl(baseUrl);
        if (!string.Equals(root.AbsolutePath, "/", StringComparison.Ordinal))
        {
            throw new ArgumentException("Edge baseUrl must be a root HTTPS origin without a path prefix.", nameof(baseUrl));
        }
        return new Uri(root, path.TrimStart('/'));
    }

    private static int? ResolveRetryAfter(int? dtoRetryAfterSec, HttpResponseMessage resp)
    {
        if (dtoRetryAfterSec is >= 0) return dtoRetryAfterSec;
        if (resp.Headers.TryGetValues("Retry-After", out IEnumerable<string>? values))
        {
            string? first = values.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(first)
                && int.TryParse(first, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sec)
                && sec >= 0)
            {
                return sec;
            }
        }
        return null;
    }

    private static string ResolveError(bool isSuccessStatus, int statusCode, bool parsedDto, string? rawError)
    {
        string? cleaned = SanitizeError(rawError);
        if (cleaned is not null) return cleaned;
        if (isSuccessStatus && !parsedDto) return "invalid_json_response";
        return $"http_{statusCode}";
    }

    private static string? SanitizeError(string? rawError)
    {
        if (string.IsNullOrWhiteSpace(rawError)) return null;
        var sb = new StringBuilder(Math.Min(rawError.Length, MaxErrorLength));
        foreach (char c in rawError.Trim())
        {
            if (sb.Length >= MaxErrorLength) break;
            if (c >= 0x20 && c != 0x7F) sb.Append(c);
        }
        string cleaned = sb.ToString().Trim();
        return cleaned.Length == 0 ? null : cleaned;
    }

    private static string ValidateAccessJwt(string accessJwt)
    {
        if (string.IsNullOrWhiteSpace(accessJwt))
            throw new ArgumentException("Cloudflare Access JWT must not be blank.", nameof(accessJwt));
        string trimmed = accessJwt.Trim();
        if (ContainsNonHeaderAscii(trimmed))
            throw new ArgumentException("Cloudflare Access JWT contains invalid header characters.", nameof(accessJwt));
        return trimmed;
    }

    private static string ValidateHex64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("DeviceId must be a 64-character lowercase hex string.", paramName);
        string trimmed = value.Trim().ToLowerInvariant();
        if (trimmed.Length != 64)
            throw new ArgumentException("DeviceId must be 64 hex characters.", paramName);
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                throw new ArgumentException("DeviceId must be lowercase hexadecimal.", paramName);
        }
        return trimmed;
    }

    private static string? ValidateReason(string? reason)
    {
        if (reason is null) return null;
        if (reason.Length > MaxReasonLength)
            throw new ArgumentException($"Revoke reason must not exceed {MaxReasonLength} characters.", nameof(reason));
        for (int i = 0; i < reason.Length; i++)
        {
            char c = reason[i];
            if (c < 0x20 || c == 0x7F)
                throw new ArgumentException("Revoke reason must not contain control characters.", nameof(reason));
        }
        string trimmed = reason.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    private static bool ContainsNonHeaderAscii(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c < 0x21 || c >= 0x7F) return true;
        }
        return false;
    }

    private static void EnsureAuthProvided(string? accessJwt, EdgeRequestPopSigner? popSigner)
    {
        if (string.IsNullOrWhiteSpace(accessJwt) && popSigner is null)
            throw new ArgumentException("Either accessJwt or popSigner must be provided.");
    }

    private static void ApplyAuthHeaders(
        HttpRequestMessage msg,
        string method,
        string path,
        ReadOnlySpan<byte> bodyBytes,
        string? accessJwt,
        EdgeRequestPopSigner? popSigner)
    {
        if (!string.IsNullOrWhiteSpace(accessJwt))
        {
            msg.Headers.TryAddWithoutValidation(AccessJwtHeaderName, ValidateAccessJwt(accessJwt));
        }
        if (popSigner is not null)
        {
            EdgeDeviceRequestHeaders pop = popSigner(method, path, bodyBytes);
            foreach (KeyValuePair<string, string> kv in pop.ToHeaderDictionary())
            {
                msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
        }
    }

    private static T? TryDeserialize<T>(string raw, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
        where T : class
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        try
        {
            return JsonSerializer.Deserialize(raw, typeInfo);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
