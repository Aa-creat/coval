using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

internal sealed record EdgeQuickPairCreateRequestDto(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("callerEphemeralPubKeyB64")] string CallerEphemeralPubKeyB64,
    [property: JsonPropertyName("alg")] string Alg = EdgeQuickPairClient.AlgX25519,
    [property: JsonPropertyName("ttlMs")] int? TtlMs = null,
    [property: JsonPropertyName("callerLabel")] string? CallerLabel = null);

internal sealed record EdgeQuickPairAcceptRequestDto(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("responderEphemeralPubKeyB64")] string ResponderEphemeralPubKeyB64,
    [property: JsonPropertyName("alg")] string Alg = EdgeQuickPairClient.AlgX25519,
    [property: JsonPropertyName("kemCiphertextB64")] string? KemCiphertextB64 = null);

internal sealed record EdgeQuickPairActionRequestDto(
    [property: JsonPropertyName("requestId")] string RequestId);

public sealed record EdgeQuickPairItem(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("callerDeviceId")] string CallerDeviceId,
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("createdAtMs")] long CreatedAtMs,
    [property: JsonPropertyName("expiresAtMs")] long ExpiresAtMs,
    [property: JsonPropertyName("callerLabel")] string? CallerLabel = null,
    [property: JsonPropertyName("callerEphemeralPubKeyB64")] string? CallerEphemeralPubKeyB64 = null,
    [property: JsonPropertyName("responderEphemeralPubKeyB64")] string? ResponderEphemeralPubKeyB64 = null,
    [property: JsonPropertyName("kemCiphertextB64")] string? KemCiphertextB64 = null);

internal sealed record EdgeQuickPairCreateResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("request")] EdgeQuickPairItem? Request = null,
    [property: JsonPropertyName("requestId")] string? RequestId = null,
    [property: JsonPropertyName("expiresAtMs")] long? ExpiresAtMs = null,
    [property: JsonPropertyName("error")] string? Error = null);

internal sealed record EdgeQuickPairPendingResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("requests")] EdgeQuickPairItem[]? Requests = null,
    [property: JsonPropertyName("error")] string? Error = null);

internal sealed record EdgeQuickPairStatusResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("request")] EdgeQuickPairItem? Request = null,
    [property: JsonPropertyName("status")] string? Status = null,
    [property: JsonPropertyName("error")] string? Error = null);

public sealed record EdgeQuickPairCreateOutcome(
    int StatusCode,
    bool Ok,
    string? RequestId = null,
    long? ExpiresAtMs = null,
    EdgeQuickPairItem? Request = null,
    string? Error = null);

public sealed record EdgeQuickPairPendingOutcome(
    int StatusCode,
    bool Ok,
    EdgeQuickPairItem[] Requests,
    string? Error = null);

public sealed record EdgeQuickPairStatusOutcome(
    int StatusCode,
    bool Ok,
    EdgeQuickPairItem? Request = null,
    string? Status = null,
    string? Error = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeQuickPairCreateRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairAcceptRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairActionRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairItem))]
[JsonSerializable(typeof(EdgeQuickPairCreateResponseDto))]
[JsonSerializable(typeof(EdgeQuickPairPendingResponseDto))]
[JsonSerializable(typeof(EdgeQuickPairStatusResponseDto))]
internal sealed partial class EdgeQuickPairJsonContext : JsonSerializerContext;

/// <summary>
/// Zero-reflection HTTPS-only client for same-account cross-network quick-pairing routes
/// aligned with spec/edge-doorbell.md §2.7 and quick-pair-store.ts.
/// Supports X25519 and hybrid post-quantum X25519MLKEM768 key exchange.
/// </summary>
public sealed class EdgeQuickPairClient : IDisposable
{
    public const string AlgX25519 = "X25519";
    public const string AlgX25519MlKem768 = "X25519MLKEM768";
    public const string RequestPath = "/v1/pair/request";
    public const string PendingPath = "/v1/pair/pending";
    public const string AcceptPath = "/v1/pair/accept";
    public const string RejectPath = "/v1/pair/reject";
    public const string CancelPath = "/v1/pair/cancel";
    public const string StatusPath = "/v1/pair/status";
    public const int MinTtlMs = 10_000;
    public const int MaxTtlMs = 180_000;
    private const int MaxErrorLength = 128;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly EdgeRequestPopSigner? _defaultPopSigner;

    public EdgeQuickPairClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        EdgeRequestPopSigner? defaultPopSigner = null)
    {
        _http = httpClient ?? EdgeEnrollmentHttpClient.CreateDefaultHttpClient();
        _ownsHttp = httpClient is null || ownsHttp;
        _defaultPopSigner = defaultPopSigner;
    }

    public async Task<EdgeQuickPairCreateOutcome> CreateRequestAsync(
        string baseUrl,
        string requestId,
        string targetDeviceId,
        string callerEphemeralPubKeyB64,
        string alg = AlgX25519,
        int? ttlMs = null,
        string? callerLabel = null,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        Uri endpoint = BuildEndpointUrl(baseUrl, RequestPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string cleanId = ValidateRequestId(requestId);
        string normTarget = ValidateHex64(targetDeviceId, nameof(targetDeviceId));
        string cleanAlg = ValidateAlg(alg);
        string cleanPub = ValidateBase64UrlField(callerEphemeralPubKeyB64, nameof(callerEphemeralPubKeyB64), 32, 4096);
        string? cleanLabel = ValidateOptionalLabel(callerLabel);
        if (ttlMs is < MinTtlMs or > MaxTtlMs)
            throw new ArgumentOutOfRangeException(nameof(ttlMs), $"ttlMs must be in [{MinTtlMs}, {MaxTtlMs}].");

        var payload = new EdgeQuickPairCreateRequestDto(cleanId, normTarget, cleanPub, cleanAlg, ttlMs, cleanLabel);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairCreateRequestDto);
        (int code, bool isSuccess, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, RequestPath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairCreateResponseDto);
        bool ok = isSuccess && (dto?.Ok ?? false);
        return new EdgeQuickPairCreateOutcome(
            code,
            ok,
            dto?.Request?.RequestId ?? dto?.RequestId,
            dto?.Request?.ExpiresAtMs ?? dto?.ExpiresAtMs,
            dto?.Request,
            ok ? null : ResolveError(isSuccess, code, dto is not null, dto?.Error));
    }

    public async Task<EdgeQuickPairPendingOutcome> ListPendingAsync(
        string baseUrl,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        Uri endpoint = BuildEndpointUrl(baseUrl, PendingPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        (int code, bool isSuccess, string raw) = await SendSignedAsync(HttpMethod.Get, endpoint, PendingPath, null, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairPendingResponseDto);
        bool ok = isSuccess && (dto?.Ok ?? false);
        return new EdgeQuickPairPendingOutcome(
            code,
            ok,
            dto?.Requests ?? [],
            ok ? null : ResolveError(isSuccess, code, dto is not null, dto?.Error));
    }

    public async Task<EdgeQuickPairStatusOutcome> AcceptRequestAsync(
        string baseUrl,
        string requestId,
        string responderEphemeralPubKeyB64,
        string alg = AlgX25519,
        string? kemCiphertextB64 = null,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        Uri endpoint = BuildEndpointUrl(baseUrl, AcceptPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string cleanId = ValidateRequestId(requestId);
        string cleanAlg = ValidateAlg(alg);
        string cleanPub = ValidateBase64UrlField(responderEphemeralPubKeyB64, nameof(responderEphemeralPubKeyB64), 32, 4096);
        string? cleanCt = ValidateKemCiphertext(cleanAlg, kemCiphertextB64);

        var payload = new EdgeQuickPairAcceptRequestDto(cleanId, cleanPub, cleanAlg, cleanCt);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairAcceptRequestDto);
        (int code, bool isSuccess, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, AcceptPath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = isSuccess && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(
            code,
            ok,
            dto?.Request,
            dto?.Status ?? dto?.Request?.Status,
            ok ? null : ResolveError(isSuccess, code, dto is not null, dto?.Error));
    }

    public async Task<EdgeQuickPairStatusOutcome> RejectOrCancelAsync(
        string baseUrl,
        string requestId,
        string action,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        if (action is not ("reject" or "cancel"))
            throw new ArgumentException("Action must be 'reject' or 'cancel'.", nameof(action));
        string routePath = action == "reject" ? RejectPath : CancelPath;
        Uri endpoint = BuildEndpointUrl(baseUrl, routePath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string cleanId = ValidateRequestId(requestId);

        var payload = new EdgeQuickPairActionRequestDto(cleanId);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairActionRequestDto);
        (int code, bool isSuccess, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, routePath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = isSuccess && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(
            code,
            ok,
            dto?.Request,
            dto?.Status ?? dto?.Request?.Status,
            ok ? null : ResolveError(isSuccess, code, dto is not null, dto?.Error));
    }

    public async Task<EdgeQuickPairStatusOutcome> GetStatusAsync(
        string baseUrl,
        string requestId,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        string cleanId = ValidateRequestId(requestId);
        Uri endpoint = BuildEndpointUrl(baseUrl, $"{StatusPath}?requestId={Uri.EscapeDataString(cleanId)}");
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        // Per coval-edge-req-v1, PoP signs the canonical path without query string.
        (int code, bool isSuccess, string raw) = await SendSignedAsync(HttpMethod.Get, endpoint, StatusPath, null, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = isSuccess && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(
            code,
            ok,
            dto?.Request,
            dto?.Status ?? dto?.Request?.Status,
            ok ? null : ResolveError(isSuccess, code, dto is not null, dto?.Error));
    }

    private async Task<(int StatusCode, bool IsSuccess, string Body)> SendSignedAsync(
        HttpMethod method,
        Uri endpoint,
        string canonicalPath,
        byte[]? bodyBytes,
        EdgeRequestPopSigner signer,
        CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(method, endpoint);
        ReadOnlySpan<byte> span = bodyBytes is null ? ReadOnlySpan<byte>.Empty : bodyBytes;
        EdgeDeviceRequestHeaders pop = signer(method.Method, canonicalPath, span);
        foreach (KeyValuePair<string, string> kv in pop.ToHeaderDictionary())
        {
            msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }
        if (bodyBytes is not null)
        {
            msg.Content = new ByteArrayContent(bodyBytes);
            msg.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
            {
                CharSet = "utf-8",
            };
        }
        using HttpResponseMessage resp = await _http
            .SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        string raw = await EdgeEnrollmentHttpClient
            .ReadBoundedUtf8Async(resp.Content, EdgeEnrollmentHttpClient.MaxResponseBodyBytes, ct)
            .ConfigureAwait(false);
        return ((int)resp.StatusCode, resp.IsSuccessStatusCode, raw);
    }

    private EdgeRequestPopSigner ResolveSigner(EdgeRequestPopSigner? popSigner) =>
        popSigner ?? _defaultPopSigner ?? throw new ArgumentException("A per-device popSigner is required.", nameof(popSigner));

    private static Uri BuildEndpointUrl(string baseUrl, string pathAndQuery)
    {
        Uri root = EdgeEnrollmentHttpClient.ValidateBaseUrl(baseUrl);
        if (!string.Equals(root.AbsolutePath, "/", StringComparison.Ordinal))
            throw new ArgumentException("Edge baseUrl must be a root HTTPS origin without a path prefix.", nameof(baseUrl));
        return new Uri(root, pathAndQuery.TrimStart('/'));
    }

    private static string ValidateAlg(string alg) =>
        alg is AlgX25519 or AlgX25519MlKem768
            ? alg
            : throw new ArgumentException($"Unsupported quick-pair algorithm: {alg}", nameof(alg));

    private static string? ValidateKemCiphertext(string alg, string? kemCiphertextB64)
    {
        if (kemCiphertextB64 is null) return null;
        if (alg == AlgX25519)
            throw new ArgumentException("kemCiphertextB64 is not allowed when alg is X25519.", nameof(kemCiphertextB64));
        return ValidateBase64UrlField(kemCiphertextB64, nameof(kemCiphertextB64), 32, 8192);
    }

    private static string ValidateHex64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("DeviceId must be 64 hex characters.", paramName);
        string norm = value.Trim().ToLowerInvariant();
        if (norm.Length != 64 || !IsLowerHex(norm))
            throw new ArgumentException("DeviceId must be 64 lowercase hex characters.", paramName);
        return norm;
    }

    private static string ValidateRequestId(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
            throw new ArgumentException("requestId must not be empty.", nameof(requestId));
        string norm = requestId.Trim().ToLowerInvariant();
        if (norm.Length is < 32 or > 64 || !IsLowerHex(norm))
            throw new ArgumentException("requestId must be 32..64 lowercase hex characters.", nameof(requestId));
        return norm;
    }

    private static bool IsLowerHex(string s)
    {
        foreach (char c in s)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static string ValidateBase64UrlField(string value, string paramName, int minLen, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{paramName} must not be empty.", paramName);
        string trimmed = value.Trim();
        if (trimmed.Length < minLen || trimmed.Length > maxLen)
            throw new ArgumentException($"{paramName} length must be in [{minLen}, {maxLen}].", paramName);
        foreach (char c in trimmed)
        {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c is '-' or '_';
            if (!ok)
                throw new ArgumentException($"{paramName} must be unpadded base64url.", paramName);
        }
        return trimmed;
    }

    private static string? ValidateOptionalLabel(string? label)
    {
        if (label is null) return null;
        if (label.Length > 64)
            throw new ArgumentException("callerLabel must not exceed 64 characters.", nameof(label));
        foreach (char c in label)
        {
            if (c < 0x20 || c == 0x7F)
                throw new ArgumentException("callerLabel must not contain control characters.", nameof(label));
        }
        string trimmed = label.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    private static string ResolveError(bool isSuccess, int statusCode, bool parsedDto, string? rawError)
    {
        if (!string.IsNullOrWhiteSpace(rawError))
        {
            var sb = new StringBuilder(Math.Min(rawError.Length, MaxErrorLength));
            foreach (char c in rawError.Trim())
            {
                if (sb.Length >= MaxErrorLength) break;
                if (c >= 0x20 && c != 0x7F) sb.Append(c);
            }
            string cleaned = sb.ToString().Trim();
            if (cleaned.Length > 0) return cleaned;
        }
        if (isSuccess && !parsedDto) return "invalid_json_response";
        return $"http_{statusCode}";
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
