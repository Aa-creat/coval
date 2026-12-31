using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

public sealed record EdgeQuickPairCreateRequestDto(
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("ephemeralPubKeyB64")] string EphemeralPubKeyB64,
    [property: JsonPropertyName("alg")] string Alg = "X25519",
    [property: JsonPropertyName("ttlSec")] int? TtlSec = null,
    [property: JsonPropertyName("initiatorLabel")] string? InitiatorLabel = null);

public sealed record EdgeQuickPairAcceptRequestDto(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("responderEphemeralPubKeyB64")] string ResponderEphemeralPubKeyB64,
    [property: JsonPropertyName("alg")] string Alg = "X25519",
    [property: JsonPropertyName("kemCiphertextB64")] string? KemCiphertextB64 = null);

public sealed record EdgeQuickPairRejectRequestDto(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("action")] string Action);

public sealed record EdgeQuickPairItemDto(
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("initiatorDeviceId")] string InitiatorDeviceId,
    [property: JsonPropertyName("targetDeviceId")] string TargetDeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("createdAtMs")] long CreatedAtMs,
    [property: JsonPropertyName("expiresAtMs")] long ExpiresAtMs,
    [property: JsonPropertyName("initiatorLabel")] string? InitiatorLabel = null,
    [property: JsonPropertyName("initiatorEphemeralPubKeyB64")] string? InitiatorEphemeralPubKeyB64 = null,
    [property: JsonPropertyName("responderEphemeralPubKeyB64")] string? ResponderEphemeralPubKeyB64 = null,
    [property: JsonPropertyName("kemCiphertextB64")] string? KemCiphertextB64 = null);

internal sealed record EdgeQuickPairCreateResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("requestId")] string? RequestId = null,
    [property: JsonPropertyName("expiresAtMs")] long? ExpiresAtMs = null,
    [property: JsonPropertyName("error")] string? Error = null);

internal sealed record EdgeQuickPairPendingResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("requests")] EdgeQuickPairItemDto[]? Requests = null,
    [property: JsonPropertyName("error")] string? Error = null);

internal sealed record EdgeQuickPairStatusResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("request")] EdgeQuickPairItemDto? Request = null,
    [property: JsonPropertyName("status")] string? Status = null,
    [property: JsonPropertyName("error")] string? Error = null);

public sealed record EdgeQuickPairCreateOutcome(
    int StatusCode,
    bool Ok,
    string? RequestId = null,
    long? ExpiresAtMs = null,
    string? Error = null);

public sealed record EdgeQuickPairPendingOutcome(
    int StatusCode,
    bool Ok,
    EdgeQuickPairItemDto[] Requests,
    string? Error = null);

public sealed record EdgeQuickPairStatusOutcome(
    int StatusCode,
    bool Ok,
    EdgeQuickPairItemDto? Request = null,
    string? Status = null,
    string? Error = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeQuickPairCreateRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairAcceptRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairRejectRequestDto))]
[JsonSerializable(typeof(EdgeQuickPairItemDto))]
[JsonSerializable(typeof(EdgeQuickPairCreateResponseDto))]
[JsonSerializable(typeof(EdgeQuickPairPendingResponseDto))]
[JsonSerializable(typeof(EdgeQuickPairStatusResponseDto))]
internal sealed partial class EdgeQuickPairJsonContext : JsonSerializerContext;

/// <summary>
/// Zero-reflection client for same-account cross-network quick-pairing routes (/v1/pair/*)
/// supporting X25519 and hybrid post-quantum X25519MLKEM768 key exchange.
/// </summary>
public sealed class EdgeQuickPairClient : IDisposable
{
    public const string AlgX25519 = "X25519";
    public const string AlgX25519MlKem768 = "X25519MLKEM768";
    public const string RequestPath = "/v1/pair/request";
    public const string PendingPath = "/v1/pair/pending";
    public const string AcceptPath = "/v1/pair/accept";
    public const string RejectPath = "/v1/pair/reject";
    public const string StatusPath = "/v1/pair/status";

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly EdgeRequestPopSigner? _defaultPopSigner;

    public EdgeQuickPairClient(
        HttpClient? httpClient = null,
        bool ownsHttp = false,
        EdgeRequestPopSigner? defaultPopSigner = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _ownsHttp = httpClient is null || ownsHttp;
        _defaultPopSigner = defaultPopSigner;
    }

    public async Task<EdgeQuickPairCreateOutcome> CreateRequestAsync(
        string baseUrl,
        string targetDeviceId,
        string ephemeralPubKeyB64,
        string alg = AlgX25519,
        int? ttlSec = null,
        string? initiatorLabel = null,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        string endpoint = BuildEndpointUrl(baseUrl, RequestPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string normTarget = ValidateHex64(targetDeviceId, nameof(targetDeviceId));
        string cleanAlg = ValidateAlg(alg);
        string cleanPub = ValidateB64UrlField(ephemeralPubKeyB64, nameof(ephemeralPubKeyB64), 32, 4096);
        string? cleanLabel = ValidateOptionalLabel(initiatorLabel);
        if (ttlSec.HasValue && (ttlSec.Value < 10 || ttlSec.Value > 180))
            throw new ArgumentOutOfRangeException(nameof(ttlSec), "ttlSec must be in [10, 180].");

        var payload = new EdgeQuickPairCreateRequestDto(normTarget, cleanPub, cleanAlg, ttlSec, cleanLabel);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairCreateRequestDto);
        (int code, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, RequestPath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairCreateResponseDto);
        bool ok = code is >= 200 and <= 299 && (dto?.Ok ?? false);
        return new EdgeQuickPairCreateOutcome(code, ok, dto?.RequestId, dto?.ExpiresAtMs, ok ? null : dto?.Error ?? $"http_{code}");
    }

    public async Task<EdgeQuickPairPendingOutcome> ListPendingAsync(
        string baseUrl,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        string endpoint = BuildEndpointUrl(baseUrl, PendingPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        (int code, string raw) = await SendSignedAsync(HttpMethod.Get, endpoint, PendingPath, null, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairPendingResponseDto);
        bool ok = code is >= 200 and <= 299 && (dto?.Ok ?? false);
        return new EdgeQuickPairPendingOutcome(code, ok, dto?.Requests ?? [], ok ? null : dto?.Error ?? $"http_{code}");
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
        string endpoint = BuildEndpointUrl(baseUrl, AcceptPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string cleanId = ValidateRequestId(requestId);
        string cleanAlg = ValidateAlg(alg);
        string cleanPub = ValidateB64UrlField(responderEphemeralPubKeyB64, nameof(responderEphemeralPubKeyB64), 32, 4096);
        string? cleanCt = kemCiphertextB64 is null ? null : ValidateB64UrlField(kemCiphertextB64, nameof(kemCiphertextB64), 32, 8192);

        var payload = new EdgeQuickPairAcceptRequestDto(cleanId, cleanPub, cleanAlg, cleanCt);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairAcceptRequestDto);
        (int code, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, AcceptPath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = code is >= 200 and <= 299 && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(code, ok, dto?.Request, dto?.Status ?? dto?.Request?.Status, ok ? null : dto?.Error ?? $"http_{code}");
    }

    public async Task<EdgeQuickPairStatusOutcome> RejectOrCancelAsync(
        string baseUrl,
        string requestId,
        string action,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        string endpoint = BuildEndpointUrl(baseUrl, RejectPath);
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        string cleanId = ValidateRequestId(requestId);
        if (action is not ("reject" or "cancel"))
            throw new ArgumentException("action must be 'reject' or 'cancel'.", nameof(action));

        var payload = new EdgeQuickPairRejectRequestDto(cleanId, action);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(payload, EdgeQuickPairJsonContext.Default.EdgeQuickPairRejectRequestDto);
        (int code, string raw) = await SendSignedAsync(HttpMethod.Post, endpoint, RejectPath, body, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = code is >= 200 and <= 299 && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(code, ok, dto?.Request, dto?.Status ?? dto?.Request?.Status, ok ? null : dto?.Error ?? $"http_{code}");
    }

    public async Task<EdgeQuickPairStatusOutcome> GetStatusAsync(
        string baseUrl,
        string requestId,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
    {
        string cleanId = ValidateRequestId(requestId);
        string endpoint = BuildEndpointUrl(baseUrl, $"{StatusPath}?requestId={Uri.EscapeDataString(cleanId)}");
        EdgeRequestPopSigner signer = ResolveSigner(popSigner);
        // Per coval-edge-req-v1, PoP signs the canonical path without query string.
        (int code, string raw) = await SendSignedAsync(HttpMethod.Get, endpoint, StatusPath, null, signer, ct).ConfigureAwait(false);
        var dto = TryDeserialize(raw, EdgeQuickPairJsonContext.Default.EdgeQuickPairStatusResponseDto);
        bool ok = code is >= 200 and <= 299 && (dto?.Ok ?? false);
        return new EdgeQuickPairStatusOutcome(code, ok, dto?.Request, dto?.Status ?? dto?.Request?.Status, ok ? null : dto?.Error ?? $"http_{code}");
    }

    private async Task<(int StatusCode, string Body)> SendSignedAsync(
        HttpMethod method,
        string endpoint,
        string canonicalPath,
        byte[]? bodyBytes,
        EdgeRequestPopSigner signer,
        CancellationToken ct)
    {
        using var msg = new HttpRequestMessage(method, endpoint);
        ReadOnlySpan<byte> bodySpan = bodyBytes is null ? ReadOnlySpan<byte>.Empty : bodyBytes;
        EdgeDeviceRequestHeaders pop = signer(method.Method, canonicalPath, bodySpan);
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
        using HttpResponseMessage resp = await _http.SendAsync(msg, ct).ConfigureAwait(false);
        string raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return ((int)resp.StatusCode, raw);
    }

    private EdgeRequestPopSigner ResolveSigner(EdgeRequestPopSigner? popSigner) =>
        popSigner ?? _defaultPopSigner ?? throw new ArgumentException("A per-device popSigner is required.", nameof(popSigner));

    private static string BuildEndpointUrl(string baseUrl, string pathAndQuery)
    {
        if (string.IsNullOrWhiteSpace(baseUrl) ||
            !Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Edge baseUrl must be a valid https:// URL.", nameof(baseUrl));
        }
        return baseUrl.Trim().TrimEnd('/') + pathAndQuery;
    }

    private static string ValidateAlg(string alg)
    {
        if (alg is not (AlgX25519 or AlgX25519MlKem768))
            throw new ArgumentException($"Unsupported quick-pair algorithm: {alg}", nameof(alg));
        return alg;
    }

    private static string ValidateHex64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("DeviceId must be 64 hex characters.", paramName);
        string norm = value.Trim().ToLowerInvariant();
        if (norm.Length != 64 || !norm.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            throw new ArgumentException("DeviceId must be 64 lowercase hex characters.", paramName);
        return norm;
    }

    private static string ValidateRequestId(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
            throw new ArgumentException("requestId must not be blank.", nameof(requestId));
        string trimmed = requestId.Trim();
        if (trimmed.Length < 8 || trimmed.Length > 128 || !trimmed.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new ArgumentException("requestId contains invalid characters.", nameof(requestId));
        return trimmed;
    }

    private static string ValidateB64UrlField(string value, string paramName, int minLen, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{paramName} must not be blank.", paramName);
        string trimmed = value.Trim();
        if (trimmed.Length < minLen || trimmed.Length > maxLen ||
            !trimmed.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '+' or '/' or '='))
        {
            throw new ArgumentException($"{paramName} has invalid length or encoding.", paramName);
        }
        return trimmed;
    }

    private static string? ValidateOptionalLabel(string? label)
    {
        if (label is null) return null;
        if (label.Length > 64 || label.Any(c => c < 0x20 || c == 0x7F))
            throw new ArgumentException("initiatorLabel is too long or contains control characters.", nameof(label));
        string trimmed = label.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    private static T? TryDeserialize<T>(string raw, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
        where T : class
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        try { return JsonSerializer.Deserialize(raw, typeInfo); }
        catch (JsonException) { return null; }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
