using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Doorbell;

public sealed record EdgeEnrollWirePayload(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("devicePubKeyB64")] string DevicePubKeyB64,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("popSignatureB64Url")] string PopSignatureB64Url,
    [property: JsonPropertyName("label")] string? Label = null);

public sealed record EdgeEnrollResponseDto(
    [property: JsonPropertyName("ok")] bool? Ok,
    [property: JsonPropertyName("deviceId")] string? DeviceId,
    [property: JsonPropertyName("alg")] string? Alg,
    [property: JsonPropertyName("enrolledAtMs")] long? EnrolledAtMs,
    [property: JsonPropertyName("error")] string? Error,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec);

public sealed record EdgeEnrollHttpOutcome(
    bool IsSuccess,
    int StatusCode,
    string? DeviceId = null,
    string? Alg = null,
    long? EnrolledAtMs = null,
    string? ErrorCode = null,
    int? RetryAfterSec = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeEnrollWirePayload))]
[JsonSerializable(typeof(EdgeEnrollResponseDto))]
internal sealed partial class EdgeEnrollmentHttpJsonContext : JsonSerializerContext;

/// <summary>
/// HTTPS-only HTTP request builder and response parser for Cloudflare Access device enrollment
/// (POST /v1/enroll) and per-device PoP signed Edge API requests (coval-edge-req-v1).
/// Zero-reflection and PublishTrimmed safe.
/// </summary>
public static class EdgeEnrollmentHttpClient
{
    public const string HeaderAccessJwt = "Cf-Access-Jwt-Assertion";
    public const string EnrollPath = "/v1/enroll";
    public const int MaxLabelLength = 64;
    public const int MaxResponseBodyBytes = 64 * 1024;

    /// <summary>Creates a hardened HttpClient with automatic redirects disabled to match Android transport.</summary>
    public static HttpClient CreateDefaultHttpClient(TimeSpan? timeout = null) =>
        new(new SocketsHttpHandler { AllowAutoRedirect = false }, disposeHandler: true)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(10),
        };

    public static Uri ValidateBaseUrl(string baseUrl, bool allowLoopbackHttp = false)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
            throw new ArgumentException("Edge base URL cannot be empty.", nameof(baseUrl));
        if (ContainsControlChars(baseUrl))
            throw new ArgumentException("Edge base URL contains control characters.", nameof(baseUrl));
        string trimmed = baseUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) || string.IsNullOrEmpty(uri.Host))
            throw new ArgumentException("Edge base URL must be a valid absolute URI.", nameof(baseUrl));
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("Edge base URL must not contain userinfo.", nameof(baseUrl));
        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
            throw new ArgumentException("Edge base URL must not contain query or fragment.", nameof(baseUrl));

        bool isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isAllowedLoopback = allowLoopbackHttp
            && string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && uri.IsLoopback;
        if (!isHttps && !isAllowedLoopback)
            throw new ArgumentException("Edge base URL must use HTTPS.", nameof(baseUrl));

        string normalized = uri.AbsoluteUri.EndsWith('/') ? uri.AbsoluteUri : uri.AbsoluteUri + "/";
        return new Uri(normalized, UriKind.Absolute);
    }

    public static HttpRequestMessage BuildEnrollHttpRequest(
        string baseUrl,
        string accessJwt,
        EdgeEnrollmentRequest enrollRequest,
        string? label = null,
        bool allowLoopbackHttp = false)
    {
        ArgumentNullException.ThrowIfNull(enrollRequest);
        Uri root = ValidateBaseUrl(baseUrl, allowLoopbackHttp);

        if (string.IsNullOrWhiteSpace(accessJwt))
            throw new ArgumentException("Cloudflare Access JWT cannot be empty.", nameof(accessJwt));
        if (ContainsControlChars(accessJwt))
            throw new ArgumentException("Cloudflare Access JWT contains control characters.", nameof(accessJwt));
        string trimmedJwt = accessJwt.Trim();

        string? normalizedLabel = ValidateOptionalLabel(label);
        var payload = new EdgeEnrollWirePayload(
            DeviceId: enrollRequest.DeviceId,
            Alg: enrollRequest.Alg,
            DevicePubKeyB64: enrollRequest.DevicePubKeyB64,
            TimestampMs: enrollRequest.TimestampMs,
            NonceHex: enrollRequest.NonceHex,
            PopSignatureB64Url: enrollRequest.PopSignatureB64Url,
            Label: normalizedLabel);

        string json = JsonSerializer.Serialize(payload, EdgeEnrollmentHttpJsonContext.Default.EdgeEnrollWirePayload);
        var req = new HttpRequestMessage(HttpMethod.Post, new Uri(root, EnrollPath.TrimStart('/')))
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        req.Headers.TryAddWithoutValidation(HeaderAccessJwt, trimmedJwt);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    public static HttpRequestMessage BuildSignedDeviceRequest(
        string baseUrl,
        string method,
        string path,
        byte[]? body,
        EdgeDeviceRequestHeaders signedHeaders,
        string contentType = "application/json; charset=utf-8",
        bool allowLoopbackHttp = false)
    {
        ArgumentNullException.ThrowIfNull(signedHeaders);
        Uri root = ValidateBaseUrl(baseUrl, allowLoopbackHttp);
        if (!EdgeDeviceAuthSigner.IsValidMethod(method))
            throw new ArgumentException($"Unsupported HTTP method: {method}", nameof(method));
        if (!EdgeDeviceAuthSigner.IsValidPath(path))
            throw new ArgumentException($"Invalid Edge request path: {path}", nameof(path));

        var req = new HttpRequestMessage(new HttpMethod(method), new Uri(root, path.TrimStart('/')));
        foreach (KeyValuePair<string, string> kv in signedHeaders.ToHeaderDictionary())
        {
            if (ContainsControlChars(kv.Value))
                throw new ArgumentException($"Header {kv.Key} contains control characters.", nameof(signedHeaders));
            req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }

        if (body is { Length: > 0 })
        {
            var content = new ByteArrayContent(body);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            req.Content = content;
        }
        return req;
    }

    public static EdgeEnrollHttpOutcome ParseEnrollResponse(
        int statusCode,
        string? responseBody,
        string? retryAfterHeader = null)
    {
        EdgeEnrollResponseDto? dto = null;
        if (!string.IsNullOrWhiteSpace(responseBody))
        {
            try
            {
                dto = JsonSerializer.Deserialize(
                    responseBody,
                    EdgeEnrollmentHttpJsonContext.Default.EdgeEnrollResponseDto);
            }
            catch (JsonException)
            {
                dto = null;
            }
        }

        int? retryAfter = dto?.RetryAfterSec is >= 0 ? dto.RetryAfterSec : null;
        if (retryAfter is null
            && !string.IsNullOrWhiteSpace(retryAfterHeader)
            && int.TryParse(retryAfterHeader.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            && parsed >= 0)
        {
            retryAfter = parsed;
        }

        if (statusCode is 200 or 201 && dto?.Ok != false)
        {
            return new EdgeEnrollHttpOutcome(
                IsSuccess: true,
                StatusCode: statusCode,
                DeviceId: dto?.DeviceId,
                Alg: dto?.Alg,
                EnrolledAtMs: dto?.EnrolledAtMs);
        }

        string fallbackError = statusCode switch
        {
            400 => "bad_request",
            401 => "unauthorized",
            403 => "forbidden",
            409 => "conflict",
            413 => "payload_too_large",
            415 => "unsupported_media_type",
            429 => "rate_limited",
            501 => "not_implemented",
            503 => "service_unavailable",
            _ => "http_error",
        };
        return new EdgeEnrollHttpOutcome(
            IsSuccess: false,
            StatusCode: statusCode,
            ErrorCode: string.IsNullOrWhiteSpace(dto?.Error) ? fallbackError : dto.Error,
            RetryAfterSec: retryAfter);
    }

    public static async Task<EdgeEnrollHttpOutcome> SendEnrollAsync(
        HttpClient httpClient,
        string baseUrl,
        string accessJwt,
        EdgeEnrollmentRequest enrollRequest,
        string? label = null,
        bool allowLoopbackHttp = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        using HttpRequestMessage req = BuildEnrollHttpRequest(
            baseUrl, accessJwt, enrollRequest, label, allowLoopbackHttp);
        using HttpResponseMessage res = await httpClient
            .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        string body = await ReadBoundedUtf8Async(res.Content, MaxResponseBodyBytes, ct).ConfigureAwait(false);
        string? retryHeader = res.Headers.TryGetValues("Retry-After", out IEnumerable<string>? vals)
            ? vals.FirstOrDefault()
            : null;
        return ParseEnrollResponse((int)res.StatusCode, body, retryHeader);
    }

    internal static async Task<string> ReadBoundedUtf8Async(
        HttpContent content,
        int maxBytes,
        CancellationToken ct)
    {
        if (content.Headers.ContentLength is long declared && declared > maxBytes)
            throw new InvalidDataException($"Edge response body exceeds {maxBytes} bytes.");
        await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buf = new byte[Math.Min(8192, maxBytes + 1)];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException($"Edge response body exceeds {maxBytes} bytes.");
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string? ValidateOptionalLabel(string? label)
    {
        if (label is null) return null;
        if (ContainsControlChars(label))
            throw new ArgumentException("Device label contains control characters.", nameof(label));
        string trimmed = label.Trim();
        if (trimmed.Length == 0) return null;
        if (trimmed.Length > MaxLabelLength)
            throw new ArgumentException($"Device label exceeds {MaxLabelLength} characters.", nameof(label));
        return trimmed;
    }

    private static bool ContainsControlChars(string s)
    {
        foreach (char c in s)
        {
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }
}
