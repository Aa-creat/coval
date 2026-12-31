using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Doorbell;

public enum EdgeAccessCallbackStatus
{
    Ok = 0,
    Expired = 1,
    ReplayDetected = 2,
    InvalidRedirectUri = 3,
    StateMismatch = 4,
    MissingCode = 5,
    ProviderError = 6,
}

public sealed record EdgeAccessCallbackResult(
    EdgeAccessCallbackStatus Status,
    string? AuthorizationCode = null,
    string? CodeVerifier = null,
    string? RedirectUri = null,
    string? ErrorCode = null,
    string? ErrorDescription = null)
{
    public bool IsSuccess => Status == EdgeAccessCallbackStatus.Ok;
}

/// <summary>
/// RFC 7636 PKCE (S256) + CSRF state browser enrollment flow for Cloudflare Access edge onboarding.
/// Supports Windows loopback callbacks (<c>http://127.0.0.1:&lt;port&gt;/cb</c>) and Android App Links
/// (<c>coval://edge-enroll</c>) with monotonic TTL and atomic single-use replay protection.
/// </summary>
public static class EdgeAccessAuthFlow
{
    public const string AndroidAppLinkRedirectUri = "coval://edge-enroll";
    public const string EnrollStartPath = "/v1/auth/enroll/start";
    public const long DefaultSessionTtlMs = 300_000;
    public const int DefaultEntropyBytes = 32;
    private const int MinVerifierLength = 43;
    private const int MaxVerifierLength = 128;
    private const int MaxAuthCodeLength = 2048;

    private static readonly HashSet<string> UniqueQueryKeys = new(StringComparer.Ordinal)
        { "state", "code", "error", "error_description" };

    public static string BuildWindowsLoopbackRedirectUri(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "Loopback port must be in 1..65535.");
        return $"http://127.0.0.1:{port}/cb";
    }

    public static string GenerateCodeVerifier(int entropyBytes = DefaultEntropyBytes)
    {
        if (entropyBytes is < 32 or > 96)
            throw new ArgumentOutOfRangeException(nameof(entropyBytes), "Entropy bytes must be in 32..96.");
        byte[] raw = RandomNumberGenerator.GetBytes(entropyBytes);
        return ToBase64Url(raw);
    }

    public static string GenerateState(int entropyBytes = DefaultEntropyBytes)
    {
        if (entropyBytes is < 16 or > 64)
            throw new ArgumentOutOfRangeException(nameof(entropyBytes), "State entropy bytes must be in 16..64.");
        byte[] raw = RandomNumberGenerator.GetBytes(entropyBytes);
        return ToBase64Url(raw);
    }

    public static bool IsValidCodeVerifier(string? codeVerifier)
    {
        if (string.IsNullOrEmpty(codeVerifier) ||
            codeVerifier.Length < MinVerifierLength ||
            codeVerifier.Length > MaxVerifierLength)
            return false;

        foreach (char c in codeVerifier)
        {
            bool ok = (c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') ||
                      c is '-' or '.' or '_' or '~';
            if (!ok) return false;
        }
        return true;
    }

    public static string ComputeCodeChallengeS256(string codeVerifier)
    {
        if (!IsValidCodeVerifier(codeVerifier))
            throw new ArgumentException("Code verifier does not conform to RFC 7636.", nameof(codeVerifier));
        byte[] ascii = Encoding.ASCII.GetBytes(codeVerifier);
        byte[] hash = SHA256.HashData(ascii);
        return ToBase64Url(hash);
    }

    public static string BuildAuthorizeUrl(
        string edgeBaseUrl,
        string redirectUri,
        string state,
        string codeChallenge,
        string? deviceId = null)
    {
        if (string.IsNullOrWhiteSpace(edgeBaseUrl) ||
            !Uri.TryCreate(edgeBaseUrl, UriKind.Absolute, out Uri? baseUri) ||
            !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(baseUri.Host) ||
            !string.IsNullOrEmpty(baseUri.UserInfo) ||
            !string.IsNullOrEmpty(baseUri.Query) ||
            !string.IsNullOrEmpty(baseUri.Fragment) ||
            !(string.IsNullOrEmpty(baseUri.AbsolutePath) || baseUri.AbsolutePath == "/") ||
            !IsRawRootPath(edgeBaseUrl))
        {
            throw new ArgumentException("Edge base URL must be a valid HTTPS root origin without userinfo, path, query, or fragment.", nameof(edgeBaseUrl));
        }

        if (!IsAllowedRedirectUri(redirectUri))
            throw new ArgumentException("Redirect URI must be http://127.0.0.1:<port>/cb or coval://edge-enroll.", nameof(redirectUri));
        if (string.IsNullOrWhiteSpace(state))
            throw new ArgumentException("State must not be empty.", nameof(state));
        if (string.IsNullOrWhiteSpace(codeChallenge))
            throw new ArgumentException("Code challenge must not be empty.", nameof(codeChallenge));

        string origin = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        var sb = new StringBuilder();
        sb.Append(origin).Append(EnrollStartPath)
          .Append("?response_type=code")
          .Append("&redirect_uri=").Append(Uri.EscapeDataString(redirectUri))
          .Append("&state=").Append(Uri.EscapeDataString(state))
          .Append("&code_challenge=").Append(Uri.EscapeDataString(codeChallenge))
          .Append("&code_challenge_method=S256");

        if (!string.IsNullOrWhiteSpace(deviceId))
            sb.Append("&device_id=").Append(Uri.EscapeDataString(deviceId.Trim()));

        return sb.ToString();
    }

    public static EdgeAccessAuthSession CreateSession(
        string edgeBaseUrl,
        string redirectUri,
        long nowMonoMs,
        long ttlMs = DefaultSessionTtlMs,
        string? deviceId = null)
    {
        if (ttlMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(ttlMs), "Session TTL must be positive.");

        string verifier = GenerateCodeVerifier();
        string challenge = ComputeCodeChallengeS256(verifier);
        string state = GenerateState();
        string authorizeUrl = BuildAuthorizeUrl(edgeBaseUrl, redirectUri, state, challenge, deviceId);
        return new EdgeAccessAuthSession(
            edgeBaseUrl,
            redirectUri,
            state,
            verifier,
            challenge,
            authorizeUrl,
            nowMonoMs,
            nowMonoMs + ttlMs);
    }

    public static bool IsAllowedRedirectUri(string? redirectUri)
    {
        if (string.IsNullOrWhiteSpace(redirectUri) ||
            !Uri.TryCreate(redirectUri, UriKind.Absolute, out Uri? uri) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment))
            return false;

        string rawPath = ExtractRawPath(redirectUri);
        if (rawPath.Contains("..", StringComparison.Ordinal)) return false;

        if (string.Equals(uri.Scheme, "coval", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(uri.Host, "edge-enroll", StringComparison.OrdinalIgnoreCase) &&
            uri.Port == -1 &&
            (string.IsNullOrEmpty(rawPath) || rawPath == "/"))
            return true;

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) &&
            uri.Port is >= 1 and <= 65535 &&
            string.Equals(rawPath, "/cb", StringComparison.Ordinal))
            return true;

        return false;
    }

    internal static bool FixedTimeEqualsUtf8(string a, string b)
    {
        byte[] ba = Encoding.UTF8.GetBytes(a);
        byte[] bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    internal static bool TryParseQueryString(string query, out Dictionary<string, string> map)
    {
        map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(query)) return true;
        string trimmed = query[0] == '?' ? query[1..] : query;
        foreach (string part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string rawKey = eq < 0 ? part : part[..eq];
            string rawVal = eq < 0 ? string.Empty : part[(eq + 1)..];
            if (!TryUnescapeFormComponent(rawKey, out string key) || !TryUnescapeFormComponent(rawVal, out string val))
                return false;
            if (UniqueQueryKeys.Contains(key) && map.ContainsKey(key))
                return false;
            map[key] = val;
        }
        return true;
    }

    internal static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static bool MatchesRedirectTarget(Uri expected, string expectedRaw, Uri actual, string actualRaw)
    {
        if (!string.IsNullOrEmpty(actual.UserInfo) || !string.IsNullOrEmpty(actual.Fragment))
            return false;
        string expectedPath = ExtractRawPath(expectedRaw);
        string actualPath = ExtractRawPath(actualRaw);
        if (actualPath.Contains("..", StringComparison.Ordinal))
            return false;
        return string.Equals(expected.Scheme, actual.Scheme, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(expected.Host, actual.Host, StringComparison.OrdinalIgnoreCase) &&
               expected.Port == actual.Port &&
               string.Equals(expectedPath, actualPath, StringComparison.Ordinal);
    }

    internal static bool IsValidAuthCode(string? code) =>
        !string.IsNullOrWhiteSpace(code) && code.Length <= MaxAuthCodeLength;

    private static bool IsRawRootPath(string rawUri)
    {
        string path = ExtractRawPath(rawUri);
        return string.IsNullOrEmpty(path) || path == "/";
    }

    private static string ExtractRawPath(string rawUri)
    {
        int schemeEnd = rawUri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0) return string.Empty;
        int authorityStart = schemeEnd + 3;
        int queryOrFrag = rawUri.IndexOfAny(['?', '#'], authorityStart);
        int end = queryOrFrag < 0 ? rawUri.Length : queryOrFrag;
        int pathStart = rawUri.IndexOf('/', authorityStart, end - authorityStart);
        return pathStart < 0 ? string.Empty : rawUri[pathStart..end];
    }

    internal static string ExtractRawQuery(string rawUri)
    {
        int q = rawUri.IndexOf('?');
        if (q < 0) return string.Empty;
        int f = rawUri.IndexOf('#', q + 1);
        return f < 0 ? rawUri[q..] : rawUri[q..f];
    }

    private static bool TryUnescapeFormComponent(string raw, out string decoded)
    {
        decoded = string.Empty;
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '%')
            {
                if (i + 2 >= raw.Length || !Uri.IsHexDigit(raw[i + 1]) || !Uri.IsHexDigit(raw[i + 2]))
                    return false;
                i += 2;
            }
        }
        try
        {
            decoded = Uri.UnescapeDataString(raw.Replace('+', ' '));
            return true;
        }
        catch (UriFormatException)
        {
            return false;
        }
    }
}

public sealed class EdgeAccessAuthSession
{
    private readonly Uri _expectedRedirect;
    private int _consumed;

    public string EdgeBaseUrl { get; }
    public string RedirectUri { get; }
    public string State { get; }
    public string CodeVerifier { get; }
    public string CodeChallenge { get; }
    public string AuthorizeUrl { get; }
    public long CreatedAtMonoMs { get; }
    public long ExpiresAtMonoMs { get; }
    public bool IsConsumed => Volatile.Read(ref _consumed) != 0;

    internal EdgeAccessAuthSession(
        string edgeBaseUrl,
        string redirectUri,
        string state,
        string codeVerifier,
        string codeChallenge,
        string authorizeUrl,
        long createdAtMonoMs,
        long expiresAtMonoMs)
    {
        EdgeBaseUrl = edgeBaseUrl;
        RedirectUri = redirectUri;
        State = state;
        CodeVerifier = codeVerifier;
        CodeChallenge = codeChallenge;
        AuthorizeUrl = authorizeUrl;
        CreatedAtMonoMs = createdAtMonoMs;
        ExpiresAtMonoMs = expiresAtMonoMs;
        _expectedRedirect = new Uri(redirectUri, UriKind.Absolute);
    }

    public EdgeAccessCallbackResult ValidateAndConsumeCallback(string callbackUri, long nowMonoMs)
    {
        if (IsConsumed)
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.ReplayDetected);

        if (nowMonoMs > ExpiresAtMonoMs)
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.Expired);

        if (string.IsNullOrWhiteSpace(callbackUri) ||
            !Uri.TryCreate(callbackUri, UriKind.Absolute, out Uri? actualUri) ||
            !EdgeAccessAuthFlow.MatchesRedirectTarget(_expectedRedirect, RedirectUri, actualUri, callbackUri))
        {
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.InvalidRedirectUri);
        }

        if (!EdgeAccessAuthFlow.TryParseQueryString(EdgeAccessAuthFlow.ExtractRawQuery(callbackUri), out Dictionary<string, string> query))
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.InvalidRedirectUri);

        if (!query.TryGetValue("state", out string? actualState) ||
            !EdgeAccessAuthFlow.FixedTimeEqualsUtf8(State, actualState))
        {
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.StateMismatch);
        }

        if (query.TryGetValue("error", out string? errorCode) && !string.IsNullOrWhiteSpace(errorCode))
        {
            if (Interlocked.Exchange(ref _consumed, 1) != 0)
                return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.ReplayDetected);
            query.TryGetValue("error_description", out string? desc);
            return new EdgeAccessCallbackResult(
                EdgeAccessCallbackStatus.ProviderError,
                ErrorCode: errorCode,
                ErrorDescription: desc);
        }

        if (!query.TryGetValue("code", out string? code) || !EdgeAccessAuthFlow.IsValidAuthCode(code))
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.MissingCode);

        if (Interlocked.Exchange(ref _consumed, 1) != 0)
            return new EdgeAccessCallbackResult(EdgeAccessCallbackStatus.ReplayDetected);

        return new EdgeAccessCallbackResult(
            EdgeAccessCallbackStatus.Ok,
            AuthorizationCode: code,
            CodeVerifier: CodeVerifier,
            RedirectUri: RedirectUri);
    }
}
