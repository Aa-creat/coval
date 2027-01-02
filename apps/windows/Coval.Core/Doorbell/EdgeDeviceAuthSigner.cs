using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record EdgeDeviceRequestHeaders(
    string DeviceId,
    string Alg,
    long TimestampMs,
    string NonceHex,
    string SignatureB64Url)
{
    public const string HeaderDeviceId = "X-Coval-Device-Id";
    public const string HeaderKeyAlg = "X-Coval-Key-Alg";
    public const string HeaderTimestamp = "X-Coval-Timestamp";
    public const string HeaderNonce = "X-Coval-Nonce";
    public const string HeaderSignature = "X-Coval-Signature";

    public Dictionary<string, string> ToHeaderDictionary() => new(StringComparer.Ordinal)
    {
        [HeaderDeviceId] = DeviceId,
        [HeaderKeyAlg] = Alg,
        [HeaderTimestamp] = TimestampMs.ToString(System.Globalization.CultureInfo.InvariantCulture),
        [HeaderNonce] = NonceHex,
        [HeaderSignature] = SignatureB64Url,
    };
}

public sealed record EdgeDeviceAuthVerifyResult(bool IsValid, string? ErrorCode = null);

/// <summary>
/// Per-device Proof-of-Possession (PoP) HTTP request signer and verifier for Coval Edge background routes
/// (/v1/wake, /v1/signal, /v1/relay/{roomId}, /v1/turn-credentials).
/// Supports ES256 (IEEE P1363) and crypto-agile PQC algorithms (ML-DSA-65, ML-DSA-87).
/// Zero-reflection and PublishTrimmed safe.
/// </summary>
public static class EdgeDeviceAuthSigner
{
    public const string TranscriptPrefix = "coval-edge-req-v1";
    public const long DefaultMaxClockSkewMs = 300_000L;

    private static readonly HashSet<string> AllowedMethods = new(StringComparer.Ordinal)
        { "GET", "POST", "PUT", "DELETE", "PATCH" };

    public static bool IsValidMethod(string? method) =>
        !string.IsNullOrEmpty(method) && AllowedMethods.Contains(method);

    public static bool IsValidPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/') return false;
        if (path.Contains("..", StringComparison.Ordinal)) return false;
        for (int i = 0; i < path.Length; i++)
        {
            char c = path[i];
            if (c <= 0x20 || c >= 0x7F || c is '?' or '#' or '\\')
                return false;
            if (c == '%')
            {
                if (i + 2 >= path.Length) return false;
                int hi = HexDigitValue(path[i + 1]);
                int lo = HexDigitValue(path[i + 2]);
                if (hi < 0 || lo < 0) return false;
                int decoded = (hi << 4) | lo;
                if (decoded <= 0x20 || decoded >= 0x7F ||
                    decoded is '.' or '/' or '\\' or '?' or '#' or '%')
                {
                    return false;
                }
                i += 2;
            }
        }
        return true;
    }

    public static string ComputeBodySha256Hex(ReadOnlySpan<byte> body)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(body, digest);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    public static string BuildCanonicalString(
        string method,
        string path,
        string deviceId,
        string alg,
        long timestampMs,
        string nonceHex,
        ReadOnlySpan<byte> body)
    {
        if (!IsValidMethod(method))
            throw new ArgumentException($"Unsupported HTTP method: {method}", nameof(method));
        if (!IsValidPath(path))
            throw new ArgumentException($"Invalid Edge request path: {path}", nameof(path));
        if (!IsLowerHex(deviceId, 64))
            throw new ArgumentException("deviceId must be 64 lowercase hex characters.", nameof(deviceId));
        if (!EdgeEnrollmentCodec.IsSupportedAlgorithm(alg))
            throw new ArgumentException($"Unsupported algorithm: {alg}", nameof(alg));
        if (timestampMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(timestampMs), "timestampMs must be positive.");
        if (!IsLowerHex(nonceHex, 32))
            throw new ArgumentException("nonceHex must be 32 lowercase hex characters.", nameof(nonceHex));

        string bodyHash = ComputeBodySha256Hex(body);
        return string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"{TranscriptPrefix}\n{method}\n{path}\n{deviceId}\n{alg}\n{timestampMs}\n{nonceHex}\n{bodyHash}");
    }

    public static EdgeDeviceRequestHeaders Sign(
        IIdentityKeyProvider identity,
        string method,
        string path,
        ReadOnlySpan<byte> body,
        long timestampMs,
        string? nonceHex = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        string alg = identity.WireAlgorithm;
        if (!EdgeEnrollmentCodec.IsSupportedAlgorithm(alg))
            throw new ArgumentException($"Unsupported algorithm: {alg}", nameof(identity));

        byte[] spki = identity.ExportSubjectPublicKeyInfo();
        string deviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spki);
        if (!string.Equals(deviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new ArgumentException("Identity provider DeviceId does not match SHA-256(SPKI).", nameof(identity));

        string nonce = nonceHex ?? GenerateNonceHex();
        string canonical = BuildCanonicalString(
            method, path, deviceId, alg, timestampMs, nonce, body);
        byte[] sig = identity.SignData(Encoding.UTF8.GetBytes(canonical));
        if (sig is null || sig.Length == 0)
            throw new CryptographicException("Identity provider returned an empty PoP request signature.");

        return new EdgeDeviceRequestHeaders(
            deviceId,
            alg,
            timestampMs,
            nonce,
            ToBase64Url(sig));
    }

    public static EdgeDeviceRequestHeaders SignEs256(
        ECDsa key,
        string method,
        string path,
        ReadOnlySpan<byte> body,
        long timestampMs,
        string? nonceHex = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var provider = new EcdsaP256IdentityKeyProvider(key, ownsKey: false);
        return Sign(provider, method, path, body, timestampMs, nonceHex);
    }

    public static EdgeDeviceAuthVerifyResult Verify(
        EdgeDeviceRequestHeaders headers,
        string method,
        string path,
        ReadOnlySpan<byte> body,
        ReadOnlySpan<byte> expectedSpkiBytes,
        long nowMs,
        long maxClockSkewMs = DefaultMaxClockSkewMs,
        Func<string, byte[], byte[], byte[], bool>? pqcVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(headers);
        if (!IsValidMethod(method))
            return new EdgeDeviceAuthVerifyResult(false, "invalid_method");
        if (!IsValidPath(path))
            return new EdgeDeviceAuthVerifyResult(false, "invalid_path");
        if (!IsLowerHex(headers.DeviceId, 64))
            return new EdgeDeviceAuthVerifyResult(false, "invalid_device_id");
        if (!EdgeEnrollmentCodec.IsSupportedAlgorithm(headers.Alg))
            return new EdgeDeviceAuthVerifyResult(false, "unsupported_algorithm");
        if (!IsLowerHex(headers.NonceHex, 32))
            return new EdgeDeviceAuthVerifyResult(false, "invalid_nonce");
        if (maxClockSkewMs < 0 || headers.TimestampMs <= 0)
            return new EdgeDeviceAuthVerifyResult(false, "timestamp_out_of_window");
        ulong skewDiff = nowMs >= headers.TimestampMs
            ? unchecked((ulong)nowMs - (ulong)headers.TimestampMs)
            : unchecked((ulong)headers.TimestampMs - (ulong)nowMs);
        if (skewDiff > (ulong)maxClockSkewMs)
            return new EdgeDeviceAuthVerifyResult(false, "timestamp_out_of_window");
        if (expectedSpkiBytes.IsEmpty)
            return new EdgeDeviceAuthVerifyResult(false, "invalid_public_key");

        string expectedDeviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(expectedSpkiBytes);
        if (!FixedTimeEqualsAscii(expectedDeviceId, headers.DeviceId))
            return new EdgeDeviceAuthVerifyResult(false, "device_id_mismatch");

        if (!TryFromBase64Url(headers.SignatureB64Url, out byte[] sigBytes) || sigBytes.Length == 0)
            return new EdgeDeviceAuthVerifyResult(false, "invalid_signature_encoding");

        byte[] canonicalBytes = Encoding.UTF8.GetBytes(
            BuildCanonicalString(method, path, headers.DeviceId, headers.Alg, headers.TimestampMs, headers.NonceHex, body));

        if (headers.Alg == EdgeEnrollmentCodec.AlgEs256)
        {
            if (sigBytes.Length != 64)
                return new EdgeDeviceAuthVerifyResult(false, "invalid_es256_signature_length");
            try
            {
                using ECDsa pubKey = ECDsa.Create();
                pubKey.ImportSubjectPublicKeyInfo(expectedSpkiBytes, out int bytesRead);
                if (bytesRead != expectedSpkiBytes.Length)
                    return new EdgeDeviceAuthVerifyResult(false, "invalid_public_key");
                bool ok = pubKey.VerifyData(
                    canonicalBytes,
                    sigBytes,
                    HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                return ok
                    ? new EdgeDeviceAuthVerifyResult(true)
                    : new EdgeDeviceAuthVerifyResult(false, "invalid_signature");
            }
            catch (CryptographicException)
            {
                return new EdgeDeviceAuthVerifyResult(false, "invalid_public_key");
            }
        }

        if (pqcVerifier is null)
            return new EdgeDeviceAuthVerifyResult(false, "pqc_verifier_unavailable");

        bool pqcOk = pqcVerifier(headers.Alg, expectedSpkiBytes.ToArray(), canonicalBytes, sigBytes);
        return pqcOk
            ? new EdgeDeviceAuthVerifyResult(true)
            : new EdgeDeviceAuthVerifyResult(false, "invalid_signature");
    }

    public static string GenerateNonceHex()
    {
        Span<byte> raw = stackalloc byte[16];
        RandomNumberGenerator.Fill(raw);
        return Convert.ToHexString(raw).ToLowerInvariant();
    }

    private static int HexDigitValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    private static bool IsLowerHex(string? s, int exactLen)
    {
        if (string.IsNullOrEmpty(s) || s.Length != exactLen) return false;
        foreach (char c in s)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false;
        }
        return true;
    }

    private static bool FixedTimeEqualsAscii(string a, string b)
    {
        byte[] ba = Encoding.ASCII.GetBytes(a);
        byte[] bb = Encoding.ASCII.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool TryFromBase64Url(string? input, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(input)) return false;
        foreach (char c in input)
        {
            bool ok = (c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') ||
                      c is '-' or '_';
            if (!ok) return false;
        }
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 1) return false;
        if (mod > 0) padded += new string('=', 4 - mod);
        try
        {
            byte[] decoded = Convert.FromBase64String(padded);
            if (!string.Equals(ToBase64Url(decoded), input, StringComparison.Ordinal))
                return false;
            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
