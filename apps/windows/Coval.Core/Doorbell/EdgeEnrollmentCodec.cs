using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record EdgeEnrollmentRequest(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("devicePubKeyB64")] string DevicePubKeyB64,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("popSignatureB64Url")] string PopSignatureB64Url);

public sealed record DeviceEdgeCert(
    [property: JsonPropertyName("deviceId")] string DeviceId,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("devicePubKeyB64")] string DevicePubKeyB64,
    [property: JsonPropertyName("issuedAtMs")] long IssuedAtMs,
    [property: JsonPropertyName("expiresAtMs")] long ExpiresAtMs,
    [property: JsonPropertyName("issuerSigB64Url")] string IssuerSigB64Url)
{
    public bool IsExpired(long nowMs) => nowMs >= ExpiresAtMs;
}

public sealed record EdgeEnrollmentVerifyResult(bool IsValid, int SuggestedHttpStatus, string? ErrorCode);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeEnrollmentRequest))]
[JsonSerializable(typeof(DeviceEdgeCert))]
internal sealed partial class EdgeEnrollmentJsonContext : JsonSerializerContext;

/// <summary>
/// Cross-platform codec and Proof-of-Possession (PoP) signer/verifier for POST /v1/enroll
/// per spec/edge-doorbell.md §2.5 with PQC algorithm agility (ES256, ML-DSA-65, ML-DSA-87).
/// Zero-reflection and PublishTrimmed safe.
/// </summary>
public static class EdgeEnrollmentCodec
{
    public const string TranscriptPrefix = "coval-enroll-v5";
    public const string AlgEs256 = "ES256";
    public const string AlgMlDsa65 = "ML-DSA-65";
    public const string AlgMlDsa87 = "ML-DSA-87";
    public const long DefaultMaxClockSkewMs = 60_000L;

    public static bool IsSupportedAlgorithm(string? alg) =>
        alg is AlgEs256 or AlgMlDsa65 or AlgMlDsa87;

    public static string ComputeDeviceIdFromSpki(ReadOnlySpan<byte> spkiBytes)
    {
        if (spkiBytes.IsEmpty) throw new ArgumentException("SPKI bytes cannot be empty.", nameof(spkiBytes));
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(spkiBytes, hash);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string BuildEnrollTranscriptString(
        string deviceId,
        string alg,
        long timestampMs,
        string nonceHex,
        ReadOnlySpan<byte> spkiBytes)
    {
        if (!IsLowerHex(deviceId, 64))
            throw new ArgumentException("deviceId must be 64 lowercase hex characters.", nameof(deviceId));
        if (!IsSupportedAlgorithm(alg))
            throw new ArgumentException($"Unsupported enrollment algorithm: {alg}", nameof(alg));
        if (!IsLowerHex(nonceHex, 32))
            throw new ArgumentException("nonceHex must be 32 lowercase hex characters.", nameof(nonceHex));

        string spkiSha256Hex = ComputeDeviceIdFromSpki(spkiBytes);
        return $"{TranscriptPrefix}|{deviceId}|{alg}|{timestampMs}|{nonceHex}|{spkiSha256Hex}";
    }

    public static byte[] BuildEnrollTranscriptBytes(
        string deviceId,
        string alg,
        long timestampMs,
        string nonceHex,
        ReadOnlySpan<byte> spkiBytes) =>
        Encoding.UTF8.GetBytes(BuildEnrollTranscriptString(deviceId, alg, timestampMs, nonceHex, spkiBytes));

    public static EdgeEnrollmentRequest CreateEnrollRequest(
        IIdentityKeyProvider identity,
        long timestampMs,
        string? nonceHex = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        string alg = identity.WireAlgorithm;
        if (!IsSupportedAlgorithm(alg))
            throw new ArgumentException($"Unsupported enrollment algorithm: {alg}", nameof(identity));

        byte[] spkiBytes = identity.ExportSubjectPublicKeyInfo();
        string deviceId = ComputeDeviceIdFromSpki(spkiBytes);
        if (!string.Equals(deviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new ArgumentException("Identity provider DeviceId does not match SHA-256(SPKI).", nameof(identity));

        string resolvedNonce = string.IsNullOrEmpty(nonceHex)
            ? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()
            : nonceHex.ToLowerInvariant();

        byte[] transcript = BuildEnrollTranscriptBytes(deviceId, alg, timestampMs, resolvedNonce, spkiBytes);
        byte[] sig = identity.SignData(transcript);
        if (sig is null || sig.Length == 0)
            throw new CryptographicException("Identity provider returned an empty enrollment PoP signature.");

        return new EdgeEnrollmentRequest(
            DeviceId: deviceId,
            Alg: alg,
            DevicePubKeyB64: Convert.ToBase64String(spkiBytes),
            TimestampMs: timestampMs,
            NonceHex: resolvedNonce,
            PopSignatureB64Url: Base64UrlEncode(sig));
    }

    public static EdgeEnrollmentRequest CreateEs256EnrollRequest(
        ECDsa key,
        long timestampMs,
        string? nonceHex = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var provider = new EcdsaP256IdentityKeyProvider(key, ownsKey: false);
        return CreateEnrollRequest(provider, timestampMs, nonceHex);
    }

    public static EdgeEnrollmentVerifyResult VerifyEnrollRequest(
        EdgeEnrollmentRequest? request,
        long nowMs,
        long maxClockSkewMs = DefaultMaxClockSkewMs,
        Func<string, byte[], byte[], byte[], bool>? customVerifier = null)
    {
        if (request is null)
            return new EdgeEnrollmentVerifyResult(false, 400, "malformed_request");

        string alg = string.IsNullOrEmpty(request.Alg) ? AlgEs256 : request.Alg;
        if (!IsSupportedAlgorithm(alg))
            return new EdgeEnrollmentVerifyResult(false, 400, "unsupported_alg");
        if (!IsLowerHex(request.DeviceId, 64) || !IsLowerHex(request.NonceHex, 32))
            return new EdgeEnrollmentVerifyResult(false, 400, "invalid_field_format");

        if (!TryDecodeBase64OrUrl(request.DevicePubKeyB64, out byte[] spkiBytes) || spkiBytes.Length == 0)
            return new EdgeEnrollmentVerifyResult(false, 400, "invalid_pubkey_encoding");
        if (!TryBase64UrlDecode(request.PopSignatureB64Url, out byte[] sigBytes) || sigBytes.Length == 0)
            return new EdgeEnrollmentVerifyResult(false, 400, "invalid_signature_encoding");

        if (!IsWithinClockSkew(nowMs, request.TimestampMs, maxClockSkewMs))
            return new EdgeEnrollmentVerifyResult(false, 409, "timestamp_out_of_window");

        string expectedDeviceId = ComputeDeviceIdFromSpki(spkiBytes);
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(expectedDeviceId),
                Encoding.ASCII.GetBytes(request.DeviceId)))
        {
            return new EdgeEnrollmentVerifyResult(false, 403, "device_id_mismatch");
        }

        byte[] transcript = BuildEnrollTranscriptBytes(
            request.DeviceId, alg, request.TimestampMs, request.NonceHex, spkiBytes);

        if (alg == AlgEs256)
        {
            if (sigBytes.Length != 64)
                return new EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid");
            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out int bytesRead);
                if (bytesRead != spkiBytes.Length || ecdsa.KeySize != 256)
                    return new EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid");
                bool ok = ecdsa.VerifyData(
                    transcript, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                return ok
                    ? new EdgeEnrollmentVerifyResult(true, 200, null)
                    : new EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid");
            }
            catch (CryptographicException)
            {
                return new EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid");
            }
        }

        if (customVerifier is null)
            return new EdgeEnrollmentVerifyResult(false, 403, "verifier_unavailable");

        bool pqcOk = customVerifier(alg, spkiBytes, transcript, sigBytes);
        return pqcOk
            ? new EdgeEnrollmentVerifyResult(true, 200, null)
            : new EdgeEnrollmentVerifyResult(false, 403, "pop_signature_invalid");
    }

    public static bool ValidateCertStructure(DeviceEdgeCert? cert)
    {
        if (cert is null) return false;
        if (!IsLowerHex(cert.DeviceId, 64) || !IsSupportedAlgorithm(cert.Alg)) return false;
        if (cert.ExpiresAtMs <= cert.IssuedAtMs) return false;
        if (!TryDecodeBase64OrUrl(cert.DevicePubKeyB64, out byte[] spki) || spki.Length == 0) return false;
        if (!TryBase64UrlDecode(cert.IssuerSigB64Url, out byte[] sig) || sig.Length == 0) return false;
        return ComputeDeviceIdFromSpki(spki) == cert.DeviceId;
    }

    public static string SerializeRequest(EdgeEnrollmentRequest request) =>
        JsonSerializer.Serialize(request, EdgeEnrollmentJsonContext.Default.EdgeEnrollmentRequest);

    public static EdgeEnrollmentRequest? DeserializeRequest(string json) =>
        JsonSerializer.Deserialize(json, EdgeEnrollmentJsonContext.Default.EdgeEnrollmentRequest);

    public static string SerializeCert(DeviceEdgeCert cert) =>
        JsonSerializer.Serialize(cert, EdgeEnrollmentJsonContext.Default.DeviceEdgeCert);

    public static DeviceEdgeCert? DeserializeCert(string json) =>
        JsonSerializer.Deserialize(json, EdgeEnrollmentJsonContext.Default.DeviceEdgeCert);

    public static string Base64UrlEncode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecodeBase64OrUrl(string? encoded, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(encoded)) return false;
        if (TryStandardBase64Decode(encoded, out bytes)) return true;
        return TryBase64UrlDecode(encoded, out bytes);
    }

    public static bool TryStandardBase64Decode(string? encoded, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(encoded) || encoded.Length % 4 != 0) return false;
        int padStart = encoded.IndexOf('=');
        for (int i = 0; i < encoded.Length; i++)
        {
            char c = encoded[i];
            if (c == '=')
            {
                if (i < encoded.Length - 2) return false;
                continue;
            }
            if (padStart >= 0 && i > padStart) return false;
            bool valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
            if (!valid) return false;
        }
        try
        {
            byte[] decoded = Convert.FromBase64String(encoded);
            if (!string.Equals(Convert.ToBase64String(decoded), encoded, StringComparison.Ordinal)) return false;
            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool TryBase64UrlDecode(string? encoded, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(encoded)) return false;
        int mod = encoded.Length % 4;
        if (mod == 1) return false;
        foreach (char c in encoded)
        {
            bool valid = (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-'
                || c == '_';
            if (!valid) return false;
        }
        string padded = encoded.Replace('-', '+').Replace('_', '/') + (mod switch { 2 => "==", 3 => "=", _ => "" });
        try
        {
            bytes = Convert.FromBase64String(padded);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool IsWithinClockSkew(long nowMs, long timestampMs, long maxClockSkewMs)
    {
        if (maxClockSkewMs < 0) return false;
        ulong diff = nowMs >= timestampMs
            ? unchecked((ulong)(nowMs - timestampMs))
            : unchecked((ulong)(timestampMs - nowMs));
        return diff <= (ulong)maxClockSkewMs;
    }

    private static bool IsLowerHex(string? value, int expectedLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length != expectedLength) return false;
        foreach (char c in value)
        {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) return false;
        }
        return true;
    }
}
