using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record EdgeRotateDeviceRequest(
    [property: JsonPropertyName("oldDeviceId")] string OldDeviceId,
    [property: JsonPropertyName("newDeviceId")] string NewDeviceId,
    [property: JsonPropertyName("newAlg")] string NewAlg,
    [property: JsonPropertyName("newDevicePubKeyB64")] string NewDevicePubKeyB64,
    [property: JsonPropertyName("timestampMs")] long TimestampMs,
    [property: JsonPropertyName("nonceHex")] string NonceHex,
    [property: JsonPropertyName("oldPopSignatureB64Url")] string OldPopSignatureB64Url,
    [property: JsonPropertyName("newPopSignatureB64Url")] string NewPopSignatureB64Url,
    [property: JsonPropertyName("label")] string? Label = null,
    [property: JsonPropertyName("reason")] string? Reason = null);

internal sealed record EdgeRotateDeviceResponseDto(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("oldDeviceId")] string? OldDeviceId = null,
    [property: JsonPropertyName("newDeviceId")] string? NewDeviceId = null,
    [property: JsonPropertyName("alg")] string? Alg = null,
    [property: JsonPropertyName("rotatedAtMs")] long? RotatedAtMs = null,
    [property: JsonPropertyName("record")] EdgeEnrolledDeviceRecord? Record = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("retryAfterSec")] int? RetryAfterSec = null);

public sealed record EdgeRotateDeviceOutcome(
    int StatusCode,
    bool Ok,
    string? OldDeviceId = null,
    string? NewDeviceId = null,
    string? Alg = null,
    long? RotatedAtMs = null,
    EdgeEnrolledDeviceRecord? Record = null,
    string? Error = null,
    int? RetryAfterSec = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EdgeRotateDeviceRequest))]
[JsonSerializable(typeof(EdgeRotateDeviceResponseDto))]
[JsonSerializable(typeof(EdgeEnrolledDeviceRecord))]
internal sealed partial class EdgeDeviceRotationJsonContext : JsonSerializerContext;

/// <summary>
/// Canonical codec and dual-proof signer/verifier for Coval Edge POST /v1/devices/rotate
/// (coval-device-rotate-v1), supporting zero-downtime ES256 -> ES256 and ES256 -> ML-DSA-65/87 rotation.
/// </summary>
public static class EdgeDeviceRotationCodec
{
    public const string TranscriptPrefix = "coval-device-rotate-v1";
    public const int MaxLabelLength = 64;
    public const int MaxReasonLength = 128;

    public static string BuildTranscript(
        string oldDeviceId,
        string newDeviceId,
        string newAlg,
        long timestampMs,
        string nonceHex)
    {
        string normOld = ValidateHex(oldDeviceId, 64, nameof(oldDeviceId));
        string normNew = ValidateHex(newDeviceId, 64, nameof(newDeviceId));
        string normAlg = ValidateAlgorithm(newAlg, nameof(newAlg));
        if (timestampMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(timestampMs), "timestampMs must be positive.");
        string normNonce = ValidateHex(nonceHex, 32, nameof(nonceHex));
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{TranscriptPrefix}|{normOld}|{normNew}|{normAlg}|{timestampMs}|{normNonce}|{normNew}");
    }

    public static EdgeRotateDeviceRequest CreateSignedRequest(
        IIdentityKeyProvider oldKey,
        IIdentityKeyProvider newKey,
        long timestampMs,
        string? nonceHex = null,
        string? label = null,
        string? reason = null)
    {
        ArgumentNullException.ThrowIfNull(oldKey);
        ArgumentNullException.ThrowIfNull(newKey);
        if (timestampMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(timestampMs), "timestampMs must be positive.");

        string normOld = ValidateHex(oldKey.DeviceId, 64, nameof(oldKey));
        string normNew = ValidateHex(newKey.DeviceId, 64, nameof(newKey));
        if (string.Equals(normOld, normNew, StringComparison.Ordinal))
            throw new ArgumentException("New identity key must differ from old identity key.", nameof(newKey));

        string normAlg = ValidateAlgorithm(newKey.WireAlgorithm, nameof(newKey));
        byte[] newSpki = newKey.ExportSubjectPublicKeyInfo();
        string computedNewId = IdentityKeyAlgorithms.ComputeDeviceId(newSpki);
        if (!string.Equals(computedNewId, normNew, StringComparison.Ordinal))
            throw new ArgumentException("New key DeviceId does not match SHA-256(SPKI).", nameof(newKey));

        string normNonce = nonceHex is null ? GenerateNonceHex() : ValidateHex(nonceHex, 32, nameof(nonceHex));
        string? cleanLabel = ValidateOptionalText(label, MaxLabelLength, nameof(label));
        string? cleanReason = ValidateOptionalText(reason, MaxReasonLength, nameof(reason));

        string transcript = BuildTranscript(normOld, normNew, normAlg, timestampMs, normNonce);
        byte[] transcriptBytes = Encoding.UTF8.GetBytes(transcript);
        byte[] oldSig = oldKey.SignData(transcriptBytes);
        byte[] newSig = newKey.SignData(transcriptBytes);

        return ValidateRequest(new EdgeRotateDeviceRequest(
            OldDeviceId: normOld,
            NewDeviceId: normNew,
            NewAlg: normAlg,
            NewDevicePubKeyB64: Convert.ToBase64String(newSpki),
            TimestampMs: timestampMs,
            NonceHex: normNonce,
            OldPopSignatureB64Url: EncodeBase64Url(oldSig),
            NewPopSignatureB64Url: EncodeBase64Url(newSig),
            Label: cleanLabel,
            Reason: cleanReason));
    }

    public static EdgeRotateDeviceRequest ValidateRequest(EdgeRotateDeviceRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string normOld = ValidateHex(request.OldDeviceId, 64, nameof(request));
        string normNew = ValidateHex(request.NewDeviceId, 64, nameof(request));
        if (string.Equals(normOld, normNew, StringComparison.Ordinal))
            throw new ArgumentException("newDeviceId must differ from oldDeviceId.", nameof(request));

        string normAlg = ValidateAlgorithm(request.NewAlg, nameof(request));
        if (request.TimestampMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(request), "timestampMs must be positive.");
        string normNonce = ValidateHex(request.NonceHex, 32, nameof(request));

        byte[] newSpki = DecodeStrictStandardBase64(request.NewDevicePubKeyB64, nameof(request));
        if (newSpki.Length == 0)
            throw new ArgumentException("newDevicePubKeyB64 must not be empty.", nameof(request));
        string computedNewId = IdentityKeyAlgorithms.ComputeDeviceId(newSpki);
        if (!string.Equals(computedNewId, normNew, StringComparison.Ordinal))
            throw new ArgumentException("newDeviceId does not match SHA-256(newDevicePubKeyB64).", nameof(request));

        byte[] oldSig = DecodeStrictBase64Url(request.OldPopSignatureB64Url, nameof(request));
        byte[] newSig = DecodeStrictBase64Url(request.NewPopSignatureB64Url, nameof(request));
        if (oldSig.Length == 0 || newSig.Length == 0)
            throw new ArgumentException("Dual PoP signatures must not be empty.", nameof(request));
        if (string.Equals(normAlg, IdentityKeyAlgorithms.WireEs256, StringComparison.Ordinal) && newSig.Length != 64)
            throw new ArgumentException("ES256 newPopSignatureB64Url must be 64-byte IEEE P1363.", nameof(request));

        string? cleanLabel = ValidateOptionalText(request.Label, MaxLabelLength, nameof(request));
        string? cleanReason = ValidateOptionalText(request.Reason, MaxReasonLength, nameof(request));

        return request with
        {
            OldDeviceId = normOld,
            NewDeviceId = normNew,
            NewAlg = normAlg,
            NewDevicePubKeyB64 = request.NewDevicePubKeyB64.Trim(),
            NonceHex = normNonce,
            OldPopSignatureB64Url = request.OldPopSignatureB64Url.Trim(),
            NewPopSignatureB64Url = request.NewPopSignatureB64Url.Trim(),
            Label = cleanLabel,
            Reason = cleanReason,
        };
    }

    public static bool VerifyDualProof(
        EdgeRotateDeviceRequest request,
        ReadOnlySpan<byte> oldSpkiDer,
        string oldAlg,
        Func<string, byte[], byte[], byte[], bool>? pqcVerifier = null)
    {
        if (oldSpkiDer.IsEmpty) return false;
        EdgeRotateDeviceRequest normalized;
        try
        {
            normalized = ValidateRequest(request);
            ValidateAlgorithm(oldAlg, nameof(oldAlg));
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (!string.Equals(IdentityKeyAlgorithms.ComputeDeviceId(oldSpkiDer), normalized.OldDeviceId, StringComparison.Ordinal))
            return false;

        byte[] newSpki = DecodeStrictStandardBase64(normalized.NewDevicePubKeyB64, nameof(request));
        byte[] oldSig = DecodeStrictBase64Url(normalized.OldPopSignatureB64Url, nameof(request));
        byte[] newSig = DecodeStrictBase64Url(normalized.NewPopSignatureB64Url, nameof(request));
        string transcript = BuildTranscript(
            normalized.OldDeviceId,
            normalized.NewDeviceId,
            normalized.NewAlg,
            normalized.TimestampMs,
            normalized.NonceHex);
        byte[] transcriptBytes = Encoding.UTF8.GetBytes(transcript);

        return VerifySignature(oldAlg, oldSpkiDer.ToArray(), transcriptBytes, oldSig, pqcVerifier)
            && VerifySignature(normalized.NewAlg, newSpki, transcriptBytes, newSig, pqcVerifier);
    }

    private static bool VerifySignature(
        string alg,
        byte[] spkiDer,
        byte[] data,
        byte[] sig,
        Func<string, byte[], byte[], byte[], bool>? pqcVerifier)
    {
        if (string.Equals(alg, IdentityKeyAlgorithms.WireEs256, StringComparison.Ordinal))
        {
            if (sig.Length != 64) return false;
            try
            {
                using ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spkiDer, out int read);
                if (read != spkiDer.Length) return false;
                return ecdsa.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        if (pqcVerifier is null) return false;
        try
        {
            return pqcVerifier(alg, spkiDer, data, sig);
        }
        catch
        {
            return false;
        }
    }

    private static string GenerateNonceHex()
    {
        Span<byte> buf = stackalloc byte[16];
        RandomNumberGenerator.Fill(buf);
        return Convert.ToHexString(buf).ToLowerInvariant();
    }

    private static string ValidateAlgorithm(string alg, string paramName)
    {
        if (!IdentityKeyAlgorithms.TryParseWireName(alg?.Trim(), out IdentityKeyAlgorithm parsed))
            throw new ArgumentException($"Unsupported identity algorithm: {alg}", paramName);
        return IdentityKeyAlgorithms.ToWireName(parsed);
    }

    private static string ValidateHex(string value, int expectedLength, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"Expected {expectedLength}-character lowercase hex string.", paramName);
        string norm = value.Trim().ToLowerInvariant();
        if (norm.Length != expectedLength)
            throw new ArgumentException($"Expected {expectedLength} hex characters.", paramName);
        for (int i = 0; i < norm.Length; i++)
        {
            char c = norm[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                throw new ArgumentException("Value must be lowercase hexadecimal.", paramName);
        }
        return norm;
    }

    private static string? ValidateOptionalText(string? raw, int maxLength, string paramName)
    {
        if (raw is null) return null;
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (c < 0x20 || c == 0x7F)
                throw new ArgumentException("Field must not contain control characters.", paramName);
        }
        string trimmed = raw.Trim();
        if (trimmed.Length == 0) return null;
        if (trimmed.Length > maxLength)
            throw new ArgumentException($"Field must not exceed {maxLength} characters.", paramName);
        return trimmed;
    }

    private static string EncodeBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] DecodeStrictBase64Url(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Base64URL value must not be blank.", paramName);
        string trimmed = value.Trim();
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok)
                throw new ArgumentException("Invalid Base64URL character.", paramName);
        }
        int mod = trimmed.Length % 4;
        if (mod == 1) throw new ArgumentException("Invalid Base64URL length.", paramName);
        string std = trimmed.Replace('-', '+').Replace('_', '/') + (mod == 0 ? "" : new string('=', 4 - mod));
        try
        {
            return Convert.FromBase64String(std);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid Base64URL encoding.", paramName, ex);
        }
    }

    private static byte[] DecodeStrictStandardBase64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Base64 value must not be blank.", paramName);
        string trimmed = value.Trim();
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c < 0x21 || c >= 0x7F)
                throw new ArgumentException("Invalid Base64 character.", paramName);
        }
        try
        {
            return Convert.FromBase64String(trimmed);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid Base64 encoding.", paramName, ex);
        }
    }
}
