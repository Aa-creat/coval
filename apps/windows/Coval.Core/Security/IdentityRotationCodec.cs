using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Security;

/// <summary>
/// Signed payload endorsing a seamless device identity key rotation (e.g., ES256 -> ML-DSA-65/87)
/// per spec/protocol.md §1.1 without requiring manual re-pairing.
/// </summary>
public sealed record IdentityRotationPayload(
    string OldDeviceId,
    string NewDeviceId,
    string OldAlg,
    string NewAlg,
    string NewSpkiBase64Url,
    long IssuedAtMs,
    string NonceHex,
    string EndorsementSigBase64Url,
    string NewKeyPopSigBase64Url);

public sealed record IdentityRotationVerificationResult(
    bool IsValid,
    string? ErrorCode,
    string? OldDeviceId = null,
    string? NewDeviceId = null,
    string? NewAlg = null);

public delegate bool IdentitySignatureVerifier(string alg, byte[] spkiDer, byte[] message, byte[] signature);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(IdentityRotationPayload))]
internal sealed partial class IdentityRotationJsonContext : JsonSerializerContext;

public static class IdentityRotationCodec
{
    public const string AlgEs256 = "ES256";
    public const string AlgMlDsa65 = "ML-DSA-65";
    public const string AlgMlDsa87 = "ML-DSA-87";
    public const long DefaultMaxSkewMs = 300_000;

    public static bool IsSupportedAlg(string? alg) =>
        alg is AlgEs256 or AlgMlDsa65 or AlgMlDsa87;

    public static string ComputeDeviceId(ReadOnlySpan<byte> spkiDer) =>
        Convert.ToHexStringLower(SHA256.HashData(spkiDer));

    public static byte[] BuildCanonicalMessage(
        string oldDeviceId,
        string newDeviceId,
        string oldAlg,
        string newAlg,
        string newSpkiBase64Url,
        long issuedAtMs,
        string nonceHex) =>
        Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"coval-id-rotate-v1|{oldDeviceId}|{newDeviceId}|{oldAlg}|{newAlg}|{newSpkiBase64Url}|{issuedAtMs}|{nonceHex}"));

    public static IdentityRotationPayload CreateSignedEs256Rotation(
        ECDsa oldKey,
        ECDsa newKey,
        long issuedAtMs,
        string nonceHex)
    {
        ArgumentNullException.ThrowIfNull(oldKey);
        ArgumentNullException.ThrowIfNull(newKey);
        if (!IsValidNonceHex(nonceHex)) throw new ArgumentException("Invalid nonceHex.", nameof(nonceHex));

        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        byte[] newSpki = newKey.ExportSubjectPublicKeyInfo();
        string oldId = ComputeDeviceId(oldSpki);
        string newId = ComputeDeviceId(newSpki);
        if (string.Equals(oldId, newId, StringComparison.Ordinal))
            throw new ArgumentException("New identity key must differ from old identity key.", nameof(newKey));

        string newSpkiB64 = EncodeBase64Url(newSpki);
        byte[] msg = BuildCanonicalMessage(oldId, newId, AlgEs256, AlgEs256, newSpkiB64, issuedAtMs, nonceHex);
        byte[] oldSig = oldKey.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        byte[] newSig = newKey.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return new IdentityRotationPayload(
            oldId,
            newId,
            AlgEs256,
            AlgEs256,
            newSpkiB64,
            issuedAtMs,
            nonceHex,
            EncodeBase64Url(oldSig),
            EncodeBase64Url(newSig));
    }

    public static IdentityRotationVerificationResult Verify(
        IdentityRotationPayload payload,
        ReadOnlySpan<byte> oldSpkiDer,
        long nowMs,
        long maxSkewMs = DefaultMaxSkewMs,
        IdentitySignatureVerifier? customVerifier = null)
    {
        if (payload is null) return Fail("null_payload");
        if (!IsSupportedAlg(payload.OldAlg) || !IsSupportedAlg(payload.NewAlg)) return Fail("unsupported_alg");
        if (!IsHex64Lower(payload.OldDeviceId) || !IsHex64Lower(payload.NewDeviceId)) return Fail("invalid_device_id");
        if (string.Equals(payload.OldDeviceId, payload.NewDeviceId, StringComparison.Ordinal)) return Fail("same_device_id");
        if (!IsValidNonceHex(payload.NonceHex)) return Fail("invalid_nonce");
        if (maxSkewMs < 0) return Fail("invalid_skew_window");

        ulong skew = nowMs >= payload.IssuedAtMs
            ? unchecked((ulong)nowMs - (ulong)payload.IssuedAtMs)
            : unchecked((ulong)payload.IssuedAtMs - (ulong)nowMs);
        if (skew > (ulong)maxSkewMs) return Fail("clock_skew_exceeded");

        if (oldSpkiDer.IsEmpty || !string.Equals(ComputeDeviceId(oldSpkiDer), payload.OldDeviceId, StringComparison.Ordinal))
            return Fail("old_spki_mismatch");

        if (!TryDecodeBase64UrlStrict(payload.NewSpkiBase64Url, out byte[] newSpkiDer) || newSpkiDer.Length == 0)
            return Fail("invalid_new_spki");
        if (!string.Equals(ComputeDeviceId(newSpkiDer), payload.NewDeviceId, StringComparison.Ordinal))
            return Fail("new_spki_mismatch");

        if (!TryDecodeBase64UrlStrict(payload.EndorsementSigBase64Url, out byte[] oldSig) || oldSig.Length == 0)
            return Fail("invalid_endorsement_sig");
        if (!TryDecodeBase64UrlStrict(payload.NewKeyPopSigBase64Url, out byte[] newSig) || newSig.Length == 0)
            return Fail("invalid_new_key_pop_sig");

        byte[] msg = BuildCanonicalMessage(
            payload.OldDeviceId,
            payload.NewDeviceId,
            payload.OldAlg,
            payload.NewAlg,
            payload.NewSpkiBase64Url,
            payload.IssuedAtMs,
            payload.NonceHex);

        if (!VerifySignature(payload.OldAlg, oldSpkiDer.ToArray(), msg, oldSig, customVerifier))
            return Fail("endorsement_sig_failed");
        if (!VerifySignature(payload.NewAlg, newSpkiDer, msg, newSig, customVerifier))
            return Fail("new_key_pop_failed");

        return new IdentityRotationVerificationResult(true, null, payload.OldDeviceId, payload.NewDeviceId, payload.NewAlg);
    }

    public static string ToJson(IdentityRotationPayload payload) =>
        JsonSerializer.Serialize(payload, IdentityRotationJsonContext.Default.IdentityRotationPayload);

    public static IdentityRotationPayload? FromJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            return JsonSerializer.Deserialize(json, IdentityRotationJsonContext.Default.IdentityRotationPayload);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static string EncodeBase64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecodeBase64UrlStrict(string? input, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(input)) return false;
        if (input.Length % 4 == 1) return false;
        foreach (char c in input)
        {
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c is '-' or '_';
            if (!ok) return false;
        }
        string padded = input.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            _ => padded
        };
        try
        {
            bytes = Convert.FromBase64String(padded);
            if (!string.Equals(EncodeBase64Url(bytes), input, StringComparison.Ordinal))
            {
                bytes = [];
                return false;
            }
            return true;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }

    private static bool VerifySignature(
        string alg,
        byte[] spkiDer,
        byte[] message,
        byte[] signature,
        IdentitySignatureVerifier? customVerifier)
    {
        if (alg == AlgEs256)
        {
            if (signature.Length != 64) return false;
            try
            {
                using ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spkiDer, out int read);
                if (read != spkiDer.Length) return false;
                return ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }
        return customVerifier is not null && customVerifier(alg, spkiDer, message, signature);
    }

    private static bool IsHex64Lower(string? value)
    {
        if (value is null || value.Length != 64) return false;
        foreach (char c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static bool IsValidNonceHex(string? value)
    {
        if (value is null || value.Length < 32 || value.Length > 128 || (value.Length & 1) != 0) return false;
        foreach (char c in value)
        {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    private static IdentityRotationVerificationResult Fail(string code) => new(false, code);
}
