using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

/// <summary>
/// Algorithm-agile caller proof builder for POST /v1/wake (HMAC-SHA256, ES256, ML-DSA-65, ML-DSA-87)
/// per spec/edge-doorbell.md §2.2. Zero-reflection and PublishTrimmed safe.
/// </summary>
public static class EdgeWakeProofCodec
{
    public static string BuildWakeTranscript(
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex,
        string? alg = null)
    {
        string baseTranscript = $"coval-wake-v5|{targetDeviceIdHex.ToLowerInvariant()}|{timestampMs}|{nonceHex.ToLowerInvariant()}";
        return string.IsNullOrEmpty(alg) || string.Equals(alg, "HMAC-SHA256", StringComparison.Ordinal)
            ? baseTranscript
            : $"{baseTranscript}|{alg}";
    }

    public static string ComputeHmacCallerProofHex(
        string callerAuthPubHashHex,
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex)
    {
        byte[] key = Convert.FromHexString(callerAuthPubHashHex);
        byte[] msg = Encoding.UTF8.GetBytes(BuildWakeTranscript(targetDeviceIdHex, timestampMs, nonceHex));
        byte[] mac = HMACSHA256.HashData(key, msg);
        return Convert.ToHexStringLower(mac);
    }

    public static (string Alg, string CallerPubKeyB64, string CallerProofHex) ComputeAsymmetricCallerProofHex(
        IIdentityKeyProvider callerIdentity,
        string targetDeviceIdHex,
        long timestampMs,
        string nonceHex)
    {
        ArgumentNullException.ThrowIfNull(callerIdentity);
        string alg = callerIdentity.WireAlgorithm;
        if (!EdgeEnrollmentCodec.IsSupportedAlgorithm(alg))
        {
            throw new ArgumentException($"Unsupported wake proof algorithm: {alg}", nameof(callerIdentity));
        }

        byte[] spkiBytes = callerIdentity.ExportSubjectPublicKeyInfo();
        string spkiDeviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spkiBytes);
        if (!string.Equals(spkiDeviceId, callerIdentity.DeviceId, StringComparison.Ordinal))
        {
            throw new ArgumentException("Identity provider DeviceId does not match SHA-256(SPKI).", nameof(callerIdentity));
        }

        byte[] transcript = Encoding.UTF8.GetBytes(BuildWakeTranscript(targetDeviceIdHex, timestampMs, nonceHex, alg));
        byte[] sig = callerIdentity.SignData(transcript);
        if (sig is null || sig.Length == 0)
        {
            throw new CryptographicException("Identity provider returned an empty wake proof signature.");
        }

        return (alg, Convert.ToBase64String(spkiBytes), Convert.ToHexStringLower(sig));
    }
}
