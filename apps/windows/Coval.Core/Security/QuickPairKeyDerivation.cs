using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Security;

public sealed record QuickPairTranscriptInput(
    string RequestId,
    string CallerDeviceId,
    string TargetDeviceId,
    string Alg,
    string CallerEphemeralPubKeyB64,
    string ResponderEphemeralPubKeyB64,
    string? KemCiphertextB64 = null);

/// <summary>
/// Transcript-bound HKDF-SHA256 pairSecretHex derivation for same-account cross-network quick pairing
/// (spec/edge-doorbell.md §2.7, spec/protocol.md §2.3-§2.4, Issues #173 & #133).
/// Delegates secret combination to HybridKemCombiner and zeroizes intermediate key material.
/// </summary>
public static class QuickPairKeyDerivation
{
    public const string TranscriptPrefix = "coval-quick-pair-v5";
    public const string AlgX25519 = HybridKemSuites.X25519;
    public const string AlgX25519MlKem768 = HybridKemSuites.X25519MlKem768;

    public static byte[] BuildTranscriptBytes(QuickPairTranscriptInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        string requestId = ValidateHexRange(input.RequestId, 32, 64, nameof(input.RequestId));
        string callerId = ValidateHexRange(input.CallerDeviceId, 64, 64, nameof(input.CallerDeviceId));
        string targetId = ValidateHexRange(input.TargetDeviceId, 64, 64, nameof(input.TargetDeviceId));
        if (string.Equals(callerId, targetId, StringComparison.Ordinal))
            throw new ArgumentException("CallerDeviceId and TargetDeviceId must be distinct.", nameof(input));

        string alg = ValidateAlg(input.Alg);
        string callerPub = ValidateBase64Url(input.CallerEphemeralPubKeyB64, 32, 4096, nameof(input.CallerEphemeralPubKeyB64));
        string responderPub = ValidateBase64Url(input.ResponderEphemeralPubKeyB64, 32, 4096, nameof(input.ResponderEphemeralPubKeyB64));

        var sb = new StringBuilder(256);
        sb.Append(TranscriptPrefix).Append('\n');
        sb.Append(alg).Append('\n');
        sb.Append(requestId).Append('\n');
        sb.Append(callerId).Append('\n');
        sb.Append(targetId).Append('\n');
        sb.Append(callerPub).Append('\n');
        sb.Append(responderPub);

        if (alg == AlgX25519MlKem768)
        {
            if (string.IsNullOrWhiteSpace(input.KemCiphertextB64))
                throw new ArgumentException("KemCiphertextB64 is required for X25519MLKEM768.", nameof(input));
            string kemCt = ValidateBase64Url(input.KemCiphertextB64, 32, 8192, nameof(input.KemCiphertextB64));
            sb.Append('\n').Append(kemCt);
        }
        else if (input.KemCiphertextB64 is not null)
        {
            throw new ArgumentException("KemCiphertextB64 must be null for classical X25519.", nameof(input));
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public static byte[] DerivePairSecretBytes(
        QuickPairTranscriptInput input,
        ReadOnlySpan<byte> classicalSharedSecret,
        ReadOnlySpan<byte> pqcSharedSecret = default)
    {
        byte[] transcript = BuildTranscriptBytes(input);
        return HybridKemCombiner.Combine(
            input.Alg,
            classicalSharedSecret,
            pqcSharedSecret,
            transcript,
            outputLength: 32);
    }

    public static string DerivePairSecretHex(
        QuickPairTranscriptInput input,
        ReadOnlySpan<byte> classicalSharedSecret,
        ReadOnlySpan<byte> pqcSharedSecret = default)
    {
        byte[] secret = DerivePairSecretBytes(input, classicalSharedSecret, pqcSharedSecret);
        try
        {
            return Convert.ToHexString(secret).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static string ValidateAlg(string alg) =>
        alg is AlgX25519 or AlgX25519MlKem768
            ? alg
            : throw new ArgumentException($"Unsupported quick-pair algorithm: {alg}", nameof(alg));

    private static string ValidateHexRange(string value, int minLen, int maxLen, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{paramName} must not be empty.", paramName);
        string norm = value.Trim().ToLowerInvariant();
        if (norm.Length < minLen || norm.Length > maxLen)
            throw new ArgumentException($"{paramName} must be {minLen}..{maxLen} hex characters.", paramName);
        foreach (char c in norm)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                throw new ArgumentException($"{paramName} must be lowercase hexadecimal.", paramName);
        }
        return norm;
    }

    private static string ValidateBase64Url(string value, int minLen, int maxLen, string paramName)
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
}
