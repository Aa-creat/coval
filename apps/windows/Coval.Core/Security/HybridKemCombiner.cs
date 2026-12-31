using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Security;

/// <summary>
/// Crypto-agile key-exchange suite identifiers and preference order for Issue #133 PQC migration.
/// Prefers hybrid post-quantum KEM suites over classical ECDH without dropping legacy compatibility.
/// </summary>
public static class HybridKemSuites
{
    public const string X25519MlKem768 = "X25519MLKEM768";
    public const string P256MlKem768 = "P256MLKEM768";
    public const string X25519 = "X25519";
    public const string P256 = "P256";

    public static readonly IReadOnlyList<string> PreferenceOrder =
    [
        X25519MlKem768,
        P256MlKem768,
        X25519,
        P256,
    ];

    public static bool IsSupported(string? suite) =>
        suite is X25519MlKem768 or P256MlKem768 or X25519 or P256;

    public static bool IsHybridPqc(string? suite) =>
        suite is X25519MlKem768 or P256MlKem768;
}

/// <summary>
/// Selects the highest-priority mutually supported key-exchange suite, preventing downgrade to classical
/// when both peers support a hybrid post-quantum suite.
/// </summary>
public static class HybridKemNegotiator
{
    public static string? Negotiate(IEnumerable<string> localSupported, IEnumerable<string> remoteSupported)
    {
        ArgumentNullException.ThrowIfNull(localSupported);
        ArgumentNullException.ThrowIfNull(remoteSupported);

        var localSet = new HashSet<string>(localSupported, StringComparer.Ordinal);
        var remoteSet = new HashSet<string>(remoteSupported, StringComparer.Ordinal);

        foreach (string candidate in HybridKemSuites.PreferenceOrder)
        {
            if (localSet.Contains(candidate) && remoteSet.Contains(candidate))
            {
                return candidate;
            }
        }
        return null;
    }
}

/// <summary>
/// Domain-separated HKDF-SHA256 hybrid KEM shared-secret combiner (coval-hybrid-kem-v1).
/// Combines classical ECDH secret and post-quantum ML-KEM shared secret with explicit suite and
/// transcript context binding, rejecting all-zero secrets and zeroizing intermediate key material.
/// </summary>
public static class HybridKemCombiner
{
    public const string SaltPrefix = "coval-hybrid-kem-salt-v1";
    public const string InfoPrefix = "coval-hybrid-kem-v1";
    public const int ExpectedSecretLength = 32;
    public const int MinOutputLength = 16;
    public const int MaxOutputLength = 64;

    public static byte[] Combine(
        string suite,
        ReadOnlySpan<byte> classicalSharedSecret,
        ReadOnlySpan<byte> pqcSharedSecret,
        ReadOnlySpan<byte> transcriptContext,
        int outputLength = 32)
    {
        if (!HybridKemSuites.IsSupported(suite))
            throw new ArgumentException($"Unsupported KEM suite: {suite}", nameof(suite));
        if (outputLength < MinOutputLength || outputLength > MaxOutputLength)
            throw new ArgumentOutOfRangeException(nameof(outputLength), $"outputLength must be in [{MinOutputLength}, {MaxOutputLength}].");
        if (classicalSharedSecret.Length != ExpectedSecretLength)
            throw new ArgumentException($"classicalSharedSecret must be {ExpectedSecretLength} bytes.", nameof(classicalSharedSecret));
        if (IsAllZero(classicalSharedSecret))
            throw new ArgumentException("classicalSharedSecret must not be all zeros.", nameof(classicalSharedSecret));

        bool hybrid = HybridKemSuites.IsHybridPqc(suite);
        if (hybrid)
        {
            if (pqcSharedSecret.Length != ExpectedSecretLength)
                throw new ArgumentException($"pqcSharedSecret must be {ExpectedSecretLength} bytes for hybrid suite {suite}.", nameof(pqcSharedSecret));
            if (IsAllZero(pqcSharedSecret))
                throw new ArgumentException("pqcSharedSecret must not be all zeros.", nameof(pqcSharedSecret));
        }
        else if (!pqcSharedSecret.IsEmpty)
        {
            throw new ArgumentException($"pqcSharedSecret must be empty for classical suite {suite}.", nameof(pqcSharedSecret));
        }

        byte[] salt = SHA256.HashData(Encoding.UTF8.GetBytes($"{SaltPrefix}\n{suite}"));
        string infoHeader = string.Create(
            CultureInfo.InvariantCulture,
            $"{InfoPrefix}\n{suite}\n{transcriptContext.Length}:");
        byte[] infoHeaderBytes = Encoding.UTF8.GetBytes(infoHeader);
        byte[] info = new byte[infoHeaderBytes.Length + transcriptContext.Length];
        Buffer.BlockCopy(infoHeaderBytes, 0, info, 0, infoHeaderBytes.Length);
        transcriptContext.CopyTo(info.AsSpan(infoHeaderBytes.Length));

        byte[] ikm = new byte[classicalSharedSecret.Length + pqcSharedSecret.Length];
        try
        {
            classicalSharedSecret.CopyTo(ikm);
            if (hybrid)
            {
                pqcSharedSecret.CopyTo(ikm.AsSpan(classicalSharedSecret.Length));
            }
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, outputLength, salt, info);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        int acc = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            acc |= bytes[i];
        }
        return acc == 0;
    }
}
