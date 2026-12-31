using System.Security.Cryptography;

namespace Coval.Core.Doorbell;

/// <summary>
/// Concrete FIPS 203 ML-KEM-768 implementation of <see cref="IQuickPairPqcKem"/> backed by
/// .NET 10's native <see cref="MLKem"/> primitive (#133, #173).
/// Fails closed with <see cref="PlatformNotSupportedException"/> when the host OS crypto
/// provider lacks ML-KEM support, and validates key/ciphertext sizes before importing.
/// </summary>
public sealed class NetMlKem768Provider : IQuickPairPqcKem
{
    public static int EncapsulationKeySizeBytes => MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes;
    public static int DecapsulationKeySizeBytes => MLKemAlgorithm.MLKem768.DecapsulationKeySizeInBytes;
    public static int CiphertextSizeBytes => MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;
    public static int SharedSecretSizeBytes => MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes;

    /// <summary>
    /// True when the current OS cryptography backend supports FIPS 203 ML-KEM.
    /// </summary>
    public static bool IsSupported => MLKem.IsSupported;

    public QuickPairPqcKeyPair GenerateKeyPair()
    {
        EnsureSupported();
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        byte[] publicKey = kem.ExportEncapsulationKey();
        byte[] privateKey = kem.ExportDecapsulationKey();
        return new QuickPairPqcKeyPair(publicKey, privateKey);
    }

    public QuickPairPqcEncapsulation Encapsulate(ReadOnlySpan<byte> peerPublicKey)
    {
        if (peerPublicKey.Length != EncapsulationKeySizeBytes)
        {
            throw new ArgumentException(
                $"ML-KEM-768 encapsulation key must be {EncapsulationKeySizeBytes} bytes, got {peerPublicKey.Length}.",
                nameof(peerPublicKey));
        }

        EnsureSupported();
        using var kem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, peerPublicKey);
        kem.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
        return new QuickPairPqcEncapsulation(ciphertext, sharedSecret);
    }

    public byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext)
    {
        if (privateKey.Length != DecapsulationKeySizeBytes)
        {
            throw new ArgumentException(
                $"ML-KEM-768 decapsulation key must be {DecapsulationKeySizeBytes} bytes, got {privateKey.Length}.",
                nameof(privateKey));
        }
        if (ciphertext.Length != CiphertextSizeBytes)
        {
            throw new ArgumentException(
                $"ML-KEM-768 ciphertext must be {CiphertextSizeBytes} bytes, got {ciphertext.Length}.",
                nameof(ciphertext));
        }

        EnsureSupported();
        using var kem = MLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem768, privateKey);
        byte[] sharedSecret = new byte[SharedSecretSizeBytes];
        kem.Decapsulate(ciphertext, sharedSecret);
        return sharedSecret;
    }

    private static void EnsureSupported()
    {
        if (!MLKem.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "ML-KEM-768 is not supported by the current OS cryptography provider.");
        }
    }
}
