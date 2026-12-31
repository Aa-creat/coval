#pragma warning disable SYSLIB5006
using System.Security.Cryptography;

namespace Coval.Core.Security;

/// <summary>
/// Native .NET 10 FIPS 204 ML-DSA-65 / ML-DSA-87 implementation of <see cref="IIdentityKeyProvider"/>
/// for Issue #133 Phase C post-quantum identity signatures and key rotation.
/// </summary>
public sealed class NetMlDsaIdentityKeyProvider : IIdentityKeyProvider
{
    private readonly MLDsa _mldsa;
    private readonly bool _ownsKey;
    private readonly byte[] _spkiDer;
    private bool _disposed;

    public static bool IsSupported => MLDsa.IsSupported;

    public IdentityKeyAlgorithm Algorithm { get; }
    public string WireAlgorithm => IdentityKeyAlgorithms.ToWireName(Algorithm);
    public string DeviceId { get; }

    public NetMlDsaIdentityKeyProvider(MLDsa mldsa, bool ownsKey = true)
    {
        ArgumentNullException.ThrowIfNull(mldsa);
        Algorithm = FromNetAlgorithm(mldsa.Algorithm);
        _mldsa = mldsa;
        _ownsKey = ownsKey;
        _spkiDer = mldsa.ExportSubjectPublicKeyInfo();
        DeviceId = IdentityKeyAlgorithms.ComputeDeviceId(_spkiDer);
    }

    public static NetMlDsaIdentityKeyProvider CreateEphemeral(
        IdentityKeyAlgorithm algorithm = IdentityKeyAlgorithm.MlDsa65)
    {
        MLDsaAlgorithm netAlg = ToNetAlgorithm(algorithm);
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException("Native ML-DSA is not supported on this host.");
        }
        return new NetMlDsaIdentityKeyProvider(MLDsa.GenerateKey(netAlg), ownsKey: true);
    }

    public byte[] ExportSubjectPublicKeyInfo()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return (byte[])_spkiDer.Clone();
    }

    public byte[] SignData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] signature = new byte[_mldsa.Algorithm.SignatureSizeInBytes];
        _mldsa.SignData(data, signature);
        return signature;
    }

    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (signature.Length != _mldsa.Algorithm.SignatureSizeInBytes)
        {
            return false;
        }
        return _mldsa.VerifyData(data, signature);
    }

    public static bool VerifyWithSpki(
        IdentityKeyAlgorithm algorithm,
        ReadOnlySpan<byte> spkiDer,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature)
    {
        if (!IsSupported || spkiDer.IsEmpty || signature.IsEmpty)
        {
            return false;
        }
        if (algorithm is not (IdentityKeyAlgorithm.MlDsa65 or IdentityKeyAlgorithm.MlDsa87))
        {
            return false;
        }
        MLDsaAlgorithm expected = ToNetAlgorithm(algorithm);
        if (signature.Length != expected.SignatureSizeInBytes)
        {
            return false;
        }
        try
        {
            using MLDsa publicKey = MLDsa.ImportSubjectPublicKeyInfo(spkiDer);
            if (publicKey.Algorithm != expected)
            {
                return false;
            }
            return publicKey.VerifyData(data, signature);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Creates an <see cref="IdentitySignatureVerifier"/> delegate for <see cref="IdentityRotationCodec.Verify"/>
    /// supporting native FIPS 204 ML-DSA-65 and ML-DSA-87 signatures.
    /// </summary>
    public static IdentitySignatureVerifier CreateRotationVerifier() =>
        static (alg, spkiDer, message, signature) =>
        {
            if (!IdentityKeyAlgorithms.TryParseWireName(alg, out IdentityKeyAlgorithm parsed))
            {
                return false;
            }
            return VerifyWithSpki(parsed, spkiDer, message, signature);
        };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_ownsKey) _mldsa.Dispose();
    }

    private static MLDsaAlgorithm ToNetAlgorithm(IdentityKeyAlgorithm algorithm) => algorithm switch
    {
        IdentityKeyAlgorithm.MlDsa65 => MLDsaAlgorithm.MLDsa65,
        IdentityKeyAlgorithm.MlDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => throw new ArgumentException($"Unsupported ML-DSA algorithm: {algorithm}", nameof(algorithm)),
    };

    private static IdentityKeyAlgorithm FromNetAlgorithm(MLDsaAlgorithm algorithm)
    {
        if (algorithm == MLDsaAlgorithm.MLDsa65) return IdentityKeyAlgorithm.MlDsa65;
        if (algorithm == MLDsaAlgorithm.MLDsa87) return IdentityKeyAlgorithm.MlDsa87;
        throw new ArgumentException($"Unsupported ML-DSA algorithm: {algorithm.Name}", nameof(algorithm));
    }
}
#pragma warning restore SYSLIB5006
