using System.Security.Cryptography;

namespace Coval.Core.Security;

public enum IdentityKeyAlgorithm
{
    Es256 = 0,
    MlDsa65 = 1,
    MlDsa87 = 2,
}

public static class IdentityKeyAlgorithms
{
    public const string WireEs256 = "ES256";
    public const string WireMlDsa65 = "ML-DSA-65";
    public const string WireMlDsa87 = "ML-DSA-87";

    public static string ToWireName(IdentityKeyAlgorithm alg) => alg switch
    {
        IdentityKeyAlgorithm.Es256 => WireEs256,
        IdentityKeyAlgorithm.MlDsa65 => WireMlDsa65,
        IdentityKeyAlgorithm.MlDsa87 => WireMlDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unknown identity key algorithm."),
    };

    public static bool TryParseWireName(string? wireName, out IdentityKeyAlgorithm alg)
    {
        switch (wireName)
        {
            case WireEs256:
                alg = IdentityKeyAlgorithm.Es256;
                return true;
            case WireMlDsa65:
                alg = IdentityKeyAlgorithm.MlDsa65;
                return true;
            case WireMlDsa87:
                alg = IdentityKeyAlgorithm.MlDsa87;
                return true;
            default:
                alg = default;
                return false;
        }
    }

    public static bool IsPostQuantum(IdentityKeyAlgorithm alg) =>
        alg is IdentityKeyAlgorithm.MlDsa65 or IdentityKeyAlgorithm.MlDsa87;

    public static int MaxSignatureBytes(IdentityKeyAlgorithm alg) => alg switch
    {
        IdentityKeyAlgorithm.Es256 => 64,
        IdentityKeyAlgorithm.MlDsa65 => 3309,
        IdentityKeyAlgorithm.MlDsa87 => 4627,
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unknown identity key algorithm."),
    };

    public static string ComputeDeviceId(ReadOnlySpan<byte> spkiDer)
    {
        if (spkiDer.IsEmpty)
            throw new ArgumentException("SPKI DER bytes must not be empty.", nameof(spkiDer));
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(spkiDer, digest);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}

/// <summary>
/// Algorithm-agnostic device identity key abstraction for Issue #133 Phase C,
/// decoupling callers from concrete ECDSA P-256 types while retaining full ECC compatibility.
/// </summary>
public interface IIdentityKeyProvider : IDisposable
{
    IdentityKeyAlgorithm Algorithm { get; }
    string WireAlgorithm => IdentityKeyAlgorithms.ToWireName(Algorithm);
    string DeviceId { get; }
    byte[] ExportSubjectPublicKeyInfo();
    byte[] SignData(ReadOnlySpan<byte> data);
    bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);
}

public sealed class EcdsaP256IdentityKeyProvider : IIdentityKeyProvider
{
    private readonly ECDsa _ecdsa;
    private readonly bool _ownsKey;
    private readonly byte[] _spkiDer;
    private bool _disposed;

    public IdentityKeyAlgorithm Algorithm => IdentityKeyAlgorithm.Es256;
    public string WireAlgorithm => IdentityKeyAlgorithms.WireEs256;
    public string DeviceId { get; }

    public EcdsaP256IdentityKeyProvider(ECDsa ecdsa, bool ownsKey = true)
    {
        ArgumentNullException.ThrowIfNull(ecdsa);
        _ecdsa = ecdsa;
        _ownsKey = ownsKey;
        _spkiDer = ecdsa.ExportSubjectPublicKeyInfo();
        DeviceId = IdentityKeyAlgorithms.ComputeDeviceId(_spkiDer);
    }

    public static EcdsaP256IdentityKeyProvider CreateEphemeral() =>
        new(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);

    public byte[] ExportSubjectPublicKeyInfo()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return (byte[])_spkiDer.Clone();
    }

    public byte[] SignData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (signature.Length != 64) return false;
        return _ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_ownsKey) _ecdsa.Dispose();
    }
}

public static class IdentityKeyNegotiator
{
    private static readonly IdentityKeyAlgorithm[] PreferenceOrder =
    [
        IdentityKeyAlgorithm.MlDsa87,
        IdentityKeyAlgorithm.MlDsa65,
        IdentityKeyAlgorithm.Es256,
    ];

    public static IdentityKeyAlgorithm? Negotiate(
        IEnumerable<IdentityKeyAlgorithm> localSupported,
        IEnumerable<IdentityKeyAlgorithm> remoteSupported)
    {
        ArgumentNullException.ThrowIfNull(localSupported);
        ArgumentNullException.ThrowIfNull(remoteSupported);

        var local = new HashSet<IdentityKeyAlgorithm>(localSupported);
        var remote = new HashSet<IdentityKeyAlgorithm>(remoteSupported);
        foreach (IdentityKeyAlgorithm candidate in PreferenceOrder)
        {
            if (local.Contains(candidate) && remote.Contains(candidate))
                return candidate;
        }
        return null;
    }

    public static string? NegotiateWireNames(
        IEnumerable<string> localWireNames,
        IEnumerable<string> remoteWireNames)
    {
        ArgumentNullException.ThrowIfNull(localWireNames);
        ArgumentNullException.ThrowIfNull(remoteWireNames);

        var local = ParseSupported(localWireNames);
        var remote = ParseSupported(remoteWireNames);
        IdentityKeyAlgorithm? chosen = Negotiate(local, remote);
        return chosen.HasValue ? IdentityKeyAlgorithms.ToWireName(chosen.Value) : null;
    }

    private static List<IdentityKeyAlgorithm> ParseSupported(IEnumerable<string> names)
    {
        var list = new List<IdentityKeyAlgorithm>();
        foreach (string name in names)
        {
            if (IdentityKeyAlgorithms.TryParseWireName(name, out IdentityKeyAlgorithm alg))
                list.Add(alg);
        }
        return list;
    }
}
