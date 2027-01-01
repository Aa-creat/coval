using Coval.Core.Doorbell;

namespace Coval.Core.Security;

/// <summary>
/// Runtime post-quantum cryptography support snapshot probed from the local .NET 10 runtime
/// (#133, #173).
/// </summary>
public sealed record PqcRuntimeSupport(
    bool MlDsaSupported,
    bool MlKem768Supported)
{
    public bool AnyPqcSupported => MlDsaSupported || MlKem768Supported;
}

/// <summary>
/// Zero-reflection runtime provider registry connecting <see cref="NetMlDsaIdentityKeyProvider"/>,
/// <see cref="NetMlKem768Provider"/>, <see cref="CryptoCapabilitiesCodec"/>,
/// <see cref="X25519QuickPairKeyExchange"/>, and <see cref="IdentityRotationCodec"/> (#133, #173).
/// Symmetric with Android <c>PqcRuntimeProviderRegistry.kt</c>.
/// </summary>
public sealed class PqcRuntimeProviderRegistry
{
    private readonly Func<bool> _mlDsaProbe;
    private readonly Func<bool> _mlKem768Probe;
    private readonly Func<IQuickPairPqcKem> _mlKemFactory;

    public static PqcRuntimeProviderRegistry Default { get; } = new();

    public PqcRuntimeProviderRegistry(
        Func<bool>? mlDsaProbe = null,
        Func<bool>? mlKem768Probe = null,
        Func<IQuickPairPqcKem>? mlKemFactory = null)
    {
        _mlDsaProbe = mlDsaProbe ?? (() => NetMlDsaIdentityKeyProvider.IsSupported);
        _mlKem768Probe = mlKem768Probe ?? (() => NetMlKem768Provider.IsSupported);
        _mlKemFactory = mlKemFactory ?? (() => new NetMlKem768Provider());
    }

    public PqcRuntimeSupport ProbeSupport() =>
        new(_mlDsaProbe(), _mlKem768Probe());

    /// <summary>
    /// Builds the local <see cref="CryptoCapabilities"/> payload accurately reflecting the runtime's
    /// actual ML-DSA and ML-KEM-768 availability while always preserving classical fallbacks.
    /// </summary>
    public CryptoCapabilities BuildLocalCapabilities()
    {
        PqcRuntimeSupport support = ProbeSupport();
        IReadOnlyList<string> identityAlgs = support.MlDsaSupported
            ? new[]
            {
                CryptoCapabilitiesCodec.IdentityMlDsa87,
                CryptoCapabilitiesCodec.IdentityMlDsa65,
                CryptoCapabilitiesCodec.IdentityEs256,
            }
            : new[]
            {
                CryptoCapabilitiesCodec.IdentityEs256,
            };

        IReadOnlyList<string> kemSuites = support.MlKem768Supported
            ? new[]
            {
                CryptoCapabilitiesCodec.KemX25519MlKem768,
                CryptoCapabilitiesCodec.KemP256MlKem768,
                CryptoCapabilitiesCodec.KemX25519,
                CryptoCapabilitiesCodec.KemP256,
            }
            : new[]
            {
                CryptoCapabilitiesCodec.KemX25519,
                CryptoCapabilitiesCodec.KemP256,
            };

        return new CryptoCapabilities(
            CryptoCapabilitiesCodec.CurrentProtocolVersion,
            identityAlgs,
            kemSuites);
    }

    /// <summary>
    /// Returns the ordered quick-pair key-exchange algorithms supported by this device.
    /// </summary>
    public IReadOnlyList<string> BuildQuickPairSupportedAlgorithms() =>
        _mlKem768Probe()
            ? new[] { QuickPairKeyDerivation.AlgX25519MlKem768, QuickPairKeyDerivation.AlgX25519 }
            : new[] { QuickPairKeyDerivation.AlgX25519 };

    /// <summary>
    /// Creates an ephemeral <see cref="IIdentityKeyProvider"/>. Fails closed with
    /// <see cref="NotSupportedException"/> if a post-quantum algorithm is explicitly requested
    /// on a runtime without ML-DSA support; gracefully falls back to <c>ES256</c> when
    /// <paramref name="requested"/> is <c>null</c>. When auto-selecting PQC
    /// (<paramref name="preferPqcWhenAuto"/> is <c>true</c>), intentionally defaults to
    /// <c>ML-DSA-65</c> (NIST Category 3) to minimize key/signature overhead on LAN and Edge
    /// handshakes while <see cref="BuildLocalCapabilities"/> still advertises <c>ML-DSA-87</c>
    /// first for peers that explicitly negotiate Category 5.
    /// </summary>
    public IIdentityKeyProvider CreateIdentityProvider(
        IdentityKeyAlgorithm? requested = null,
        bool preferPqcWhenAuto = false)
    {
        if (requested is null)
        {
            if (preferPqcWhenAuto && _mlDsaProbe())
            {
                // Intentionally default auto-provisioning to ML-DSA-65 (smaller key/signature footprint);
                // callers needing NIST Category 5 request IdentityKeyAlgorithm.MlDsa87 explicitly.
                return NetMlDsaIdentityKeyProvider.CreateEphemeral(IdentityKeyAlgorithm.MlDsa65);
            }
            return EcdsaP256IdentityKeyProvider.CreateEphemeral();
        }

        return requested.Value switch
        {
            IdentityKeyAlgorithm.Es256 => EcdsaP256IdentityKeyProvider.CreateEphemeral(),
            IdentityKeyAlgorithm.MlDsa65 or IdentityKeyAlgorithm.MlDsa87 => CreateMlDsaOrThrow(requested.Value),
            _ => throw new ArgumentOutOfRangeException(nameof(requested), requested, "Unsupported identity key algorithm."),
        };
    }

    public IQuickPairPqcKem? TryCreateQuickPairPqcKem() =>
        _mlKem768Probe() ? _mlKemFactory() : null;

    public X25519QuickPairKeyExchange CreateQuickPairKeyExchange() =>
        new(TryCreateQuickPairPqcKem());

    /// <summary>
    /// Returns an <see cref="IdentitySignatureVerifier"/> for <see cref="IdentityRotationCodec"/>
    /// and <see cref="IdentityRotationCoordinator"/> that verifies ML-DSA-65/87 signatures when
    /// supported and fails closed otherwise (classical <c>ES256</c> is verified natively by
    /// <see cref="IdentityRotationCodec"/>).
    /// </summary>
    public IdentitySignatureVerifier CreateRotationVerifier()
    {
        return (alg, spkiDer, message, signature) =>
        {
            if (IdentityKeyAlgorithms.TryParseWireName(alg, out var parsedAlg)
                && (parsedAlg == IdentityKeyAlgorithm.MlDsa65 || parsedAlg == IdentityKeyAlgorithm.MlDsa87))
            {
                if (!_mlDsaProbe())
                {
                    return false;
                }
                return NetMlDsaIdentityKeyProvider.VerifyWithSpki(parsedAlg, spkiDer, message, signature);
            }
            return false;
        };
    }

    private IIdentityKeyProvider CreateMlDsaOrThrow(IdentityKeyAlgorithm alg)
    {
        if (!_mlDsaProbe())
        {
            throw new NotSupportedException(
                $"Identity key algorithm '{IdentityKeyAlgorithms.ToWireName(alg)}' is not supported on this runtime.");
        }
        return NetMlDsaIdentityKeyProvider.CreateEphemeral(alg);
    }
}
