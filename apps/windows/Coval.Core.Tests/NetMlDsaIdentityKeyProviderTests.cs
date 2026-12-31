using System.Text;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class NetMlDsaIdentityKeyProviderTests
{
    [Fact]
    public void CreateEphemeral_RejectsEs256Algorithm()
    {
        Assert.Throws<ArgumentException>(() =>
            NetMlDsaIdentityKeyProvider.CreateEphemeral(IdentityKeyAlgorithm.Es256));
    }

    [Fact]
    public void VerifyWithSpki_ReturnsFalseOnMalformedSpkiOrUnsupportedAlg()
    {
        byte[] msg = Encoding.UTF8.GetBytes("coval-mldsa-test");
        byte[] sig = new byte[3309];
        Assert.False(NetMlDsaIdentityKeyProvider.VerifyWithSpki(IdentityKeyAlgorithm.Es256, [1, 2, 3], msg, sig));
        Assert.False(NetMlDsaIdentityKeyProvider.VerifyWithSpki(IdentityKeyAlgorithm.MlDsa65, [1, 2, 3], msg, sig));
        Assert.False(NetMlDsaIdentityKeyProvider.VerifyWithSpki(IdentityKeyAlgorithm.MlDsa65, [], msg, sig));
    }

    [Fact]
    public void CreateEphemeral_ThrowsPlatformNotSupported_WhenHostLacksMlDsa()
    {
        if (NetMlDsaIdentityKeyProvider.IsSupported)
        {
            Assert.Skip("Native ML-DSA is supported on this host; unsupported-host error path is not applicable.");
        }

        Assert.Throws<PlatformNotSupportedException>(() =>
            NetMlDsaIdentityKeyProvider.CreateEphemeral(IdentityKeyAlgorithm.MlDsa65));
    }

    [Theory]
    [InlineData(IdentityKeyAlgorithm.MlDsa65, IdentityKeyAlgorithms.WireMlDsa65)]
    [InlineData(IdentityKeyAlgorithm.MlDsa87, IdentityKeyAlgorithms.WireMlDsa87)]
    public void SignAndVerifyRoundTrip_AndRotationVerifier_WorkOnSupportedHost(
        IdentityKeyAlgorithm algorithm,
        string expectedWireAlg)
    {
        if (!NetMlDsaIdentityKeyProvider.IsSupported)
        {
            Assert.Skip("Native ML-DSA is not supported on this host OS/OpenSSL runtime.");
        }

        using var provider = NetMlDsaIdentityKeyProvider.CreateEphemeral(algorithm);
        Assert.Equal(algorithm, provider.Algorithm);
        Assert.Equal(expectedWireAlg, provider.WireAlgorithm);
        Assert.Equal(64, provider.DeviceId.Length);

        byte[] spki = provider.ExportSubjectPublicKeyInfo();
        Assert.Equal(IdentityKeyAlgorithms.ComputeDeviceId(spki), provider.DeviceId);

        byte[] message = Encoding.UTF8.GetBytes("coval-pqc-identity-rotation-v5");
        byte[] sig = provider.SignData(message);
        Assert.True(provider.VerifyData(message, sig));
        Assert.True(NetMlDsaIdentityKeyProvider.VerifyWithSpki(algorithm, spki, message, sig));

        IdentitySignatureVerifier verifier = NetMlDsaIdentityKeyProvider.CreateRotationVerifier();
        Assert.True(verifier(expectedWireAlg, spki, message, sig));

        // Flip one byte in signature -> verification must fail.
        byte[] tamperedSig = (byte[])sig.Clone();
        tamperedSig[0] ^= 0xFF;
        Assert.False(provider.VerifyData(message, tamperedSig));
        Assert.False(NetMlDsaIdentityKeyProvider.VerifyWithSpki(algorithm, spki, message, tamperedSig));
        Assert.False(verifier(expectedWireAlg, spki, message, tamperedSig));

        // Dispose must fail closed on subsequent operations.
        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => provider.SignData(message));
        Assert.Throws<ObjectDisposedException>(() => provider.VerifyData(message, sig));
        Assert.Throws<ObjectDisposedException>(() => provider.ExportSubjectPublicKeyInfo());
    }
}
