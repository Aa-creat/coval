using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class IdentityKeyProviderTests
{
    [Fact]
    public void EcdsaP256Provider_SignVerifyAndDeviceId_RoundtripSucceeds()
    {
        using var provider = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        byte[] spki = provider.ExportSubjectPublicKeyInfo();
        byte[] originalSpki = (byte[])spki.Clone();
        spki[0] ^= 0xFF;
        Assert.Equal(originalSpki, provider.ExportSubjectPublicKeyInfo());

        byte[] msg = Encoding.UTF8.GetBytes("coval-pqc-agility-test");
        Assert.Equal(IdentityKeyAlgorithm.Es256, provider.Algorithm);
        Assert.Equal(IdentityKeyAlgorithms.WireEs256, provider.WireAlgorithm);
        Assert.Equal(64, provider.DeviceId.Length);
        Assert.Equal(IdentityKeyAlgorithms.ComputeDeviceId(originalSpki), provider.DeviceId);

        byte[] sig = provider.SignData(msg);
        Assert.Equal(64, sig.Length);
        Assert.True(provider.VerifyData(msg, sig));

        sig[0] ^= 0xFF;
        Assert.False(provider.VerifyData(msg, sig));
        Assert.False(provider.VerifyData(msg, new byte[10]));
    }

    [Fact]
    public void EcdsaP256Provider_ThrowsAfterDispose_AndRespectsOwnsKeyFalse()
    {
        var provider = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        byte[] sig = provider.SignData("abc"u8);
        provider.Dispose();

        Assert.Throws<ObjectDisposedException>(() => provider.ExportSubjectPublicKeyInfo());
        Assert.Throws<ObjectDisposedException>(() => provider.SignData("abc"u8));
        Assert.Throws<ObjectDisposedException>(() => provider.VerifyData("abc"u8, sig));

        using ECDsa external = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using (var borrowed = new EcdsaP256IdentityKeyProvider(external, ownsKey: false))
        {
            Assert.NotEmpty(borrowed.SignData("hello"u8));
        }
        // External ECDsa must remain usable after borrowed provider is disposed
        byte[] stillWorks = external.SignData("hello"u8, HashAlgorithmName.SHA256);
        Assert.NotEmpty(stillWorks);
    }

    [Fact]
    public void IdentityKeyNegotiator_PrefersPostQuantumAndFallsBackToEs256()
    {
        Assert.Equal(
            IdentityKeyAlgorithm.MlDsa87,
            IdentityKeyNegotiator.Negotiate(
                [IdentityKeyAlgorithm.Es256, IdentityKeyAlgorithm.MlDsa65, IdentityKeyAlgorithm.MlDsa87],
                [IdentityKeyAlgorithm.Es256, IdentityKeyAlgorithm.MlDsa87]));

        Assert.Equal(
            IdentityKeyAlgorithm.MlDsa65,
            IdentityKeyNegotiator.Negotiate(
                [IdentityKeyAlgorithm.Es256, IdentityKeyAlgorithm.MlDsa65],
                [IdentityKeyAlgorithm.MlDsa65, IdentityKeyAlgorithm.MlDsa87]));

        Assert.Equal(
            IdentityKeyAlgorithm.Es256,
            IdentityKeyNegotiator.Negotiate(
                [IdentityKeyAlgorithm.Es256, IdentityKeyAlgorithm.MlDsa65],
                [IdentityKeyAlgorithm.Es256]));

        Assert.Equal(
            "ML-DSA-65",
            IdentityKeyNegotiator.NegotiateWireNames(["ES256", "ML-DSA-65", "UNKNOWN"], ["ML-DSA-65", "ES256"]));

        Assert.Null(IdentityKeyNegotiator.NegotiateWireNames(["ML-DSA-87"], ["ES256"]));
    }

    [Fact]
    public void IdentityKeyAlgorithms_MetadataAndParsingAreConsistent()
    {
        Assert.False(IdentityKeyAlgorithms.IsPostQuantum(IdentityKeyAlgorithm.Es256));
        Assert.True(IdentityKeyAlgorithms.IsPostQuantum(IdentityKeyAlgorithm.MlDsa65));
        Assert.True(IdentityKeyAlgorithms.IsPostQuantum(IdentityKeyAlgorithm.MlDsa87));
        Assert.Equal(64, IdentityKeyAlgorithms.MaxSignatureBytes(IdentityKeyAlgorithm.Es256));
        Assert.Equal(3309, IdentityKeyAlgorithms.MaxSignatureBytes(IdentityKeyAlgorithm.MlDsa65));
        Assert.Equal(4627, IdentityKeyAlgorithms.MaxSignatureBytes(IdentityKeyAlgorithm.MlDsa87));
        Assert.False(IdentityKeyAlgorithms.TryParseWireName("RS256", out _));
    }
}
