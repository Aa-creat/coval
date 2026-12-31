using System.Security.Cryptography;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class NetMlKem768ProviderTests
{
    private static readonly string CallerId = new('a', 64);
    private static readonly string ResponderId = new('b', 64);
    private const string RequestId = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void Constants_MatchFips203MlKem768Sizes()
    {
        Assert.Equal(1184, NetMlKem768Provider.EncapsulationKeySizeBytes);
        Assert.Equal(2400, NetMlKem768Provider.DecapsulationKeySizeBytes);
        Assert.Equal(1088, NetMlKem768Provider.CiphertextSizeBytes);
        Assert.Equal(32, NetMlKem768Provider.SharedSecretSizeBytes);
    }

    [Fact]
    public void Encapsulate_RejectsInvalidPublicKeyLength()
    {
        var provider = new NetMlKem768Provider();
        Assert.Throws<ArgumentException>(() => provider.Encapsulate(new byte[32]));
    }

    [Fact]
    public void Decapsulate_RejectsInvalidPrivateKeyOrCiphertextLength()
    {
        var provider = new NetMlKem768Provider();
        var validPriv = new byte[NetMlKem768Provider.DecapsulationKeySizeBytes];
        var validCt = new byte[NetMlKem768Provider.CiphertextSizeBytes];

        Assert.Throws<ArgumentException>(() => provider.Decapsulate(new byte[64], validCt));
        Assert.Throws<ArgumentException>(() => provider.Decapsulate(validPriv, new byte[64]));
    }

    [Fact]
    public void GenerateKeyPair_ThrowsPlatformNotSupported_WhenHostLacksMlKem()
    {
        if (NetMlKem768Provider.IsSupported)
        {
            Assert.Skip("Host supports ML-KEM-768; unsupported-platform guard is exercised on hosts without FIPS 203 CNG.");
        }

        var unsupported = new NetMlKem768Provider();
        Assert.Throws<PlatformNotSupportedException>(() => unsupported.GenerateKeyPair());
    }

    [Fact]
    public void GenerateEncapsulateDecapsulate_RoundTrip_WhenSupported()
    {
        if (!NetMlKem768Provider.IsSupported)
        {
            Assert.Skip("ML-KEM-768 is not supported on this host.");
        }

        var provider = new NetMlKem768Provider();
        QuickPairPqcKeyPair keyPair = provider.GenerateKeyPair();
        try
        {
            Assert.Equal(1184, keyPair.PublicKey.Length);
            Assert.Equal(2400, keyPair.PrivateKey.Length);

            QuickPairPqcEncapsulation encap = provider.Encapsulate(keyPair.PublicKey);
            Assert.Equal(1088, encap.Ciphertext.Length);
            Assert.Equal(32, encap.SharedSecret.Length);

            byte[] decapSecret = provider.Decapsulate(keyPair.PrivateKey, encap.Ciphertext);
            Assert.Equal(encap.SharedSecret, decapSecret);

            // Implicit rejection: tampering ciphertext must produce a different shared secret.
            byte[] tamperedCt = (byte[])encap.Ciphertext.Clone();
            tamperedCt[0] ^= 0xFF;
            byte[] tamperedSecret = provider.Decapsulate(keyPair.PrivateKey, tamperedCt);
            Assert.NotEqual(encap.SharedSecret, tamperedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey);
        }
    }

    [Fact]
    public void X25519QuickPairKeyExchange_WithNetMlKem768Provider_DerivesIdenticalHybridPairSecret_WhenSupported()
    {
        if (!NetMlKem768Provider.IsSupported)
        {
            Assert.Skip("ML-KEM-768 is not supported on this host.");
        }

        var pqc = new NetMlKem768Provider();
        using var initiator = new X25519QuickPairKeyExchange(pqc);
        using var responder = new X25519QuickPairKeyExchange(pqc);

        QuickPairInitiatorOffer offer = initiator.CreateOffer(QuickPairKeyDerivation.AlgX25519MlKem768);
        QuickPairResponderAnswer answer = responder.Respond(
            RequestId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            CallerId,
            ResponderId,
            offer.CallerEphemeralPubKeyB64);

        Assert.NotNull(answer.KemCiphertextB64);
        string initiatorSecret = initiator.CompleteInitiator(
            RequestId,
            QuickPairKeyDerivation.AlgX25519MlKem768,
            CallerId,
            ResponderId,
            answer.ResponderEphemeralPubKeyB64,
            answer.KemCiphertextB64);

        Assert.Equal(answer.PairSecretHex, initiatorSecret);
        Assert.True(TrustStoreCodec.IsLowerHex64(initiatorSecret));
    }
}
