using Coval.Core.Pairing;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class SasPairSecretAndTrustTests
{
    [Fact]
    public void SasPairSecretKdf_InitiatorAndResponderDeriveIdentical64HexSecret()
    {
        var fpInit = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        var fpResp = Enumerable.Range(0, 32).Select(i => (byte)(0x80 + i)).ToArray();
        var nonceInit = Enumerable.Range(0, 32).Select(i => (byte)(0x10 + i)).ToArray();
        var nonceResp = Enumerable.Range(0, 32).Select(i => (byte)(0x40 + i)).ToArray();

        var initiator = new SasPairingInitiator(fpInit, fpResp, nonceInit);
        var responder = new SasPairingResponder(fpInit, fpResp, nonceResp);

        var respNonce = responder.OnInitiatorCommit(initiator.CommitHex);
        var initReveal = initiator.OnResponderNonce(respNonce.NonceResponderHex);
        var ok = responder.TryVerifyRevealAndDerive(initReveal.NonceInitiatorHex, out var respSas, out var err);

        Assert.True(ok, err);
        Assert.Equal(initiator.DerivedSasCode, respSas);
        Assert.NotNull(initiator.DerivedPairSecretHex);
        Assert.Equal(64, initiator.DerivedPairSecretHex!.Length);
        Assert.Equal(initiator.DerivedPairSecretHex, responder.DerivedPairSecretHex);

        var direct = SasPairSecretKdf.DerivePairSecretHex(fpInit, fpResp, nonceInit, nonceResp);
        Assert.Equal(direct, initiator.DerivedPairSecretHex);

        // Role order sensitivity: swapping initiator/responder produces a distinct secret.
        var swapped = SasPairSecretKdf.DerivePairSecretHex(fpResp, fpInit, nonceInit, nonceResp);
        Assert.NotEqual(direct, swapped);
    }

    [Fact]
    public void TrustStore_RevokeBlocksAndClearRevokedAllowsExplicitRePairing()
    {
        var store = new TrustStore();
        var deviceId = new string('a', 64);
        var secretHex = new string('b', 64);

        store.Trust(deviceId, "Phone", 1L, pairSecretHex: secretHex);
        Assert.True(store.IsTrusted(deviceId));
        Assert.True(store.TryGetPairSecret(deviceId, out var sec1));
        Assert.Equal(secretHex, Convert.ToHexStringLower(sec1));

        store.Revoke(deviceId);
        Assert.False(store.IsTrusted(deviceId));
        Assert.True(store.IsRevoked(deviceId));
        Assert.False(store.TryGetPairSecret(deviceId, out _));

        Assert.Throws<InvalidOperationException>(() =>
            store.Trust(deviceId, "Phone", 2L, pairSecretHex: secretHex));

        store.ClearRevoked(deviceId);
        Assert.False(store.IsRevoked(deviceId));
        store.Trust(deviceId, "Phone", 3L, pairSecretHex: secretHex);
        Assert.True(store.IsTrusted(deviceId));
        Assert.True(store.TryGetPairSecret(deviceId, out var sec2));
        Assert.Equal(secretHex, Convert.ToHexStringLower(sec2));
    }
}
