using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class MutualSasPairingStateMachineTests
{
    private static readonly byte[] PairSecret = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private const long NowMs = 1_770_000_000_000L;

    [Fact]
    public void DeriveSixDigitSas_IsSymmetricAcrossDeviceOrder()
    {
        var sasA = MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-alpha", "dev-beta", "nonce-xyz");
        var sasB = MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-beta", "dev-alpha", "nonce-xyz");

        Assert.Equal(6, sasA.Length);
        Assert.True(sasA.All(char.IsDigit));
        Assert.Equal(sasA, sasB);
    }

    [Fact]
    public void StateMachine_RequiresBothLocalAndRemoteConfirmationBeforePaired()
    {
        var sm = new MutualSasPairingStateMachine();
        var sas = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-1", NowMs);

        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);

        Assert.True(sm.TryConfirmLocal(sas, NowMs + 1_000, out var err1), err1);
        Assert.True(sm.LocalConfirmed);
        Assert.False(sm.RemoteConfirmed);
        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);

        Assert.False(sm.TryConfirmRemote("000000" == sas ? "999999" : "000000", NowMs + 2_000, out var mismatchErr));
        Assert.Equal("sas_mismatch", mismatchErr);
        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);

        Assert.True(sm.TryConfirmRemote(sas, NowMs + 3_000, out var err2), err2);
        Assert.Equal(MutualSasState.Paired, sm.State);
    }

    [Fact]
    public void StateMachine_ExpiresAfterTimeout_AndRevokeIsPermanent()
    {
        var sm = new MutualSasPairingStateMachine();
        var sas = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-2", NowMs, timeoutMs: 30_000);

        Assert.False(sm.TryConfirmLocal(sas, NowMs + 31_000, out var expErr));
        Assert.Equal("pairing_expired", expErr);
        Assert.Equal(MutualSasState.Idle, sm.State);

        var sas2 = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-3", NowMs + 40_000);
        Assert.True(sm.TryConfirmLocal(sas2, NowMs + 41_000, out _));
        Assert.True(sm.TryConfirmRemote(sas2, NowMs + 42_000, out _));
        Assert.Equal(MutualSasState.Paired, sm.State);

        var notice = sm.Revoke("remote_unpair", initiatedByLocal: false, NowMs + 50_000);
        Assert.Equal(MutualSasState.Revoked, sm.State);
        Assert.Equal("remote_unpair", notice.Reason);
        Assert.False(notice.InitiatedByLocal);

        Assert.Throws<InvalidOperationException>(() =>
            sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-4", NowMs + 60_000));
    }
}
