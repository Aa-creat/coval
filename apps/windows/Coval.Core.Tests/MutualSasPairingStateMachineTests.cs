using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class MutualSasPairingStateMachineTests
{
    private static readonly byte[] PairSecret = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private const long NowMs = 1_770_000_000_000L;

    [Fact]
    public void DeriveSixDigitSas_MatchesCrossPlatformKatAndIsSymmetric()
    {
        var sasA = MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-alpha", "dev-beta", "nonce-xyz");
        var sasB = MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-beta", "dev-alpha", "nonce-xyz");

        Assert.Equal("981213", sasA);
        Assert.Equal(sasA, sasB);
    }

    [Fact]
    public void DeriveSixDigitSas_RejectsWeakSecretDelimiterOrIdenticalIds()
    {
        var zeroSecret = new byte[32];
        Assert.Throws<ArgumentException>(() =>
            MutualSasPairingStateMachine.DeriveSixDigitSas(zeroSecret, "dev-a", "dev-b", "nonce-1"));
        Assert.Throws<ArgumentException>(() =>
            MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-a", "dev-a", "nonce-1"));
        Assert.Throws<ArgumentException>(() =>
            MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev|a", "dev-b", "nonce-1"));
        Assert.Throws<ArgumentException>(() =>
            MutualSasPairingStateMachine.DeriveSixDigitSas(PairSecret, "dev-a", "dev-b", "nonce|1"));
    }

    [Fact]
    public void ConstantTimeEqualsSas_RejectsNonAsciiDigits()
    {
        Assert.True(MutualSasPairingStateMachine.ConstantTimeEqualsSas("981213", "981213"));
        Assert.False(MutualSasPairingStateMachine.ConstantTimeEqualsSas("12345é", "12345ü"));
        Assert.False(MutualSasPairingStateMachine.ConstantTimeEqualsSas("12345a", "12345a"));
    }

    [Fact]
    public void StateMachine_RequiresBothConfirmationsAndBlocksReentry()
    {
        var sm = new MutualSasPairingStateMachine();
        var sas = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-1", NowMs);

        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);
        Assert.Throws<InvalidOperationException>(() =>
            sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-2", NowMs + 100));

        Assert.False(sm.TryConfirmLocal(sas, NowMs - 1, out var rollbackErr));
        Assert.Equal("invalid_timestamp", rollbackErr);

        Assert.True(sm.TryConfirmLocal(sas, NowMs + 1_000, out var err1), err1);
        Assert.True(sm.LocalConfirmed);
        Assert.False(sm.RemoteConfirmed);
        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);

        Assert.False(sm.TryConfirmRemote("000000" == sas ? "999999" : "000000", NowMs + 2_000, out var mismatchErr));
        Assert.Equal("sas_mismatch", mismatchErr);
        Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);

        Assert.True(sm.TryConfirmRemote(sas, NowMs + 3_000, out var err2), err2);
        Assert.Equal(MutualSasState.Paired, sm.State);

        Assert.False(sm.TryConfirmLocal(sas, NowMs + 4_000, out var pairedErr));
        Assert.Equal("already_paired", pairedErr);
        Assert.Throws<InvalidOperationException>(() =>
            sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-3", NowMs + 5_000));
    }

    [Fact]
    public void StateMachine_LocksOutAfterMaxFailedAttempts()
    {
        var sm = new MutualSasPairingStateMachine();
        var sas = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-lock", NowMs);
        var wrong = sas == "000000" ? "999999" : "000000";

        for (int i = 0; i < MutualSasPairingStateMachine.MaxFailedAttempts - 1; i++)
        {
            Assert.False(sm.TryConfirmLocal(wrong, NowMs + 100 + i, out var err));
            Assert.Equal("sas_mismatch", err);
            Assert.Equal(MutualSasState.AwaitingMutualConfirm, sm.State);
        }

        Assert.False(sm.TryConfirmLocal(wrong, NowMs + 200, out var lockoutErr));
        Assert.Equal("sas_attempts_exceeded", lockoutErr);
        Assert.Equal(MutualSasState.Idle, sm.State);
    }

    [Fact]
    public void StateMachine_GuardsOverflow_ExpiresAndRevokeIsIdempotent()
    {
        var sm = new MutualSasPairingStateMachine();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-ovf", long.MaxValue - 10, timeoutMs: 100));

        var sas = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-2", NowMs, timeoutMs: 30_000);
        Assert.False(sm.TryConfirmLocal(sas, NowMs + 31_000, out var expErr));
        Assert.Equal("pairing_expired", expErr);
        Assert.Equal(MutualSasState.Idle, sm.State);

        var sas2 = sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-3", NowMs + 40_000);
        Assert.True(sm.TryConfirmLocal(sas2, NowMs + 41_000, out _));
        Assert.True(sm.TryConfirmRemote(sas2, NowMs + 42_000, out _));
        Assert.Equal(MutualSasState.Paired, sm.State);

        var notice1 = sm.Revoke("remote_unpair", initiatedByLocal: false, NowMs + 50_000);
        var notice2 = sm.Revoke("second_reason", initiatedByLocal: true, NowMs + 60_000);
        Assert.Equal(MutualSasState.Revoked, sm.State);
        Assert.Equal(notice1, notice2);
        Assert.Equal("remote_unpair", notice2.Reason);
        Assert.False(notice2.InitiatedByLocal);

        Assert.Throws<InvalidOperationException>(() =>
            sm.BeginPairing(PairSecret, "dev-win", "dev-and", "nonce-4", NowMs + 70_000));
    }
}
