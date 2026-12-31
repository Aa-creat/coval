using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairUiPresenterTests
{
    private static readonly string PairedId = "a1b2c3d4" + new string('0', 56);
    private static readonly string CandidateId = "deadbeef" + new string('1', 56);
    private static readonly string RePairId = "cafebabe" + new string('2', 56);
    private static readonly string RevokedId = "f00dbabe" + new string('3', 56);
    private static readonly string LocalId = "99999999" + new string('4', 56);

    [Fact]
    public void FormatShortFingerprintFormatsUppercaseFourFour()
    {
        Assert.Equal("A1B2-C3D4", QuickPairUiPresenter.FormatShortFingerprint(PairedId));
        Assert.Equal("DEAD-BEEF", QuickPairUiPresenter.FormatShortFingerprint("  dead-beef-1234  "));
        Assert.Equal("AB12", QuickPairUiPresenter.FormatShortFingerprint("ab12"));
        Assert.Equal(string.Empty, QuickPairUiPresenter.FormatShortFingerprint("   "));
        Assert.Equal(string.Empty, QuickPairUiPresenter.FormatShortFingerprint(null));
    }

    [Fact]
    public void ProjectMapsPairedCandidateRePairAndRevokedCards()
    {
        var snapshot = new QuickPairConsentSnapshot(
            PairedDevices:
            [
                new QuickPairDirectoryEntry(
                    DeviceId: PairedId,
                    DisplayName: "Workstation",
                    Alg: "ES256",
                    State: AccountDeviceTrustState.Paired,
                    CanInitiateQuickPair: false,
                    IsLocallyRevoked: false,
                    RequiresRePairConfirmation: false),
            ],
            QuickPairCandidates:
            [
                new QuickPairDirectoryEntry(
                    DeviceId: CandidateId,
                    DisplayName: "Pixel 9",
                    Alg: "ES256",
                    State: AccountDeviceTrustState.UnpairedSameAccount,
                    CanInitiateQuickPair: true,
                    IsLocallyRevoked: false,
                    RequiresRePairConfirmation: false),
                new QuickPairDirectoryEntry(
                    DeviceId: RePairId,
                    DisplayName: "Surface",
                    Alg: "ML-DSA-65",
                    State: AccountDeviceTrustState.UnpairedSameAccount,
                    CanInitiateQuickPair: true,
                    IsLocallyRevoked: true,
                    RequiresRePairConfirmation: true),
            ],
            RevokedDevices:
            [
                new QuickPairDirectoryEntry(
                    DeviceId: RevokedId,
                    DisplayName: "Old Phone",
                    Alg: "ES256",
                    State: AccountDeviceTrustState.RevokedRemote,
                    CanInitiateQuickPair: false,
                    IsLocallyRevoked: false,
                    RequiresRePairConfirmation: false),
            ],
            IncomingPrompts: []);

        QuickPairUiModel model = QuickPairUiPresenter.Project(snapshot);

        Assert.Single(model.PairedCards);
        QuickPairDeviceCardModel paired = model.PairedCards[0];
        Assert.Equal("A1B2-C3D4", paired.ShortFingerprint);
        Assert.Equal(QuickPairUiPresenter.BadgePaired, paired.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.Unpair, paired.PrimaryAction);
        Assert.Equal(QuickPairUiPresenter.ActionUnpair, paired.PrimaryActionLabel);
        Assert.False(paired.IsLocallyRevoked);
        Assert.False(paired.IsRemotelyRevoked);

        Assert.Equal(2, model.CandidateCards.Count);
        QuickPairDeviceCardModel fresh = model.CandidateCards[0];
        Assert.Equal(QuickPairUiPresenter.BadgeUnpaired, fresh.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.InitiateQuickPair, fresh.PrimaryAction);
        Assert.Equal(QuickPairUiPresenter.ActionQuickPair, fresh.PrimaryActionLabel);

        QuickPairDeviceCardModel rePair = model.CandidateCards[1];
        Assert.Equal(QuickPairUiPresenter.BadgeUnpairedLocalRevoked, rePair.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.RePairAfterUnpair, rePair.PrimaryAction);
        Assert.Equal(QuickPairUiPresenter.ActionRePair, rePair.PrimaryActionLabel);
        Assert.True(rePair.IsLocallyRevoked);

        Assert.Single(model.RevokedCards);
        QuickPairDeviceCardModel revoked = model.RevokedCards[0];
        Assert.Equal(QuickPairUiPresenter.BadgeRevokedRemote, revoked.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.None, revoked.PrimaryAction);
        Assert.Null(revoked.PrimaryActionLabel);
        Assert.True(revoked.IsRemotelyRevoked);

        Assert.Null(model.ActivePrompt);
        Assert.Equal(0, model.PendingPromptCount);
    }

    [Fact]
    public void ToDeviceCardCoversFallbackAndConvergedRePairBranches()
    {
        QuickPairDeviceCardModel pairedButLocallyRevoked = QuickPairUiPresenter.ToDeviceCard(
            new QuickPairDirectoryEntry(
                DeviceId: PairedId,
                DisplayName: "Stale Paired",
                Alg: "ES256",
                State: AccountDeviceTrustState.Paired,
                CanInitiateQuickPair: false,
                IsLocallyRevoked: true,
                RequiresRePairConfirmation: false));
        Assert.Equal(QuickPairUiPresenter.BadgeUnpairedLocalRevoked, pairedButLocallyRevoked.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.None, pairedButLocallyRevoked.PrimaryAction);
        Assert.Null(pairedButLocallyRevoked.PrimaryActionLabel);

        QuickPairDeviceCardModel unpairedCannotInitiate = QuickPairUiPresenter.ToDeviceCard(
            new QuickPairDirectoryEntry(
                DeviceId: CandidateId,
                DisplayName: "Read-Only Peer",
                Alg: "ES256",
                State: AccountDeviceTrustState.UnpairedSameAccount,
                CanInitiateQuickPair: false,
                IsLocallyRevoked: false,
                RequiresRePairConfirmation: false));
        Assert.Equal(QuickPairUiPresenter.BadgeUnpaired, unpairedCannotInitiate.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.None, unpairedCannotInitiate.PrimaryAction);
        Assert.Null(unpairedCannotInitiate.PrimaryActionLabel);

        QuickPairDeviceCardModel locallyRevokedWithoutExplicitFlag = QuickPairUiPresenter.ToDeviceCard(
            new QuickPairDirectoryEntry(
                DeviceId: RePairId,
                DisplayName: "Locally Revoked",
                Alg: "ML-DSA-65",
                State: AccountDeviceTrustState.UnpairedSameAccount,
                CanInitiateQuickPair: true,
                IsLocallyRevoked: true,
                RequiresRePairConfirmation: false));
        Assert.Equal(QuickPairUiPresenter.BadgeUnpairedLocalRevoked, locallyRevokedWithoutExplicitFlag.StatusBadge);
        Assert.Equal(QuickPairDeviceAction.RePairAfterUnpair, locallyRevokedWithoutExplicitFlag.PrimaryAction);
        Assert.Equal(QuickPairUiPresenter.ActionRePair, locallyRevokedWithoutExplicitFlag.PrimaryActionLabel);
    }

    [Fact]
    public void ProjectBuildsHybridPqcAndRePairConsentDialogModels()
    {
        var rawHybrid = new EdgeQuickPairItem(
            RequestId: "req-hybrid-1",
            CallerDeviceId: CandidateId,
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519MlKem768,
            Status: "pending",
            CreatedAtMs: 1_000,
            ExpiresAtMs: 181_000,
            CallerLabel: "Pixel 9");
        var rawRePair = new EdgeQuickPairItem(
            RequestId: "req-repair-2",
            CallerDeviceId: RePairId,
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            Status: "pending",
            CreatedAtMs: 1_000,
            ExpiresAtMs: 181_000,
            CallerLabel: "Surface");

        var p1 = new QuickPairIncomingPrompt(
            RequestId: rawHybrid.RequestId,
            CallerDeviceId: CandidateId,
            CallerDisplayName: "Pixel 9",
            Alg: rawHybrid.Alg,
            IsHybridPqc: true,
            RemainingMs: 45_200,
            RequiresRePairConfirmation: false,
            RawItem: rawHybrid);
        var p2 = new QuickPairIncomingPrompt(
            RequestId: rawRePair.RequestId,
            CallerDeviceId: RePairId,
            CallerDisplayName: "Surface",
            Alg: rawRePair.Alg,
            IsHybridPqc: false,
            RemainingMs: -500,
            RequiresRePairConfirmation: true,
            RawItem: rawRePair);

        QuickPairUiModel ui = QuickPairUiPresenter.Project(new QuickPairConsentSnapshot([], [], [], [p1, p2]));

        Assert.Equal(2, ui.PendingPromptCount);
        Assert.NotNull(ui.ActivePrompt);
        Assert.Equal("Pixel 9（同账号）请求配对", ui.ActivePrompt!.Title);
        Assert.Equal("DEAD-BEEF", ui.ActivePrompt.ShortFingerprint);
        Assert.Contains("DEAD-BEEF", ui.ActivePrompt.Subtitle);
        Assert.Equal(QuickPairUiPresenter.SecurityBadgeHybridPqc, ui.ActivePrompt.SecurityBadge);
        Assert.Equal(QuickPairUiPresenter.DialogConfirm, ui.ActivePrompt.ConfirmLabel);
        Assert.Equal(QuickPairUiPresenter.DialogReject, ui.ActivePrompt.RejectLabel);
        Assert.Equal(46, ui.ActivePrompt.RemainingSeconds);
        Assert.True(ui.ActivePrompt.IsHybridPqc);

        QuickPairConsentDialogModel rePairDialog = QuickPairUiPresenter.ToDialogModel(p2);
        Assert.Equal(QuickPairUiPresenter.DialogConfirmRePair, rePairDialog.ConfirmLabel);
        Assert.Equal(QuickPairUiPresenter.SecurityBadgeClassical, rePairDialog.SecurityBadge);
        Assert.Equal(0, rePairDialog.RemainingSeconds);
        Assert.True(rePairDialog.RequiresRePairConfirmation);
        Assert.Contains("此前已在本机取消配对", rePairDialog.Subtitle);
    }

    [Fact]
    public void ToDialogModelHandlesRemainingMsBoundariesAndEmptyFingerprint()
    {
        var raw = new EdgeQuickPairItem(
            RequestId: "req-boundary",
            CallerDeviceId: "   ",
            TargetDeviceId: LocalId,
            Alg: EdgeQuickPairClient.AlgX25519,
            Status: "pending",
            CreatedAtMs: 1_000,
            ExpiresAtMs: 2_000,
            CallerLabel: "Unknown");

        QuickPairIncomingPrompt PromptWith(long remainingMs, string? callerId = null) => new(
            RequestId: raw.RequestId,
            CallerDeviceId: callerId ?? CandidateId,
            CallerDisplayName: "Unknown",
            Alg: raw.Alg,
            IsHybridPqc: false,
            RemainingMs: remainingMs,
            RequiresRePairConfirmation: false,
            RawItem: raw);

        Assert.Equal(0, QuickPairUiPresenter.ToDialogModel(PromptWith(0)).RemainingSeconds);
        Assert.Equal(1, QuickPairUiPresenter.ToDialogModel(PromptWith(1)).RemainingSeconds);
        Assert.Equal(1, QuickPairUiPresenter.ToDialogModel(PromptWith(1_000)).RemainingSeconds);
        Assert.Equal(
            long.MaxValue / 1000 + 1,
            QuickPairUiPresenter.ToDialogModel(PromptWith(long.MaxValue)).RemainingSeconds);

        QuickPairConsentDialogModel blankFp = QuickPairUiPresenter.ToDialogModel(PromptWith(500, "   "));
        Assert.Equal(string.Empty, blankFp.ShortFingerprint);
        Assert.Equal(1, blankFp.RemainingSeconds);
    }
}
