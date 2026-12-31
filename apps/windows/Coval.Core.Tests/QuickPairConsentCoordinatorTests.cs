using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairConsentCoordinatorTests
{
    private static readonly string LocalId = new('a', 64);
    private static readonly string PairedId = new('b', 64);
    private static readonly string CandidateId = new('c', 64);
    private static readonly string LocallyRevokedCandidateId = new('d', 64);
    private static readonly string RemoteRevokedId = new('e', 64);
    private static readonly string CallerPub = new('A', 43);

    [Fact]
    public void BuildSnapshot_PartitionsDevices_NeverAutoPairs_AndFlagsLocalRevocationRePair()
    {
        var directory = new[]
        {
            new AccountDirectoryDeviceSummary(LocalId, "ES256", false, "This PC"),
            new AccountDirectoryDeviceSummary(PairedId, "ES256", false, "Pixel 9"),
            new AccountDirectoryDeviceSummary(CandidateId, "ES256", false, "Tablet"),
            new AccountDirectoryDeviceSummary(LocallyRevokedCandidateId, "ES256", false, "Old Phone"),
            new AccountDirectoryDeviceSummary(RemoteRevokedId, "ES256", true, "Lost Laptop"),
        };

        AccountTrustReconciliationResult reconciled = AccountDeviceTrustReconciler.Reconcile(
            LocalId, directory, [PairedId]);

        QuickPairConsentSnapshot snap = QuickPairConsentCoordinator.BuildSnapshot(
            localDeviceId: LocalId,
            reconciliation: reconciled,
            pendingItems: [],
            locallyRevokedDeviceIds: [LocallyRevokedCandidateId],
            nowEpochMs: 1_000L);

        Assert.Single(snap.PairedDevices);
        Assert.Equal(PairedId, snap.PairedDevices[0].DeviceId);

        Assert.Equal(2, snap.QuickPairCandidates.Count);
        QuickPairDirectoryEntry cleanCandidate = snap.QuickPairCandidates.Single(d => d.DeviceId == CandidateId);
        Assert.True(cleanCandidate.CanInitiateQuickPair);
        Assert.False(cleanCandidate.RequiresRePairConfirmation);

        QuickPairDirectoryEntry revokedCandidate = snap.QuickPairCandidates.Single(d => d.DeviceId == LocallyRevokedCandidateId);
        Assert.True(revokedCandidate.CanInitiateQuickPair);
        Assert.True(revokedCandidate.IsLocallyRevoked);
        Assert.True(revokedCandidate.RequiresRePairConfirmation);

        Assert.Single(snap.RevokedDevices);
        Assert.Equal(RemoteRevokedId, snap.RevokedDevices[0].DeviceId);
        Assert.False(snap.RevokedDevices[0].CanInitiateQuickPair);
    }

    [Fact]
    public void BuildSnapshot_FiltersInvalidOrExpiredPrompts_SetsHybridPqcBadge_AndSortsByRemainingMs()
    {
        AccountTrustReconciliationResult reconciled = AccountDeviceTrustReconciler.Reconcile(LocalId, [], []);
        var pending = new[]
        {
            // Valid hybrid PQC prompt expiring later
            new EdgeQuickPairItem("00000000000000000000000000000002", CandidateId, LocalId, "X25519MLKEM768", "pending", 100L, 5_000L, "Tablet", CallerPub),
            // Valid classical prompt from locally revoked peer expiring sooner
            new EdgeQuickPairItem("00000000000000000000000000000001", LocallyRevokedCandidateId, LocalId, "X25519", "pending", 100L, 2_500L, null, CallerPub),
            // Expired prompt (filtered)
            new EdgeQuickPairItem("00000000000000000000000000000003", CandidateId, LocalId, "X25519", "pending", 100L, 1_000L, "Expired", CallerPub),
            // Non-pending status (filtered)
            new EdgeQuickPairItem("00000000000000000000000000000004", CandidateId, LocalId, "X25519", "accepted", 100L, 9_000L, "Accepted", CallerPub),
            // Self-pair prompt (filtered)
            new EdgeQuickPairItem("00000000000000000000000000000005", LocalId, LocalId, "X25519", "pending", 100L, 9_000L, "Self", CallerPub),
            // Wrong target prompt (filtered)
            new EdgeQuickPairItem("00000000000000000000000000000006", CandidateId, PairedId, "X25519", "pending", 100L, 9_000L, "Other", CallerPub),
            // Missing ephemeral pubkey (filtered)
            new EdgeQuickPairItem("00000000000000000000000000000007", CandidateId, LocalId, "X25519", "pending", 100L, 9_000L, "NoKey", null),
        };

        QuickPairConsentSnapshot snap = QuickPairConsentCoordinator.BuildSnapshot(
            localDeviceId: LocalId,
            reconciliation: reconciled,
            pendingItems: pending,
            locallyRevokedDeviceIds: [LocallyRevokedCandidateId],
            nowEpochMs: 1_000L);

        Assert.Equal(2, snap.IncomingPrompts.Count);

        QuickPairIncomingPrompt first = snap.IncomingPrompts[0];
        Assert.Equal("00000000000000000000000000000001", first.RequestId);
        Assert.Equal(1_500L, first.RemainingMs);
        Assert.False(first.IsHybridPqc);
        Assert.True(first.RequiresRePairConfirmation);
        Assert.Equal(LocallyRevokedCandidateId[..12], first.CallerDisplayName);

        QuickPairIncomingPrompt second = snap.IncomingPrompts[1];
        Assert.Equal("00000000000000000000000000000002", second.RequestId);
        Assert.Equal(4_000L, second.RemainingMs);
        Assert.True(second.IsHybridPqc);
        Assert.False(second.RequiresRePairConfirmation);
        Assert.Equal("Tablet", second.CallerDisplayName);
    }

    [Fact]
    public void BuildSnapshot_HandlesDedup_PairedLocallyRevoked_CaseSensitivePqc_AndBlankOrInvalidIds()
    {
        var directory = new[]
        {
            new AccountDirectoryDeviceSummary(LocalId, "ES256", false, "This PC"),
            new AccountDirectoryDeviceSummary(PairedId, "ES256", false, "Pixel 9"),
        };
        AccountTrustReconciliationResult reconciled = AccountDeviceTrustReconciler.Reconcile(
            LocalId, directory, [PairedId]);

        var pending = new[]
        {
            new EdgeQuickPairItem("  ABCDEF00000000000000000000000001  ", CandidateId, LocalId, "X25519", "pending", 100L, 5_000L, "Older", CallerPub),
            new EdgeQuickPairItem("abcdef00000000000000000000000001", CandidateId, LocalId, "x25519mlkem768", "pending", 250L, 5_000L, "NewerLowerAlg", CallerPub),
            new EdgeQuickPairItem("   ", CandidateId, LocalId, "X25519", "pending", 300L, 5_000L, "BlankReqId", CallerPub),
            new EdgeQuickPairItem("00000000000000000000000000000009", "not-hex", LocalId, "X25519", "pending", 300L, 5_000L, "BadCaller", CallerPub),
        };

        QuickPairConsentSnapshot snap = QuickPairConsentCoordinator.BuildSnapshot(
            localDeviceId: LocalId,
            reconciliation: reconciled,
            pendingItems: pending,
            locallyRevokedDeviceIds: [PairedId],
            nowEpochMs: 1_000L);

        Assert.Empty(snap.PairedDevices);
        Assert.Single(snap.RevokedDevices);
        Assert.Equal(PairedId, snap.RevokedDevices[0].DeviceId);
        Assert.True(snap.RevokedDevices[0].IsLocallyRevoked);
        Assert.False(snap.RevokedDevices[0].CanInitiateQuickPair);

        Assert.Single(snap.IncomingPrompts);
        QuickPairIncomingPrompt prompt = snap.IncomingPrompts[0];
        Assert.Equal("abcdef00000000000000000000000001", prompt.RequestId);
        Assert.Equal("NewerLowerAlg", prompt.CallerDisplayName);
        Assert.False(prompt.IsHybridPqc);
    }

    [Fact]
    public void BuildSnapshot_RejectsInvalidLocalDeviceId()
    {
        AccountTrustReconciliationResult reconciled = AccountDeviceTrustReconciler.Reconcile(LocalId, [], []);
        Assert.Throws<ArgumentException>(() =>
            QuickPairConsentCoordinator.BuildSnapshot("not-hex", reconciled, [], [], 1_000L));
    }
}
