using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class AccountDeviceTrustReconcilerTests
{
    private const string SelfId = "1111111111111111111111111111111111111111111111111111111111111111";
    private const string PairedId = "2222222222222222222222222222222222222222222222222222222222222222";
    private const string UnpairedId = "3333333333333333333333333333333333333333333333333333333333333333";
    private const string RevokedTrustedId = "4444444444444444444444444444444444444444444444444444444444444444";
    private const string RevokedUntrustedId = "5555555555555555555555555555555555555555555555555555555555555555";

    [Fact]
    public void Reconcile_NeverAutoPairs_FlagsRevokedForPurge_AndExcludesSelf()
    {
        var directory = new[]
        {
            new AccountDirectoryDeviceSummary(SelfId.ToUpperInvariant(), "ES256", IsRevoked: false, "This PC"),
            new AccountDirectoryDeviceSummary(PairedId, "ES256", IsRevoked: false, "Phone"),
            new AccountDirectoryDeviceSummary(UnpairedId, "ML-DSA-65", IsRevoked: false, "Tablet"),
            new AccountDirectoryDeviceSummary(RevokedTrustedId, "ES256", IsRevoked: true, "Lost Phone"),
            new AccountDirectoryDeviceSummary(RevokedUntrustedId, "ES256", IsRevoked: true, "Old Laptop"),
        };

        var result = AccountDeviceTrustReconciler.Reconcile(
            SelfId,
            directory,
            [PairedId.ToUpperInvariant(), RevokedTrustedId]);

        Assert.Equal(4, result.Devices.Count);
        Assert.DoesNotContain(result.Devices, d => d.DeviceId == SelfId);

        var paired = Assert.Single(result.Devices, d => d.DeviceId == PairedId);
        Assert.Equal(AccountDeviceTrustState.Paired, paired.State);
        Assert.False(paired.CanInitiateQuickPair);
        Assert.False(paired.MustPurgeLocalTrust);

        var unpaired = Assert.Single(result.Devices, d => d.DeviceId == UnpairedId);
        Assert.Equal(AccountDeviceTrustState.UnpairedSameAccount, unpaired.State);
        Assert.True(unpaired.CanInitiateQuickPair);
        Assert.False(unpaired.MustPurgeLocalTrust);
        Assert.Equal([UnpairedId], result.QuickPairCandidateDeviceIds);

        var revokedTrusted = Assert.Single(result.Devices, d => d.DeviceId == RevokedTrustedId);
        Assert.Equal(AccountDeviceTrustState.RevokedRemote, revokedTrusted.State);
        Assert.False(revokedTrusted.CanInitiateQuickPair);
        Assert.True(revokedTrusted.MustPurgeLocalTrust);
        Assert.Equal([RevokedTrustedId], result.DeviceIdsToPurgeFromLocalTrust);

        var revokedUntrusted = Assert.Single(result.Devices, d => d.DeviceId == RevokedUntrustedId);
        Assert.Equal(AccountDeviceTrustState.RevokedRemote, revokedUntrusted.State);
        Assert.False(revokedUntrusted.MustPurgeLocalTrust);
    }

    [Fact]
    public void Reconcile_DuplicateEntriesFailClosedOnRevoked_AndRejectsInvalidSelfId()
    {
        var result = AccountDeviceTrustReconciler.Reconcile(
            SelfId,
            [
                new AccountDirectoryDeviceSummary(PairedId, "ES256", IsRevoked: false, "Phone"),
                new AccountDirectoryDeviceSummary(PairedId.ToUpperInvariant(), "ES256", IsRevoked: true, "Phone"),
            ],
            [PairedId]);

        var entry = Assert.Single(result.Devices);
        Assert.Equal(AccountDeviceTrustState.RevokedRemote, entry.State);
        Assert.True(entry.MustPurgeLocalTrust);
        Assert.Equal([PairedId], result.DeviceIdsToPurgeFromLocalTrust);

        // Reverse order (revoked first, active second) must also fail closed.
        var reversed = AccountDeviceTrustReconciler.Reconcile(
            $"  {SelfId.ToUpperInvariant()}  ",
            [
                new AccountDirectoryDeviceSummary(PairedId, "ES256", IsRevoked: true, "Phone"),
                new AccountDirectoryDeviceSummary(PairedId.ToUpperInvariant(), "ES256", IsRevoked: false, "Phone"),
                new AccountDirectoryDeviceSummary("   ", "ES256", IsRevoked: false, "Blank"),
                new AccountDirectoryDeviceSummary("not-a-valid-hex-id", "ES256", IsRevoked: false, "Invalid"),
            ],
            ["", "bad-trusted-id", $" {PairedId.ToUpperInvariant()} "]);

        var revEntry = Assert.Single(reversed.Devices);
        Assert.Equal(AccountDeviceTrustState.RevokedRemote, revEntry.State);
        Assert.True(revEntry.MustPurgeLocalTrust);
        Assert.Equal([PairedId], reversed.DeviceIdsToPurgeFromLocalTrust);

        var empty = AccountDeviceTrustReconciler.Reconcile($" {SelfId.ToUpperInvariant()} ", [], []);
        Assert.Empty(empty.Devices);
        Assert.Empty(empty.DeviceIdsToPurgeFromLocalTrust);
        Assert.Empty(empty.QuickPairCandidateDeviceIds);

        Assert.Throws<ArgumentException>(() => AccountDeviceTrustReconciler.Reconcile("bad-id", [], []));
    }
}
