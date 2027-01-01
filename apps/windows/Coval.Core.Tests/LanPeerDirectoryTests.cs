using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class LanPeerDirectoryTests
{
    [Fact]
    public void RecordBeaconIgnoresSelfAndUntrustedWhenStrangerDiscoveryOff()
    {
        var dir = new LanPeerDirectory("self-dev");

        Assert.False(dir.RecordBeacon("self-dev", "MyPC", "windows", "192.168.1.10", 47820, 1000, isTrusted: true, strangerDiscoveryActive: true));
        Assert.False(dir.RecordBeacon("stranger-1", "Phone", "android", "192.168.1.20", 47820, 1000, isTrusted: false, strangerDiscoveryActive: false));
        Assert.Empty(dir.SnapshotUntrusted(1000, _ => false));

        Assert.True(dir.RecordBeacon("stranger-1", "Phone", "android", "192.168.1.20", 0, 1000, isTrusted: false, strangerDiscoveryActive: true));
        Assert.True(dir.RecordBeacon("stranger-2", "Tablet", "android", "192.168.1.21", 70000, 1000, isTrusted: false, strangerDiscoveryActive: true));
        List<LiveDiscoveredPeer> nearby = dir.SnapshotUntrusted(1000, _ => false);
        Assert.Equal(2, nearby.Count);
        Assert.All(nearby, peer => Assert.Equal(47820, peer.ControlPort));
    }

    [Fact]
    public void SnapshotUntrustedFiltersTrustedPeersOutsideLock()
    {
        var dir = new LanPeerDirectory("self-dev");
        dir.RecordBeacon("trusted-1", "MyPhone", "android", "192.168.1.30", 47820, 1_000, isTrusted: true, strangerDiscoveryActive: true);
        dir.RecordBeacon("stranger-1", "Guest", "android", "192.168.1.31", 47820, 1_000, isTrusted: false, strangerDiscoveryActive: true);

        List<LiveDiscoveredPeer> untrusted = dir.SnapshotUntrusted(1_500, id =>
        {
            // Verify re-entrant directory read inside predicate does not deadlock.
            _ = dir.TryGetKnownEndpoint(id);
            return id == "trusted-1";
        });
        Assert.Single(untrusted);
        Assert.Equal("stranger-1", untrusted[0].DeviceId);
    }

    [Fact]
    public void RecordBeaconDetectsIpOrNameChangesAndPrunesStaleEntries()
    {
        var dir = new LanPeerDirectory("self-dev");

        Assert.True(dir.RecordBeacon("peer-1", "Pixel", "android", "192.168.1.20", 47820, 1_000, isTrusted: false, strangerDiscoveryActive: true));
        Assert.False(dir.RecordBeacon("peer-1", "Pixel", "android", "192.168.1.20", 47820, 5_000, isTrusted: false, strangerDiscoveryActive: true));
        Assert.True(dir.RecordBeacon("peer-1", "Pixel Pro", "android", "192.168.1.20", 47820, 6_000, isTrusted: false, strangerDiscoveryActive: true));
        Assert.True(dir.RecordBeacon("peer-1", "Pixel Pro", "android", "192.168.1.21", 47820, 7_000, isTrusted: false, strangerDiscoveryActive: true));

        Assert.Single(dir.SnapshotUntrusted(37_000, _ => false));
        Assert.Empty(dir.SnapshotUntrusted(37_001, _ => false));
    }

    [Fact]
    public void TryResolveConnectTargetPrefersLivePeerOverRememberedEndpoint()
    {
        var initial = new Dictionary<string, (string Host, int Port)>(StringComparer.Ordinal)
        {
            ["peer-1"] = ("192.168.1.50", 47820)
        };
        var dir = new LanPeerDirectory("self-dev", initial);

        Assert.Equal(("192.168.1.50", 47820), dir.TryResolveConnectTarget("peer-1"));

        dir.RecordBeacon("peer-1", "Phone", "android", "192.168.1.99", 47821, 1000, isTrusted: true, strangerDiscoveryActive: false);
        Assert.Equal(("192.168.1.99", 47821), dir.TryResolveConnectTarget("peer-1"));

        dir.ClearDiscovered();
        Assert.Equal(("192.168.1.50", 47820), dir.TryResolveConnectTarget("peer-1"));
    }

    [Fact]
    public void TryRememberEndpointRejectsLoopbackNormalizesPortAndDeduplicates()
    {
        var dir = new LanPeerDirectory("self-dev", defaultControlPort: 47820);

        Assert.False(dir.TryRememberEndpoint("peer-1", "127.0.0.1", 47820, out _));
        Assert.False(dir.TryRememberEndpoint("peer-1", "::1", 47820, out _));
        Assert.False(dir.TryRememberEndpoint("peer-1", "   ", 47820, out _));

        Assert.True(dir.TryRememberEndpoint("peer-1", " 10.0.0.8 ", 0, out var snap1));
        Assert.NotNull(snap1);
        Assert.Equal(("10.0.0.8", 47820), snap1!["peer-1"]);

        Assert.False(dir.TryRememberEndpoint("peer-1", "10.0.0.8", 70000, out var snap2));
        Assert.Null(snap2);

        Assert.True(dir.TryRememberEndpoint("peer-1", "10.0.0.9", 48000, out var snap3));
        Assert.Equal(("10.0.0.9", 48000), dir.TryGetKnownEndpoint("peer-1"));
        Assert.Equal(("10.0.0.9", 48000), snap3!["peer-1"]);
    }

    [Fact]
    public void TryClaimAutoDialSlotEnforcesPerPeerCooldown()
    {
        var dir = new LanPeerDirectory("self-dev");

        Assert.True(dir.TryClaimAutoDialSlot("peer-1", 10_000));
        Assert.False(dir.TryClaimAutoDialSlot("peer-1", 24_999));
        Assert.True(dir.TryClaimAutoDialSlot("peer-2", 12_000));
        Assert.True(dir.TryClaimAutoDialSlot("peer-1", 25_000));
    }
}
