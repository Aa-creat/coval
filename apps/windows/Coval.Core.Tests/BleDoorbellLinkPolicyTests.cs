using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class BleDoorbellLinkPolicyTests
{
    [Fact]
    public void TryExtractPeerPrefix_ParsesValidServiceDataSection()
    {
        byte[] payload = [0xFA, 0xC0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        string? prefix = BleDoorbellLinkPolicy.TryExtractPeerPrefix(0x16, payload);
        Assert.Equal("0123456789abcdef", prefix);
    }

    [Fact]
    public void TryExtractPeerPrefix_RejectsInvalidAdTypeUuidOrLength()
    {
        byte[] valid = [0xFA, 0xC0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        Assert.Null(BleDoorbellLinkPolicy.TryExtractPeerPrefix(0xFF, valid));
        Assert.Null(BleDoorbellLinkPolicy.TryExtractPeerPrefix(0x16, valid.AsSpan(0, 9)));
        Assert.Null(BleDoorbellLinkPolicy.TryExtractPeerPrefix(0x16, [0xFB, 0xC0, 1, 2, 3, 4, 5, 6, 7, 8]));
        Assert.Null(BleDoorbellLinkPolicy.TryExtractPeerPrefix(0x16, [0xFA, 0xC1, 1, 2, 3, 4, 5, 6, 7, 8]));
    }

    [Fact]
    public void TryExtractPeerPrefix_IgnoresTrailingBytesBeyond8ByteTag()
    {
        byte[] extended = [0xFA, 0xC0, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x99, 0x88];
        Assert.Equal("aabbccdd11223344", BleDoorbellLinkPolicy.TryExtractPeerPrefix(0x16, extended));
    }

    [Fact]
    public void IsTrustedPrefix_MatchesCaseInsensitivelyAndRejectsBlank()
    {
        string[] trusted = ["0123456789abcdef0000111122223333", "fedcba9876543210aaaabbbbccccdddd"];
        Assert.True(BleDoorbellLinkPolicy.IsTrustedPrefix("0123456789ABCDEF", trusted));
        Assert.False(BleDoorbellLinkPolicy.IsTrustedPrefix("deadbeef00000000", trusted));
        Assert.False(BleDoorbellLinkPolicy.IsTrustedPrefix(null, trusted));
        Assert.False(BleDoorbellLinkPolicy.IsTrustedPrefix("   ", trusted));
    }

    [Fact]
    public void ResolveTargetPeerId_PrioritizesExplicitThenPrefixThenSingleTrusted()
    {
        string p1 = "0123456789abcdef0000111122223333";
        string p2 = "fedcba9876543210aaaabbbbccccdddd";

        Assert.Equal("explicit-id", BleDoorbellLinkPolicy.ResolveTargetPeerId("explicit-id", "0123456789abcdef", [p1, p2]));
        Assert.Equal(p2, BleDoorbellLinkPolicy.ResolveTargetPeerId(null, "FEDCBA9876543210", [p1, p2]));
        Assert.Null(BleDoorbellLinkPolicy.ResolveTargetPeerId(null, "deadbeef00000000", [p1]));
        Assert.Equal(p1, BleDoorbellLinkPolicy.ResolveTargetPeerId(null, null, [p1]));
        Assert.Null(BleDoorbellLinkPolicy.ResolveTargetPeerId(null, null, [p1, p2]));
        Assert.Null(BleDoorbellLinkPolicy.ResolveTargetPeerId(null, null, []));
    }

    [Fact]
    public void MatchesWakeTarget_FiltersOnlyWhenBothPrefixAndTargetExist()
    {
        Assert.True(BleDoorbellLinkPolicy.MatchesWakeTarget(null, "0123456789abcdef"));
        Assert.True(BleDoorbellLinkPolicy.MatchesWakeTarget("short", "0123456789abcdef"));
        Assert.True(BleDoorbellLinkPolicy.MatchesWakeTarget("0123456789abcdef9999", null));
        Assert.True(BleDoorbellLinkPolicy.MatchesWakeTarget("0123456789ABCDEF9999", "0123456789abcdef"));
        Assert.False(BleDoorbellLinkPolicy.MatchesWakeTarget("fedcba98765432109999", "0123456789abcdef"));
    }

    [Fact]
    public void BackoffTracker_DoublesUpToCapAndSupportsResetAndPropagation()
    {
        long nowMs = 1_000L;
        var tracker = new BleDoorbellBackoffTracker(() => nowMs);

        Assert.False(tracker.IsInBackoff("addr:1"));

        // Streak 1 -> 15s, 2 -> 30s, 3 -> 60s, 4 -> 120s, 5 -> 240s, 6 -> capped at 240s (streak 5)
        Assert.Equal(1_000L + 15_000L, tracker.RecordFailure("addr:1"));
        Assert.True(tracker.IsInBackoff("addr:1"));
        Assert.True(tracker.TryPropagateActiveBackoff("addr:1", "id:1"));
        Assert.True(tracker.IsInBackoff("id:1"));

        nowMs += 15_000L;
        Assert.False(tracker.IsInBackoff("addr:1"));
        Assert.False(tracker.TryPropagateActiveBackoff("addr:1", "id:2"));
        Assert.False(tracker.IsInBackoff("id:2"));

        Assert.Equal(nowMs + 30_000L, tracker.RecordFailure("addr:1"));
        Assert.Equal(nowMs + 60_000L, tracker.RecordFailure("addr:1"));
        Assert.Equal(nowMs + 120_000L, tracker.RecordFailure("addr:1"));
        Assert.Equal(nowMs + 240_000L, tracker.RecordFailure("addr:1"));
        Assert.Equal(nowMs + 240_000L, tracker.RecordFailure("addr:1"));

        tracker.Reset("addr:1");
        Assert.False(tracker.IsInBackoff("addr:1"));
        Assert.Equal(nowMs + 15_000L, tracker.RecordFailure("addr:1"));
    }

    [Fact]
    public async Task BackoffTracker_ConcurrentFailuresAndResetsStayConsistent()
    {
        long nowMs = 10_000L;
        var tracker = new BleDoorbellBackoffTracker(() => Volatile.Read(ref nowMs));
        using var gate = new ManualResetEventSlim(false);

        var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
        {
            gate.Wait();
            for (int iter = 0; iter < 50; iter++)
            {
                if ((i + iter) % 3 == 0)
                {
                    tracker.Reset("peer:race");
                }
                else
                {
                    tracker.RecordFailure("peer:race");
                    _ = tracker.IsInBackoff("peer:race");
                    _ = tracker.TryPropagateActiveBackoff("peer:race", "peer:mirror");
                }
            }
        })).ToArray();

        gate.Set();
        await Task.WhenAll(tasks);

        tracker.Reset("peer:race");
        Assert.False(tracker.IsInBackoff("peer:race"));
        Assert.Equal(nowMs + BleDoorbellLinkPolicy.BaseBackoffDelayMs, tracker.RecordFailure("peer:race"));
    }
}
