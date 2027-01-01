using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class SynergyFeedPolicyTests
{
    private sealed record TestClip(string Key, long MonoMs, long UtcMs, byte[]? ImageBytes);
    private sealed record TestNotif(string Key, bool Pinned, int Rank, long PostTimeMs);

    [Fact]
    public void ComputeCanonicalCvdtSalt_IsOrderIndependent()
    {
        Assert.Equal("aaa:zzz", SynergyFeedPolicy.ComputeCanonicalCvdtSalt("aaa", "zzz"));
        Assert.Equal("aaa:zzz", SynergyFeedPolicy.ComputeCanonicalCvdtSalt("zzz", "aaa"));
        Assert.Equal("same:same", SynergyFeedPolicy.ComputeCanonicalCvdtSalt("same", "same"));
    }

    [Fact]
    public void FormatPreview_NormalizesNewlinesAndBacksOffHighSurrogate()
    {
        Assert.Equal("hello  world", SynergyFeedPolicy.FormatPreview("  hello\r\nworld  "));
        Assert.Equal("hello world", SynergyFeedPolicy.FormatPreview("  hello\nworld  "));
        Assert.Equal("abc", SynergyFeedPolicy.FormatPreview("abc", maxLen: 3));

        const string rocket = "\U0001F680"; // 2 UTF-16 code units
        string withEmoji = $"aaa{rocket}b";
        Assert.Equal("aaa...", SynergyFeedPolicy.FormatPreview(withEmoji, maxLen: 4));
        Assert.Equal($"aaa{rocket}...", SynergyFeedPolicy.FormatPreview(withEmoji, maxLen: 5));
        Assert.Equal("...", SynergyFeedPolicy.FormatPreview(withEmoji, maxLen: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => SynergyFeedPolicy.FormatPreview("x", maxLen: -1));
    }

    [Fact]
    public void UpsertOrRemoveNotification_SortsCapsAndTracksRemoval()
    {
        var list = new List<TestNotif>();
        static int Cmp(TestNotif a, TestNotif b) =>
            SynergyFeedPolicy.CompareNotifications(a.Pinned, a.Rank, a.PostTimeMs, b.Pinned, b.Rank, b.PostTimeMs);

        Assert.True(SynergyFeedPolicy.UpsertOrRemoveNotification(list, n => n.Key == "k1", new TestNotif("k1", false, 1, 100), Cmp, maxItems: 2));
        Assert.True(SynergyFeedPolicy.UpsertOrRemoveNotification(list, n => n.Key == "k2", new TestNotif("k2", true, 0, 50), Cmp, maxItems: 2));
        Assert.True(SynergyFeedPolicy.UpsertOrRemoveNotification(list, n => n.Key == "k3", new TestNotif("k3", false, 5, 200), Cmp, maxItems: 2));

        // Pinned k2 first, then higher-rank k3; k1 trimmed by cap=2
        Assert.Equal(["k2", "k3"], list.Select(x => x.Key).ToArray());

        Assert.False(SynergyFeedPolicy.UpsertOrRemoveNotification(list, n => n.Key == "missing", null, Cmp, maxItems: 2));
        Assert.True(SynergyFeedPolicy.UpsertOrRemoveNotification(list, n => n.Key == "k2", null, Cmp, maxItems: 2));
        Assert.Equal(["k3"], list.Select(x => x.Key).ToArray());
    }

    [Fact]
    public void PruneClipboardHistory_ExpiresByMonoAndUtcCapsAndStripsOverBudgetImages()
    {
        long nowMono = 100_000_000L;
        long nowUtc = 200_000_000L;
        var items = new List<TestClip>
        {
            new("c1", nowMono - 100, nowUtc - 100, new byte[50]),
            new("c2", nowMono - 200, nowUtc - 200, new byte[60]), // exceeds 100B budget -> stripped
            new("c3", 0, nowUtc - 500, new byte[50]),            // UTC fallback valid, 50+50=100B -> kept
            new("expired-mono", nowMono - 86_400_001L, nowUtc, new byte[10]),
            new("expired-utc", 0, nowUtc - 86_400_001L, new byte[10]),
            new("overflow", nowMono - 300, nowUtc - 300, null),
        };

        bool changed = SynergyFeedPolicy.PruneClipboardHistory(
            items,
            static x => x.MonoMs,
            static x => x.UtcMs,
            static x => x.ImageBytes,
            static x => x with { ImageBytes = null },
            nowMono,
            nowUtc,
            maxItems: 3,
            ttlMs: 86_400_000L,
            maxImageBudgetBytes: 100L);

        Assert.True(changed);
        Assert.Equal(["c1", "c2", "c3"], items.Select(x => x.Key).ToArray());
        Assert.NotNull(items[0].ImageBytes);
        Assert.Null(items[1].ImageBytes);
        Assert.NotNull(items[2].ImageBytes);
    }

    [Fact]
    public void SyncedClipHashRing_EvictsLeastRecentlyUsedAndRejectsEmpty()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SyncedClipHashRing(0));
        var ring = new SyncedClipHashRing(maxEntries: 3);
        Assert.Throws<ArgumentException>(() => ring.TryRecordIfNew(string.Empty));
        Assert.False(ring.Contains(string.Empty));

        Assert.True(ring.TryRecordIfNew("h1"));
        Assert.True(ring.TryRecordIfNew("h2"));
        Assert.True(ring.TryRecordIfNew("h3"));
        Assert.Equal("h3", ring.LastHash);

        // Touch h1 so h2 becomes oldest and LastHash updates
        Assert.False(ring.TryRecordIfNew("h1"));
        Assert.Equal("h1", ring.LastHash);
        Assert.True(ring.TryRecordIfNew("h4"));
        Assert.Equal("h4", ring.LastHash);
        Assert.Equal(3, ring.Count);
        Assert.True(ring.Contains("h1"));
        Assert.False(ring.Contains("h2"));
        Assert.True(ring.Contains("h3"));
        Assert.True(ring.Contains("h4"));
    }
}
