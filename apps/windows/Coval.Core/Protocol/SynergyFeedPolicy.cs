namespace Coval.Core.Protocol;

/// <summary>
/// Pure, UI-free clipboard preview formatting, bounded history pruning,
/// notification priority sorting/capping, canonical CVDT salt ordering, and
/// bounded LRU synced-hash deduplication for <c>Phase2SynergyHub</c>.
/// </summary>
public static class SynergyFeedPolicy
{
    public const int MaxHistoryItems = 50;
    public const long HistoryTtlMs = 86_400_000L;
    public const long MaxImageBudgetBytes = 48L * 1024 * 1024;
    public const int MaxPreviewChars = 140;
    public const int MaxNotifications = 30;
    public const int MaxSyncedHashes = 128;

    public static string ComputeCanonicalCvdtSalt(string localBootId, string remoteBootId) =>
        string.CompareOrdinal(localBootId, remoteBootId) <= 0
            ? $"{localBootId}:{remoteBootId}"
            : $"{remoteBootId}:{localBootId}";

    public static string FormatPreview(string text, int maxLen = MaxPreviewChars)
    {
        if (maxLen < 0) throw new ArgumentOutOfRangeException(nameof(maxLen), "maxLen must be non-negative.");
        string cleaned = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (cleaned.Length <= maxLen) return cleaned;
        int cut = maxLen > 0 && char.IsHighSurrogate(cleaned[maxLen - 1]) ? maxLen - 1 : maxLen;
        return cleaned[..cut] + "...";
    }

    public static int CompareNotifications(
        bool aPinned, int aPriorityRank, long aPostTimeMs,
        bool bPinned, int bPriorityRank, long bPostTimeMs)
    {
        int c = bPinned.CompareTo(aPinned);
        if (c != 0) return c;
        c = bPriorityRank.CompareTo(aPriorityRank);
        return c != 0 ? c : bPostTimeMs.CompareTo(aPostTimeMs);
    }

    public static bool UpsertOrRemoveNotification<T>(
        List<T> notifications,
        Predicate<T> matchKey,
        T? replacement,
        Comparison<T> orderComparison,
        int maxItems = MaxNotifications)
    {
        if (maxItems <= 0) throw new ArgumentOutOfRangeException(nameof(maxItems), "maxItems must be positive.");
        int removed = notifications.RemoveAll(matchKey);
        if (replacement is null) return removed > 0;
        notifications.Insert(0, replacement);
        notifications.Sort(orderComparison);
        if (notifications.Count > maxItems)
            notifications.RemoveRange(maxItems, notifications.Count - maxItems);
        return true;
    }

    public static bool PruneClipboardHistory<T>(
        List<T> items,
        Func<T, long> getCreatedAtMonoMs,
        Func<T, long> getCreatedAtUtcMs,
        Func<T, byte[]?> getImageBytes,
        Func<T, T> stripImage,
        long nowMonoMs,
        long nowUtcMs,
        int maxItems = MaxHistoryItems,
        long ttlMs = HistoryTtlMs,
        long maxImageBudgetBytes = MaxImageBudgetBytes)
    {
        if (maxItems <= 0) throw new ArgumentOutOfRangeException(nameof(maxItems), "maxItems must be positive.");
        if (ttlMs <= 0) throw new ArgumentOutOfRangeException(nameof(ttlMs), "ttlMs must be positive.");
        if (maxImageBudgetBytes < 0) throw new ArgumentOutOfRangeException(nameof(maxImageBudgetBytes), "maxImageBudgetBytes must be non-negative.");

        bool changed = items.RemoveAll(x =>
        {
            long mono = getCreatedAtMonoMs(x);
            return mono > 0
                ? (nowMonoMs - mono) > ttlMs
                : getCreatedAtUtcMs(x) < nowUtcMs - ttlMs;
        }) > 0;

        if (items.Count > maxItems)
        {
            items.RemoveRange(maxItems, items.Count - maxItems);
            changed = true;
        }

        long imgBytes = 0;
        for (int i = 0; i < items.Count; i++)
        {
            byte[]? b = getImageBytes(items[i]);
            if (b is not { Length: > 0 }) continue;
            if (imgBytes + b.Length > maxImageBudgetBytes)
            {
                items[i] = stripImage(items[i]);
                changed = true;
            }
            else
            {
                imgBytes += b.Length;
            }
        }

        return changed;
    }
}

/// <summary>
/// Thread-safe bounded LRU ring of recently synced clipboard content hashes.
/// Evicts only the least-recently-seen hash at capacity instead of clearing the whole set.
/// </summary>
public sealed class SyncedClipHashRing
{
    private readonly int _maxEntries;
    private readonly object _sync = new();
    private readonly LinkedList<string> _lru = new();
    private readonly Dictionary<string, LinkedListNode<string>> _map = new(StringComparer.Ordinal);
    private string _lastHash = string.Empty;

    public SyncedClipHashRing(int maxEntries = SynergyFeedPolicy.MaxSyncedHashes)
    {
        if (maxEntries <= 0) throw new ArgumentOutOfRangeException(nameof(maxEntries), "maxEntries must be positive.");
        _maxEntries = maxEntries;
    }

    public int Count { get { lock (_sync) { return _map.Count; } } }
    public string LastHash { get { lock (_sync) { return _lastHash; } } }

    public bool Contains(string hash)
    {
        if (string.IsNullOrEmpty(hash)) return false;
        lock (_sync) { return _map.ContainsKey(hash); }
    }

    /// <summary>
    /// Records <paramref name="hash"/> and returns <c>true</c> if it was not already tracked,
    /// or <c>false</c> if it was already present (refreshing its LRU recency).
    /// </summary>
    public bool TryRecordIfNew(string hash)
    {
        if (string.IsNullOrEmpty(hash))
            throw new ArgumentException("Hash must not be null or empty.", nameof(hash));

        lock (_sync)
        {
            _lastHash = hash;
            if (_map.TryGetValue(hash, out var existing))
            {
                _lru.Remove(existing);
                _lru.AddFirst(existing);
                return false;
            }

            var node = _lru.AddFirst(hash);
            _map[hash] = node;
            while (_lru.Count > _maxEntries)
            {
                var tail = _lru.Last!;
                _lru.RemoveLast();
                _map.Remove(tail.Value);
            }
            return true;
        }
    }
}
