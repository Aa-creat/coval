using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Synergy;

public sealed record ClipboardValidationResult(
    bool Allowed,
    string? NormalizedMimeType,
    string? ContentSha256Hex,
    string? RejectReason);

/// <summary>
/// Validates clipboard payloads and suppresses inbound-to-outbound echo loops.
/// Callers should supply monotonic millisecond timestamps for <c>nowMs</c>.
/// </summary>
public sealed class ClipboardPayloadGuard
{
    public const int MaxTextBytes = 256 * 1024;
    public const int MaxImageBytes = 8 * 1024 * 1024;
    public const long DefaultEchoWindowMs = 5_000L;
    public const int DefaultMaxEchoEntries = 64;

    private static readonly HashSet<string> TextMimeTypes = new(StringComparer.Ordinal)
    {
        "text/plain",
        "text/uri-list",
    };

    private static readonly HashSet<string> ImageMimeTypes = new(StringComparer.Ordinal)
    {
        "image/png",
        "image/jpeg",
        "image/webp",
    };

    private readonly object _syncRoot = new();
    private readonly long _echoWindowMs;
    private readonly int _maxEchoEntries;
    private readonly Dictionary<string, (long ExpiresAt, LinkedListNode<string> Node)> _recentRemoteDigests =
        new(StringComparer.Ordinal);
    private readonly LinkedList<string> _lruOrder = new();

    public ClipboardPayloadGuard(
        long echoWindowMs = DefaultEchoWindowMs,
        int maxEchoEntries = DefaultMaxEchoEntries)
    {
        if (echoWindowMs <= 0) throw new ArgumentOutOfRangeException(nameof(echoWindowMs));
        if (maxEchoEntries <= 0) throw new ArgumentOutOfRangeException(nameof(maxEchoEntries));
        _echoWindowMs = echoWindowMs;
        _maxEchoEntries = maxEchoEntries;
    }

    public static string ComputeDigestHex(string normalizedMime, ReadOnlySpan<byte> payload)
    {
        var mimeBytes = Encoding.UTF8.GetBytes(normalizedMime);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(mimeBytes);
        hasher.AppendData(new byte[] { 0 });
        hasher.AppendData(payload);
        return Convert.ToHexString(hasher.GetCurrentHash()).ToLowerInvariant();
    }

    public static string? NormalizeAllowedMimeType(string? rawMimeType)
    {
        if (string.IsNullOrWhiteSpace(rawMimeType)) return null;
        foreach (var ch in rawMimeType)
        {
            if (ch < ' ' || ch == '\u007F') return null;
        }
        var baseType = rawMimeType.Split(';', 2)[0].Trim().ToLowerInvariant();
        if (TextMimeTypes.Contains(baseType) || ImageMimeTypes.Contains(baseType))
        {
            return baseType;
        }
        return null;
    }

    public ClipboardValidationResult EvaluateOutbound(
        string? mimeType,
        ReadOnlySpan<byte> payload,
        bool isSensitive,
        long nowMs)
    {
        if (nowMs <= 0)
        {
            return new ClipboardValidationResult(false, null, null, "invalid_timestamp");
        }

        if (isSensitive)
        {
            return new ClipboardValidationResult(false, null, null, "sensitive_content_blocked");
        }

        var normalized = NormalizeAllowedMimeType(mimeType);
        if (normalized is null)
        {
            return new ClipboardValidationResult(false, null, null, "unsupported_mime_type");
        }

        if (payload.IsEmpty)
        {
            return new ClipboardValidationResult(false, normalized, null, "empty_payload");
        }

        var maxBytes = TextMimeTypes.Contains(normalized) ? MaxTextBytes : MaxImageBytes;
        if (payload.Length > maxBytes)
        {
            return new ClipboardValidationResult(false, normalized, null, "payload_too_large");
        }

        var digest = ComputeDigestHex(normalized, payload);
        lock (_syncRoot)
        {
            PruneExpiredLocked(nowMs);
            if (_recentRemoteDigests.TryGetValue(digest, out var entry) && entry.ExpiresAt > nowMs)
            {
                return new ClipboardValidationResult(false, normalized, digest, "echo_suppressed");
            }
        }

        return new ClipboardValidationResult(true, normalized, digest, null);
    }

    public ClipboardValidationResult RecordInbound(
        string? mimeType,
        ReadOnlySpan<byte> payload,
        long nowMs)
    {
        if (nowMs <= 0)
        {
            return new ClipboardValidationResult(false, null, null, "invalid_timestamp");
        }

        var normalized = NormalizeAllowedMimeType(mimeType);
        if (normalized is null)
        {
            return new ClipboardValidationResult(false, null, null, "unsupported_mime_type");
        }

        if (payload.IsEmpty)
        {
            return new ClipboardValidationResult(false, normalized, null, "empty_payload");
        }

        var maxBytes = TextMimeTypes.Contains(normalized) ? MaxTextBytes : MaxImageBytes;
        if (payload.Length > maxBytes)
        {
            return new ClipboardValidationResult(false, normalized, null, "payload_too_large");
        }

        var digest = ComputeDigestHex(normalized, payload);
        var expiresAt = nowMs > long.MaxValue - _echoWindowMs ? long.MaxValue : nowMs + _echoWindowMs;

        lock (_syncRoot)
        {
            PruneExpiredLocked(nowMs);

            if (_recentRemoteDigests.TryGetValue(digest, out var existing))
            {
                _lruOrder.Remove(existing.Node);
                _lruOrder.AddLast(existing.Node);
                _recentRemoteDigests[digest] = (expiresAt, existing.Node);
            }
            else
            {
                while (_recentRemoteDigests.Count >= _maxEchoEntries && _lruOrder.First is not null)
                {
                    var oldest = _lruOrder.First;
                    _lruOrder.RemoveFirst();
                    _recentRemoteDigests.Remove(oldest.Value);
                }

                var newNode = _lruOrder.AddLast(digest);
                _recentRemoteDigests[digest] = (expiresAt, newNode);
            }
        }

        return new ClipboardValidationResult(true, normalized, digest, null);
    }

    private void PruneExpiredLocked(long nowMs)
    {
        var node = _lruOrder.First;
        while (node is not null)
        {
            var next = node.Next;
            if (_recentRemoteDigests.TryGetValue(node.Value, out var entry) && entry.ExpiresAt <= nowMs)
            {
                _recentRemoteDigests.Remove(node.Value);
                _lruOrder.Remove(node);
            }
            node = next;
        }
    }
}
