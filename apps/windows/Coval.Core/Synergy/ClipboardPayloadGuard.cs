using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Synergy;

public sealed record ClipboardValidationResult(
    bool Allowed,
    string? NormalizedMimeType,
    string? ContentSha256Hex,
    string? RejectReason);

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

    private readonly long _echoWindowMs;
    private readonly int _maxEchoEntries;
    private readonly Dictionary<string, long> _recentRemoteDigests = new(StringComparer.Ordinal);
    private readonly Queue<string> _insertionOrder = new();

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
        PruneExpired(nowMs);
        if (_recentRemoteDigests.TryGetValue(digest, out var expiresAt) && expiresAt > nowMs)
        {
            return new ClipboardValidationResult(false, normalized, digest, "echo_suppressed");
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
        PruneExpired(nowMs);

        if (!_recentRemoteDigests.ContainsKey(digest))
        {
            while (_recentRemoteDigests.Count >= _maxEchoEntries && _insertionOrder.Count > 0)
            {
                var oldest = _insertionOrder.Dequeue();
                _recentRemoteDigests.Remove(oldest);
            }
            _insertionOrder.Enqueue(digest);
        }

        _recentRemoteDigests[digest] = checked(nowMs + _echoWindowMs);
        return new ClipboardValidationResult(true, normalized, digest, null);
    }

    private void PruneExpired(long nowMs)
    {
        var expired = _recentRemoteDigests
            .Where(kv => kv.Value <= nowMs)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var key in expired)
        {
            _recentRemoteDigests.Remove(key);
        }
    }
}
