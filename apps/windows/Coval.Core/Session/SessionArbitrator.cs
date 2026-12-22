using Coval.Core.Protocol;

namespace Coval.Core.Session;

public enum TransportLinkKind
{
    Usb,
    Lan,
    WanWebRtc
}

public interface ISessionTransport : IAsyncDisposable
{
    string PeerDeviceId { get; }
    TransportLinkKind LinkKind { get; }
    bool IsMediaStreamingActive { get; }
    ValueTask SendControlAsync(ControlEnvelope envelope, CancellationToken cancellationToken = default);
    ValueTask SendDataChunkAsync(DataChunkHeader header, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default);
}

public sealed record ConnectionDescriptor(
    string DialerId,
    string ListenerId,
    string RemoteBootId,
    ulong ConnSeq);

public enum ArbitrationDecision
{
    ReplaceExisting,
    RejectIncoming,
    KeepIncomingCloseExistingDuplicate,
    KeepExistingCloseIncomingDuplicate
}

public static class SessionArbitrator
{
    public static ArbitrationDecision Arbitrate(ConnectionDescriptor existing, ConnectionDescriptor incoming)
    {
        bool sameDirection =
            string.Equals(existing.DialerId, incoming.DialerId, StringComparison.Ordinal) &&
            string.Equals(existing.ListenerId, incoming.ListenerId, StringComparison.Ordinal);

        if (sameDirection)
        {
            // Rule A: Same-direction replacement (only compares bootId + connSeq within same direction).
            if (!string.Equals(existing.RemoteBootId, incoming.RemoteBootId, StringComparison.Ordinal))
            {
                return ArbitrationDecision.ReplaceExisting;
            }
            return incoming.ConnSeq > existing.ConnSeq
                ? ArbitrationDecision.ReplaceExisting
                : ArbitrationDecision.RejectIncoming;
        }

        bool crossDirection =
            string.Equals(existing.DialerId, incoming.ListenerId, StringComparison.Ordinal) &&
            string.Equals(existing.ListenerId, incoming.DialerId, StringComparison.Ordinal);

        if (!crossDirection)
        {
            throw new ArgumentException("Connections do not belong to the same peer pair.");
        }

        // Rule B: Cross-direction simultaneous open tie-breaker (deterministic dialerId < listenerId).
        bool incomingWins = string.CompareOrdinal(incoming.DialerId, incoming.ListenerId) < 0;
        return incomingWins
            ? ArbitrationDecision.KeepIncomingCloseExistingDuplicate
            : ArbitrationDecision.KeepExistingCloseIncomingDuplicate;
    }

    public static bool ShouldYieldWanBulkData(bool isMediaActive, uint currentBufferedAmount, int srttMs, int minRttMs)
    {
        if (!isMediaActive)
        {
            return false;
        }
        return currentBufferedAmount > DataChunkHeader.WanMediaActiveLowWatermarkBytes ||
               srttMs > minRttMs + 25;
    }
}
