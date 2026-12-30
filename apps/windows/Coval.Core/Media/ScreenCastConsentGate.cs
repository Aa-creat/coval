using Coval.Core.Protocol;

namespace Coval.Core.Media;

public readonly record struct PendingCastConsent(string PeerId, string SessionId, long RequestedMonoMs);

public readonly record struct CastConsentBeginResult(
    bool ShouldPrompt,
    PendingCastConsent? Pending,
    RtcSignalPayload? ImmediateRejectResponse);

/// <summary>
/// Fail-closed consent gate for inbound <c>cast_request</c> signals.
/// Prevents silent screen/audio capture, untrusted peer capture, and concurrent dialog flooding.
/// </summary>
public sealed class ScreenCastConsentGate
{
    public const long DefaultPromptTimeoutMs = 30_000L;

    private readonly object _sync = new();
    private readonly long _promptTimeoutMs;
    private PendingCastConsent? _pending;

    public ScreenCastConsentGate(long promptTimeoutMs = DefaultPromptTimeoutMs)
    {
        _promptTimeoutMs = promptTimeoutMs > 0 ? promptTimeoutMs : DefaultPromptTimeoutMs;
    }

    public PendingCastConsent? CurrentPending
    {
        get { lock (_sync) { return _pending; } }
    }

    public CastConsentBeginResult TryBeginPrompt(string peerId, string? sessionId, bool isTrustedPeer, long nowMonoMs)
    {
        string normalizedSessionId = string.IsNullOrWhiteSpace(sessionId) ? $"cast-{nowMonoMs:x}" : sessionId;
        if (!isTrustedPeer || string.IsNullOrWhiteSpace(peerId))
        {
            return new CastConsentBeginResult(
                ShouldPrompt: false,
                Pending: null,
                ImmediateRejectResponse: BuildResponse(normalizedSessionId, accepted: false, error: "untrusted_peer"));
        }

        lock (_sync)
        {
            if (_pending is { } existing)
            {
                if (nowMonoMs - existing.RequestedMonoMs < _promptTimeoutMs)
                {
                    return new CastConsentBeginResult(
                        ShouldPrompt: false,
                        Pending: null,
                        ImmediateRejectResponse: BuildResponse(normalizedSessionId, accepted: false, error: "consent_busy"));
                }
                _pending = null;
            }

            var created = new PendingCastConsent(peerId, normalizedSessionId, nowMonoMs);
            _pending = created;
            return new CastConsentBeginResult(
                ShouldPrompt: true,
                Pending: created,
                ImmediateRejectResponse: null);
        }
    }

    public bool TryResolve(
        string peerId,
        string sessionId,
        bool accepted,
        string? error,
        out RtcSignalPayload response)
    {
        lock (_sync)
        {
            if (_pending is not { } existing ||
                !string.Equals(existing.PeerId, peerId, StringComparison.Ordinal) ||
                !string.Equals(existing.SessionId, sessionId, StringComparison.Ordinal))
            {
                response = BuildResponse(sessionId, accepted: false, error: "stale_request");
                return false;
            }

            _pending = null;
            response = BuildResponse(sessionId, accepted, accepted ? null : (string.IsNullOrWhiteSpace(error) ? "user_denied" : error));
            return true;
        }
    }

    public void Reset()
    {
        lock (_sync) { _pending = null; }
    }

    public static RtcSignalPayload BuildResponse(string sessionId, bool accepted, string? error = null) =>
        new(sessionId, "cast_resp", Accepted: accepted, Error: accepted ? null : error);
}
