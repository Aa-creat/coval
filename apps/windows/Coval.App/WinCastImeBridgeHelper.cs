using System.Diagnostics;
using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// Offloads IME control frame serialization, incoming ime_state/clipboard_ack routing,
/// and Origin-Only clipboard sequence generation to keep Phase2SynergyHub and WindowsScreenCastWindow compact.
/// </summary>
internal static class WinCastImeBridgeHelper
{
    private static long _imeInputSeq;
    private static long _localClipSeq;

    public static long NextClipSeq() => Interlocked.Increment(ref _localClipSeq);
    public static long NextInputSeq() => Interlocked.Increment(ref _imeInputSeq);

    public static void HandleIncomingImeState(string peerId, JsonElement payload)
    {
        ImeStatePayload? state = payload.Deserialize(Phase3JsonContext.Default.ImeStatePayload);
        if (state is null) return;
        Phase3MediaUiHelper.NotifyRemoteImeState(peerId, state);
    }

    public static void HandleIncomingClipboardAck(string peerId, JsonElement payload)
    {
        ClipboardAckPayload? ack = payload.Deserialize(Phase3JsonContext.Default.ClipboardAckPayload);
        if (ack is null) return;
        Debug.WriteLine($"[SynergyHub] clipboard_ack from {peerId}: seq={ack.ClipSeq}, applied={ack.Applied}");
    }

    public static ControlEnvelope BuildImeCommitEnvelope(string text)
    {
        long now = MonotonicClock.NowMs();
        long seq = NextInputSeq();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ImeCommitPayload("cast", seq, text),
            Phase3JsonContext.Default.ImeCommitPayload);
        return new ControlEnvelope(5, $"imec-{seq}", null, now, "ime_commit", elem);
    }

    public static ControlEnvelope BuildImeKeyEnvelope(string key, string[]? modifiers)
    {
        long now = MonotonicClock.NowMs();
        long seq = NextInputSeq();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ImeKeyPayload("cast", seq, key, modifiers),
            Phase3JsonContext.Default.ImeKeyPayload);
        return new ControlEnvelope(5, $"imek-{seq}", null, now, "ime_key", elem);
    }

    public static ControlEnvelope BuildImeResetEnvelope(string reason)
    {
        long now = MonotonicClock.NowMs();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ImeResetPayload("cast", reason),
            Phase3JsonContext.Default.ImeResetPayload);
        return new ControlEnvelope(5, $"imer-{now}", null, now, "ime_reset", elem);
    }

    public static ControlEnvelope BuildClipboardAckEnvelope(string sourcePeerId, long clipSeq, bool applied)
    {
        long now = MonotonicClock.NowMs();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ClipboardAckPayload(sourcePeerId, clipSeq, applied),
            Phase3JsonContext.Default.ClipboardAckPayload);
        return new ControlEnvelope(5, $"cack-{clipSeq}", null, now, "clipboard_ack", elem);
    }
}
