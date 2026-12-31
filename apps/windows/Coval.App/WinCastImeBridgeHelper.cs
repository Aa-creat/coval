using System.Diagnostics;
using System.Globalization;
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

    private const int MaxImeCommitLength = 4096;

    public static void HandleIncomingImeState(string peerId, JsonElement payload)
    {
        ImeStatePayload? state;
        try { state = payload.Deserialize(Phase3JsonContext.Default.ImeStatePayload); }
        catch (JsonException) { return; }
        if (state is null) return;
        Phase3MediaUiHelper.NotifyRemoteImeState(peerId, state);
    }

    public static void HandleIncomingImeCommit(JsonElement payload)
    {
        ImeCommitPayload? commit;
        try { commit = payload.Deserialize(Phase3JsonContext.Default.ImeCommitPayload); }
        catch (JsonException) { return; }
        if (commit is null || string.IsNullOrEmpty(commit.Text)) return;
        string text = commit.Text;
        if (text.Length > MaxImeCommitLength)
        {
            int len = MaxImeCommitLength;
            if (char.IsHighSurrogate(text[len - 1])) len--;
            text = text[..len];
        }
        WindowsInputInjector.SendUnicodeText(text);
    }

    public static void HandleIncomingImeKey(JsonElement payload)
    {
        ImeKeyPayload? key;
        try { key = payload.Deserialize(Phase3JsonContext.Default.ImeKeyPayload); }
        catch (JsonException) { return; }
        if (key is null || !ImeKeyMap.TryMapLogicalKeyToVk(key.Key, out int vk, out bool impliedCtrl)) return;
        bool ctrl = impliedCtrl;
        bool shift = false;
        bool alt = false;
        if (key.Mods is not null)
        {
            foreach (string mod in key.Mods)
            {
                if (string.Equals(mod, "ctrl", StringComparison.OrdinalIgnoreCase) || string.Equals(mod, "control", StringComparison.OrdinalIgnoreCase)) ctrl = true;
                else if (string.Equals(mod, "shift", StringComparison.OrdinalIgnoreCase)) shift = true;
                else if (string.Equals(mod, "alt", StringComparison.OrdinalIgnoreCase)) alt = true;
            }
        }
        WindowsInputInjector.SendKeyCombo(vk, ctrl, shift, alt);
    }

    public static void HandleIncomingClipboardAck(string peerId, JsonElement payload)
    {
        ClipboardAckPayload? ack;
        try { ack = payload.Deserialize(Phase3JsonContext.Default.ClipboardAckPayload); }
        catch (JsonException) { return; }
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
        return new ControlEnvelope(5, string.Create(CultureInfo.InvariantCulture, $"imec-{seq:D8}"), null, now, "ime_commit", elem);
    }

    public static ControlEnvelope BuildImeKeyEnvelope(string key, string[]? modifiers)
    {
        long now = MonotonicClock.NowMs();
        long seq = NextInputSeq();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ImeKeyPayload("cast", seq, key, modifiers),
            Phase3JsonContext.Default.ImeKeyPayload);
        return new ControlEnvelope(5, string.Create(CultureInfo.InvariantCulture, $"imek-{seq:D8}"), null, now, "ime_key", elem);
    }

    public static ControlEnvelope BuildImeResetEnvelope(string reason)
    {
        long now = MonotonicClock.NowMs();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ImeResetPayload("cast", reason),
            Phase3JsonContext.Default.ImeResetPayload);
        return new ControlEnvelope(5, string.Create(CultureInfo.InvariantCulture, $"imer-{now:D8}"), null, now, "ime_reset", elem);
    }

    public static ControlEnvelope BuildClipboardAckEnvelope(string sourcePeerId, long clipSeq, bool applied)
    {
        long now = MonotonicClock.NowMs();
        JsonElement elem = JsonSerializer.SerializeToElement(
            new ClipboardAckPayload(sourcePeerId, clipSeq, applied),
            Phase3JsonContext.Default.ClipboardAckPayload);
        return new ControlEnvelope(5, string.Create(CultureInfo.InvariantCulture, $"cack-{clipSeq:D8}"), null, now, "clipboard_ack", elem);
    }
}
