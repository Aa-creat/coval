using System.Collections.Concurrent;
using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Transport;

namespace Coval.Core.Media;

public sealed record MediaSessionSnapshot(
    string PeerId,
    string SessionId,
    int TargetBitrateBps,
    byte ActiveEpoch,
    bool InputActive);

public sealed class Phase3MediaSessionHub
{
    private sealed class PeerMediaState
    {
        public string SessionId = "";
        public readonly MediaFrameReassembler Reassembler = new();
        public readonly MediaAbrController Abr = new();
        public readonly MinRttClockSync ClockSync = new();
        public readonly InputDeadmanGuard InputGuard = new();
    }

    private readonly ConcurrentDictionary<string, PeerMediaState> _peers = new(StringComparer.Ordinal);
    private long _msgSeq;

    public WanBackoffScheduler WanBackoff { get; } = new();
    public bool HasActiveInputGuards => _peers.Values.Any(p => p.InputGuard.IsActive);

    public event Action<string, AssembledMediaFrame>? FrameAssembled;
    public event Action<string, RtcSignalPayload>? SignalRequested;
    public event Action<string, RtcSignalPayload>? RemoteSignalReceived;
    public event Action<string, InputEventPayload>? RemoteInputReceived;
    public event Action<string, int[], int[]>? DeadmanReleased;

    public RtcSignalPayload? HandleIncomingSignal(string peerId, JsonElement payload)
    {
        RtcSignalPayload? sig = payload.Deserialize(Phase3JsonContext.Default.RtcSignalPayload);
        if (sig is null) return null;

        PeerMediaState state = _peers.GetOrAdd(peerId, _ => new PeerMediaState());
        if (!string.IsNullOrWhiteSpace(sig.SessionId)) state.SessionId = sig.SessionId;

        switch (sig.Kind)
        {
            case "offer":
            case "answer":
                WanBackoff.SetMediaActive(true);
                break;
            case "pli":
                state.Abr.UpdateBitrate(0, sig.SrttMs ?? 0.0, 0.0, pliTriggered: true);
                break;
            case "telemetry":
                double minRttMs = double.IsFinite(state.ClockSync.MinRttUs) ? state.ClockSync.MinRttUs / 1000.0 : 0.0;
                WanBackoff.UpdateRtt(sig.SrttMs ?? 0.0, minRttMs);
                state.Abr.UpdateBitrate(0, sig.SrttMs ?? 0.0, minRttMs, pliTriggered: false);
                break;
            case "stop":
                if (_peers.TryRemove(peerId, out PeerMediaState? removed) && removed.InputGuard.IsActive)
                {
                    int[] keysBefore = [.. removed.InputGuard.PressedKeys];
                    int[] btnsBefore = [.. removed.InputGuard.PressedButtons];
                    removed.InputGuard.ReleaseAll();
                    DeadmanReleased?.Invoke(peerId, keysBefore, btnsBefore);
                }
                if (_peers.IsEmpty) WanBackoff.SetMediaActive(false);
                break;
        }

        RemoteSignalReceived?.Invoke(peerId, sig);
        return sig;
    }

    public bool HandleIncomingInput(string peerId, JsonElement payload, long nowMonoMs)
    {
        InputEventPayload? evt = payload.Deserialize(Phase3JsonContext.Default.InputEventPayload);
        if (evt is null) return false;

        PeerMediaState state = _peers.GetOrAdd(peerId, _ => new PeerMediaState());
        bool released = false;
        int[] keysBefore = [];
        int[] btnsBefore = [];
        switch (evt.Kind)
        {
            case "heartbeat":
                state.InputGuard.OnHeartbeat(nowMonoMs);
                break;
            case "key_down":
                keysBefore = [.. state.InputGuard.PressedKeys];
                btnsBefore = [.. state.InputGuard.PressedButtons];
                released = state.InputGuard.OnKeyState(evt.Code, true, nowMonoMs);
                break;
            case "key_up":
                keysBefore = [.. state.InputGuard.PressedKeys];
                btnsBefore = [.. state.InputGuard.PressedButtons];
                released = state.InputGuard.OnKeyState(evt.Code, false, nowMonoMs);
                break;
            case "mouse_btn":
                state.InputGuard.OnMouseButton(evt.Code, evt.Down, nowMonoMs);
                break;
            case "release_all":
                keysBefore = [.. state.InputGuard.PressedKeys];
                btnsBefore = [.. state.InputGuard.PressedButtons];
                state.InputGuard.ReleaseAll();
                released = true;
                break;
        }

        if (released)
        {
            if (keysBefore.Length > 0 || btnsBefore.Length > 0)
            {
                DeadmanReleased?.Invoke(peerId, keysBefore, btnsBefore);
            }
            return true;
        }
        RemoteInputReceived?.Invoke(peerId, evt);
        return false;
    }

    public ReassembleResult IngestMediaPacket(string peerId, ReadOnlySpan<byte> packet, long nowMonoMs, double srttMs)
    {
        PeerMediaState state = _peers.GetOrAdd(peerId, _ => new PeerMediaState());
        ReassembleResult res = state.Reassembler.Ingest(packet, nowMonoMs, srttMs);
        if (res.CompletedFrame is { } frame)
        {
            FrameAssembled?.Invoke(peerId, frame);
        }
        if (res.RequestPli)
        {
            var pli = new RtcSignalPayload(
                string.IsNullOrWhiteSpace(state.SessionId) ? $"sess-{peerId[..Math.Min(8, peerId.Length)]}" : state.SessionId,
                "pli",
                StreamEpoch: state.Reassembler.ActiveEpoch,
                SrttMs: srttMs);
            SignalRequested?.Invoke(peerId, pli);
        }
        return res;
    }

    public int TickDeadmanGuards(long nowMonoMs)
    {
        int tripped = 0;
        foreach (KeyValuePair<string, PeerMediaState> kv in _peers)
        {
            if (kv.Value.InputGuard.IsActive)
            {
                int[] keysBefore = [.. kv.Value.InputGuard.PressedKeys];
                int[] btnsBefore = [.. kv.Value.InputGuard.PressedButtons];
                if (kv.Value.InputGuard.CheckTimeoutAndRelease(nowMonoMs))
                {
                    tripped++;
                    DeadmanReleased?.Invoke(kv.Key, keysBefore, btnsBefore);
                }
            }
        }
        return tripped;
    }

    public MediaSessionSnapshot? GetSnapshot(string peerId)
    {
        if (!_peers.TryGetValue(peerId, out PeerMediaState? state)) return null;
        return new MediaSessionSnapshot(
            peerId,
            state.SessionId,
            state.Abr.CurrentBitrateBps,
            state.Reassembler.ActiveEpoch,
            state.InputGuard.IsActive);
    }

    public ControlEnvelope BuildSignalEnvelope(RtcSignalPayload signal, long nowMonoMs) =>
        new(
            V: 5,
            Id: $"rtc-{Interlocked.Increment(ref _msgSeq):x8}",
            ReplyTo: null,
            MonoMs: nowMonoMs,
            Type: "rtc_signal",
            Payload: JsonSerializer.SerializeToElement(signal, Phase3JsonContext.Default.RtcSignalPayload));

    public ControlEnvelope BuildInputEnvelope(InputEventPayload input, long nowMonoMs) =>
        new(
            V: 5,
            Id: $"inp-{Interlocked.Increment(ref _msgSeq):x8}",
            ReplyTo: null,
            MonoMs: nowMonoMs,
            Type: "input_event",
            Payload: JsonSerializer.SerializeToElement(input, Phase3JsonContext.Default.InputEventPayload));
}
