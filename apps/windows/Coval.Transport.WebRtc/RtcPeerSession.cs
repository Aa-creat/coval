using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Coval.Core.Transport;

namespace Coval.Transport.WebRtc;

public static class RtcPeerState
{
    public const int New = 0;
    public const int Connecting = 1;
    public const int Connected = 2;
    public const int Disconnected = 3;
    public const int Failed = 4;
    public const int Closed = 5;
}

/// <summary>
/// Zero-reflection, PublishTrimmed-safe wrapper around libdatachannel PeerConnection
/// with three PR-SCTP channels (media-ctrl, video-main maxRetransmits=2, audio-main unordered/0).
/// Uses [UnmanagedCallersOnly] static trampolines so no runtime delegate marshaling is needed.
/// </summary>
public sealed class RtcPeerSession : IDisposable
{
    private static readonly ConcurrentDictionary<int, RtcPeerSession> PeerTable = new();
    private static readonly ConcurrentDictionary<int, RtcPeerSession> ChannelTable = new();
    private static int _sctpInitialized;
    private static readonly Lazy<bool> NativeAvailable = new(ProbeNativeLibrary);

    private int _pcId = -1;
    private int _ctrlDcId = -1;
    private int _videoDcId = -1;
    private int _audioDcId = -1;
    private volatile bool _ctrlOpen;
    private volatile bool _videoOpen;
    private volatile bool _audioOpen;
    private int _ctrlOpenNotified;
    private int _disposed;

    public static bool IsNativeLibraryAvailable => NativeAvailable.Value;
    public bool IsControlOpen => _ctrlOpen && Volatile.Read(ref _disposed) == 0;

    public string PeerId { get; }
    public string SessionId { get; }

    public event Action<string, string>? LocalDescriptionReady;
    public event Action<string, string>? LocalCandidateReady;
    public event Action<int>? StateChanged;
    public event Action? ControlChannelOpen;
    public event Action? ControlChannelClosed;
    public event Action<string, byte[]>? BinaryMessageReceived;

    public RtcPeerSession(string peerId, string sessionId)
    {
        PeerId = peerId;
        SessionId = sessionId;
    }

    public bool TryOpenAsOfferer(string? bindAddress = null, string[]? iceServers = null)
    {
        if (!EnsurePeerConnection(bindAddress, iceServers)) return false;
        var ctrlInit = RtcNative.CreateControlChannelInit();
        var videoInit = RtcNative.CreateVideoChannelInit();
        var audioInit = RtcNative.CreateAudioChannelInit();

        int ctrlDc = RtcNative.RtcCreateDataChannelEx(_pcId, "media-ctrl", in ctrlInit);
        Volatile.Write(ref _ctrlDcId, ctrlDc);
        AttachDataChannel(ctrlDc);
        int videoDc = RtcNative.RtcCreateDataChannelEx(_pcId, "video-main", in videoInit);
        Volatile.Write(ref _videoDcId, videoDc);
        AttachDataChannel(videoDc);
        int audioDc = RtcNative.RtcCreateDataChannelEx(_pcId, "audio-main", in audioInit);
        Volatile.Write(ref _audioDcId, audioDc);
        AttachDataChannel(audioDc);
        return RtcNative.RtcSetLocalDescription(_pcId, "offer") == RtcNative.ErrSuccess;
    }

    public bool TryAcceptRemoteOffer(string sdp, string? bindAddress = null, string[]? iceServers = null)
    {
        if (!EnsurePeerConnection(bindAddress, iceServers)) return false;
        return RtcNative.RtcSetRemoteDescription(_pcId, sdp, "offer") == RtcNative.ErrSuccess;
    }

    public unsafe bool TrySendControl(ReadOnlySpan<byte> payload)
    {
        int dc = _ctrlDcId;
        if (dc < 0 || !_ctrlOpen || payload.IsEmpty || Volatile.Read(ref _disposed) != 0) return false;
        fixed (byte* ptr = payload)
        {
            return RtcNative.RtcSendMessage(dc, (nint)ptr, payload.Length) >= 0;
        }
    }

    public bool TryAcceptRemoteAnswer(string sdp) =>
        _pcId >= 0 && RtcNative.RtcSetRemoteDescription(_pcId, sdp, "answer") == RtcNative.ErrSuccess;

    public bool TryAddRemoteCandidate(string candidate, string mid) =>
        _pcId >= 0 && RtcNative.RtcAddRemoteCandidate(_pcId, candidate, mid) == RtcNative.ErrSuccess;

    public unsafe bool TrySendVideoFragment(ReadOnlySpan<byte> packet)
    {
        int dc = _videoDcId;
        if (dc < 0 || !_videoOpen || packet.IsEmpty || Volatile.Read(ref _disposed) != 0) return false;
        fixed (byte* ptr = packet)
        {
            return RtcNative.RtcSendMessage(dc, (nint)ptr, packet.Length) >= 0;
        }
    }

    public unsafe bool TrySendAudioFragment(ReadOnlySpan<byte> packet)
    {
        int dc = _audioDcId;
        if (dc < 0 || !_audioOpen || packet.IsEmpty || Volatile.Read(ref _disposed) != 0) return false;
        fixed (byte* ptr = packet)
        {
            return RtcNative.RtcSendMessage(dc, (nint)ptr, packet.Length) >= 0;
        }
    }

    public long GetVideoBufferedBytes()
    {
        int dc = _videoDcId;
        if (dc < 0 || Volatile.Read(ref _disposed) != 0) return 0;
        return Math.Max(0, RtcNative.RtcGetBufferedAmount(dc));
    }

    public long GetControlBufferedBytes()
    {
        int dc = _ctrlDcId;
        if (dc < 0 || Volatile.Read(ref _disposed) != 0) return 0;
        return Math.Max(0, RtcNative.RtcGetBufferedAmount(dc));
    }

    public bool TrySendControlWithBackoff(ReadOnlySpan<byte> payload, WanBackoffScheduler scheduler)
    {
        // Control envelopes are atomic and must never be dropped by the 32 KiB bulk-data chunk cap.
        // Only respect congestion pause watermark here; callers may pace before sending.
        if (payload.IsEmpty || scheduler.ShouldPauseBulkData(GetControlBufferedBytes())) return false;
        return TrySendControl(payload);
    }

    public const int MaxNativeMessageBytes = 1024 * 1024;

    public static unsafe byte[]? CopyNativeMessagePayload(nint msgPtr, int size)
    {
        if (msgPtr == 0 || size == 0 || size == int.MinValue) return null;
        if (size > 0)
        {
            if (size > MaxNativeMessageBytes) return null;
            byte[] copy = new byte[size];
            new ReadOnlySpan<byte>((void*)msgPtr, size).CopyTo(copy);
            return copy;
        }

        // libdatachannel rtcMessageCallbackFunc passes size < 0 for null-terminated UTF-8 text frames:
        // size < -1 conveys -(strlen + 1); size == -1 requires bounded NUL scan. Copy raw bytes directly.
        byte* ptr = (byte*)msgPtr;
        int len;
        if (size < -1)
        {
            int maxLen = (-size) - 1;
            if (maxLen <= 0 || maxLen > MaxNativeMessageBytes) return null;
            ReadOnlySpan<byte> bounded = new(ptr, maxLen);
            int nul = bounded.IndexOf((byte)0);
            len = nul >= 0 ? nul : maxLen;
        }
        else
        {
            len = 0;
            while (len < MaxNativeMessageBytes && ptr[len] != 0) len++;
            if (len >= MaxNativeMessageBytes) return null;
        }

        if (len <= 0) return null;
        byte[] textBytes = new byte[len];
        new ReadOnlySpan<byte>(ptr, len).CopyTo(textBytes);
        return textBytes;
    }

    public bool TrySendVideoWithBackoff(ReadOnlySpan<byte> packet, WanBackoffScheduler scheduler)
    {
        if (scheduler.ShouldPauseBulkData(GetVideoBufferedBytes())) return false;
        int allowed = scheduler.ComputeNextChunkSize(packet.Length, GetVideoBufferedBytes());
        if (allowed <= 0 || allowed < packet.Length) return false;
        return TrySendVideoFragment(packet);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _ctrlOpen = false;
        _videoOpen = false;
        _audioOpen = false;
        CloseChannel(ref _ctrlDcId);
        CloseChannel(ref _videoDcId);
        CloseChannel(ref _audioDcId);
        int pc = Interlocked.Exchange(ref _pcId, -1);
        if (pc >= 0)
        {
            PeerTable.TryRemove(pc, out _);
            try { RtcNative.RtcClosePeerConnection(pc); RtcNative.RtcDeletePeerConnection(pc); }
            catch (Exception ex) { LogNativeCallbackError("DisposePeerConnection", ex); }
        }
    }

    private unsafe bool EnsurePeerConnection(string? bindAddress, string[]? iceServers)
    {
        if (_pcId >= 0) return true;
        if (!IsNativeLibraryAvailable || Volatile.Read(ref _disposed) != 0) return false;

        if (Interlocked.CompareExchange(ref _sctpInitialized, 1, 0) == 0)
        {
            RtcSctpSettings sctp = RtcNative.CreateLowLatencyProfile();
            RtcNative.RtcSetSctpSettings(in sctp);
        }

        nint bindPtr = string.IsNullOrWhiteSpace(bindAddress) ? 0 : Marshal.StringToCoTaskMemUTF8(bindAddress);
        nint[] icePtrs = iceServers is { Length: > 0 } ? new nint[iceServers.Length] : [];
        nint iceArrayPtr = 0;
        try
        {
            if (icePtrs.Length > 0)
            {
                iceArrayPtr = Marshal.AllocCoTaskMem(icePtrs.Length * nint.Size);
                for (int i = 0; i < icePtrs.Length; i++)
                {
                    icePtrs[i] = Marshal.StringToCoTaskMemUTF8(iceServers![i]);
                    Marshal.WriteIntPtr(iceArrayPtr, i * nint.Size, icePtrs[i]);
                }
            }
            var cfg = new RtcConfiguration
            {
                IceServers = iceArrayPtr,
                IceServersCount = icePtrs.Length,
                BindAddress = bindPtr,
                EnableIceTcp = 1
            };
            int pc = RtcNative.RtcCreatePeerConnection(in cfg);
            if (pc < 0) return false;
            _pcId = pc;
            PeerTable[pc] = this;

            delegate* unmanaged[Cdecl]<int, nint, nint, nint, void> descCb = &OnLocalDescNative;
            delegate* unmanaged[Cdecl]<int, nint, nint, nint, void> candCb = &OnLocalCandNative;
            delegate* unmanaged[Cdecl]<int, int, nint, void> stateCb = &OnStateChangeNative;
            delegate* unmanaged[Cdecl]<int, int, nint, void> dcCb = &OnDataChannelNative;
            RtcNative.RtcSetLocalDescriptionCallback(pc, (nint)descCb);
            RtcNative.RtcSetLocalCandidateCallback(pc, (nint)candCb);
            RtcNative.RtcSetStateChangeCallback(pc, (nint)stateCb);
            RtcNative.RtcSetDataChannelCallback(pc, (nint)dcCb);
            return true;
        }
        finally
        {
            foreach (nint p in icePtrs) if (p != 0) Marshal.FreeCoTaskMem(p);
            if (iceArrayPtr != 0) Marshal.FreeCoTaskMem(iceArrayPtr);
            if (bindPtr != 0) Marshal.FreeCoTaskMem(bindPtr);
        }
    }

    private unsafe int AttachDataChannel(int dc)
    {
        if (dc < 0) return -1;
        ChannelTable[dc] = this;
        delegate* unmanaged[Cdecl]<int, nint, void> openCb = &OnDcOpenNative;
        delegate* unmanaged[Cdecl]<int, nint, void> closeCb = &OnDcClosedNative;
        delegate* unmanaged[Cdecl]<int, nint, int, nint, void> msgCb = &OnDcMessageNative;
        RtcNative.RtcSetOpenCallback(dc, (nint)openCb);
        RtcNative.RtcSetClosedCallback(dc, (nint)closeCb);
        RtcNative.RtcSetMessageCallback(dc, (nint)msgCb);
        if (RtcNative.RtcIsOpen(dc)) HandleChannelOpen(dc);
        return dc;
    }

    private void HandleChannelOpen(int dc)
    {
        if (dc == Volatile.Read(ref _ctrlDcId))
        {
            _ctrlOpen = true;
            if (Interlocked.Exchange(ref _ctrlOpenNotified, 1) == 0) ControlChannelOpen?.Invoke();
        }
        else if (dc == Volatile.Read(ref _videoDcId)) _videoOpen = true;
        else if (dc == Volatile.Read(ref _audioDcId)) _audioOpen = true;
    }

    private static void CloseChannel(ref int dcField)
    {
        int dc = Interlocked.Exchange(ref dcField, -1);
        if (dc < 0) return;
        ChannelTable.TryRemove(dc, out _);
        try { RtcNative.RtcClose(dc); RtcNative.RtcDeleteDataChannel(dc); }
        catch (Exception ex) { LogNativeCallbackError("CloseChannel", ex); }
    }

    private static void LogNativeCallbackError(string context, Exception ex)
    {
        try
        {
            Trace.TraceWarning($"[RtcPeerSession] {context}: {ex.GetType().Name}: {ex.Message}");
        }
        catch (Exception)
        {
            // Never allow managed exceptions to cross [UnmanagedCallersOnly] native boundaries.
        }
    }

    private static bool ProbeNativeLibrary()
    {
        if (!NativeLibrary.TryLoad("datachannel", out nint handle)) return false;
        NativeLibrary.Free(handle);
        return true;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnLocalDescNative(int pc, nint sdpPtr, nint typePtr, nint userPtr)
    {
        try
        {
            if (!PeerTable.TryGetValue(pc, out RtcPeerSession? sess)) return;
            string sdp = Marshal.PtrToStringUTF8(sdpPtr) ?? "";
            string type = Marshal.PtrToStringUTF8(typePtr) ?? "";
            if (!string.IsNullOrEmpty(sdp)) sess.LocalDescriptionReady?.Invoke(sdp, type);
        }
        catch (Exception ex) { LogNativeCallbackError("OnLocalDescNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnLocalCandNative(int pc, nint candPtr, nint midPtr, nint userPtr)
    {
        try
        {
            if (!PeerTable.TryGetValue(pc, out RtcPeerSession? sess)) return;
            string cand = Marshal.PtrToStringUTF8(candPtr) ?? "";
            string mid = Marshal.PtrToStringUTF8(midPtr) ?? "";
            if (!string.IsNullOrEmpty(cand)) sess.LocalCandidateReady?.Invoke(cand, mid);
        }
        catch (Exception ex) { LogNativeCallbackError("OnLocalCandNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnStateChangeNative(int pc, int state, nint userPtr)
    {
        try { if (PeerTable.TryGetValue(pc, out RtcPeerSession? sess)) sess.StateChanged?.Invoke(state); }
        catch (Exception ex) { LogNativeCallbackError("OnStateChangeNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDataChannelNative(int pc, int dc, nint userPtr)
    {
        try
        {
            if (!PeerTable.TryGetValue(pc, out RtcPeerSession? sess)) return;
            byte* buf = stackalloc byte[128];
            int len = RtcNative.RtcGetDataChannelLabel(dc, (nint)buf, 128);
            string label = len > 0 ? (Marshal.PtrToStringUTF8((nint)buf) ?? "") : "";
            if (label == "media-ctrl") Volatile.Write(ref sess._ctrlDcId, dc);
            else if (label.StartsWith("video-", StringComparison.Ordinal)) Volatile.Write(ref sess._videoDcId, dc);
            else if (label == "audio-main") Volatile.Write(ref sess._audioDcId, dc);
            sess.AttachDataChannel(dc);
        }
        catch (Exception ex) { LogNativeCallbackError("OnDataChannelNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDcOpenNative(int dc, nint userPtr)
    {
        try
        {
            if (!ChannelTable.TryGetValue(dc, out RtcPeerSession? sess)) return;
            sess.HandleChannelOpen(dc);
        }
        catch (Exception ex) { LogNativeCallbackError("OnDcOpenNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDcClosedNative(int dc, nint userPtr)
    {
        try
        {
            if (!ChannelTable.TryGetValue(dc, out RtcPeerSession? sess)) return;
            if (dc == Volatile.Read(ref sess._ctrlDcId)) { sess._ctrlOpen = false; Volatile.Write(ref sess._ctrlOpenNotified, 0); sess.ControlChannelClosed?.Invoke(); }
            else if (dc == Volatile.Read(ref sess._videoDcId)) sess._videoOpen = false;
            else if (dc == Volatile.Read(ref sess._audioDcId)) sess._audioOpen = false;
        }
        catch (Exception ex) { LogNativeCallbackError("OnDcClosedNative", ex); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDcMessageNative(int dc, nint msgPtr, int size, nint userPtr)
    {
        try
        {
            if (msgPtr == 0 || size == 0 || !ChannelTable.TryGetValue(dc, out RtcPeerSession? sess)) return;
            string ch = dc == Volatile.Read(ref sess._videoDcId) ? "video-main" : dc == Volatile.Read(ref sess._audioDcId) ? "audio-main" : "media-ctrl";
            if (size < 0 && ch != "media-ctrl") return;
            byte[]? copy = CopyNativeMessagePayload(msgPtr, size);
            if (copy is null || copy.Length == 0) return;
            sess.BinaryMessageReceived?.Invoke(ch, copy);
        }
        catch (Exception ex) { LogNativeCallbackError("OnDcMessageNative", ex); }
    }
}
