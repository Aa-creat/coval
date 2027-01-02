using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Coval.Transport.WebRtc;

[StructLayout(LayoutKind.Sequential)]
public struct RtcSctpSettings
{
    public int RecvBufferSize;
    public int SendBufferSize;
    public int MaxChunksOnQueue;
    public int InitialCongestionWindow;
    public int MaxBurst;
    public int CongestionControlModule;
    public int DelayedSackTimeMs;
    public int MinRetransmitTimeoutMs;
    public int MaxRetransmitTimeoutMs;
    public int InitialRetransmitTimeoutMs;
    public int MaxRetransmitAttempts;
    public int HeartbeatIntervalMs;
}

[StructLayout(LayoutKind.Sequential)]
public struct RtcReliability
{
    public byte Unordered;
    public byte Unreliable;
    public uint MaxPacketLifeTime;
    public uint MaxRetransmits;

    public readonly bool IsUnordered => Unordered != 0;
    public readonly bool IsUnreliable => Unreliable != 0;
}

[StructLayout(LayoutKind.Sequential)]
public struct RtcConfiguration
{
    public nint IceServers;
    public int IceServersCount;
    public nint ProxyServer;
    public nint BindAddress;
    public int CertificateType;
    public nint CertificatePemFile;
    public nint KeyPemFile;
    public nint KeyPemPass;
    public int IceTransportPolicy;
    public byte EnableIceTcp;
    public byte EnableIceUdpMux;
    public byte DisableAutoNegotiation;
    public byte ForceMediaTransport;
    public ushort PortRangeBegin;
    public ushort PortRangeEnd;
    public int Mtu;
    public int MaxMessageSize;
    public byte DisableFingerprintVerification;
}

[StructLayout(LayoutKind.Sequential)]
public struct RtcDataChannelInit
{
    public RtcReliability Reliability;
    public nint Protocol;
    public byte Negotiated;
    public byte ManualStream;
    public ushort Stream;
}

public static partial class RtcNative
{
    public const int CongestionControlRtcc = 3;
    public const int ErrSuccess = 0;

    [LibraryImport("datachannel", EntryPoint = "rtcPreload")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [return: MarshalAs(UnmanagedType.I1)]
    public static partial bool RtcPreload();

    [LibraryImport("datachannel", EntryPoint = "rtcCleanup")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void RtcCleanup();

    [LibraryImport("datachannel", EntryPoint = "rtcSetSctpSettings")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetSctpSettings(in RtcSctpSettings settings);

    [LibraryImport("datachannel", EntryPoint = "rtcCreatePeerConnection")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcCreatePeerConnection(in RtcConfiguration config);

    [LibraryImport("datachannel", EntryPoint = "rtcSetLocalDescriptionCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetLocalDescriptionCallback(int pc, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetLocalCandidateCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetLocalCandidateCallback(int pc, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetStateChangeCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetStateChangeCallback(int pc, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetDataChannelCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetDataChannelCallback(int pc, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetOpenCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetOpenCallback(int id, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetClosedCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetClosedCallback(int id, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcSetMessageCallback")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetMessageCallback(int id, nint cb);

    [LibraryImport("datachannel", EntryPoint = "rtcGetDataChannelLabel")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcGetDataChannelLabel(int dc, nint buffer, int size);

    [LibraryImport("datachannel", EntryPoint = "rtcDeleteDataChannel")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcDeleteDataChannel(int dc);

    [LibraryImport("datachannel", EntryPoint = "rtcClosePeerConnection")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcClosePeerConnection(int pc);

    [LibraryImport("datachannel", EntryPoint = "rtcDeletePeerConnection")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcDeletePeerConnection(int pc);

    [LibraryImport("datachannel", EntryPoint = "rtcSetLocalDescription", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetLocalDescription(int pc, string? type);

    [LibraryImport("datachannel", EntryPoint = "rtcSetRemoteDescription", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetRemoteDescription(int pc, string sdp, string type);

    [LibraryImport("datachannel", EntryPoint = "rtcAddRemoteCandidate", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcAddRemoteCandidate(int pc, string cand, string mid);

    [LibraryImport("datachannel", EntryPoint = "rtcCreateDataChannelEx", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcCreateDataChannelEx(int pc, string label, in RtcDataChannelInit init);

    [LibraryImport("datachannel", EntryPoint = "rtcSendMessage")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSendMessage(int id, nint data, int size);

    [LibraryImport("datachannel", EntryPoint = "rtcGetBufferedAmount")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcGetBufferedAmount(int id);

    [LibraryImport("datachannel", EntryPoint = "rtcSetBufferedAmountLowThreshold")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcSetBufferedAmountLowThreshold(int id, int amount);

    [LibraryImport("datachannel", EntryPoint = "rtcIsOpen")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [return: MarshalAs(UnmanagedType.I1)]
    public static partial bool RtcIsOpen(int id);

    [LibraryImport("datachannel", EntryPoint = "rtcClose")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcClose(int id);

    [LibraryImport("datachannel", EntryPoint = "rtcDelete")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int RtcDelete(int id);

    public static RtcSctpSettings CreateLowLatencyProfile() => new()
    {
        CongestionControlModule = CongestionControlRtcc,
        InitialRetransmitTimeoutMs = 80,
        MinRetransmitTimeoutMs = 40,
        MaxRetransmitTimeoutMs = 1000,
        DelayedSackTimeMs = 5
    };

    public static RtcDataChannelInit CreateControlChannelInit() => new()
    {
        Reliability = new RtcReliability { Unordered = 0, Unreliable = 0 }
    };

    public static RtcDataChannelInit CreateVideoChannelInit() => new()
    {
        Reliability = new RtcReliability
        {
            Unordered = 0,
            Unreliable = 1,
            MaxPacketLifeTime = 0,
            MaxRetransmits = 2
        }
    };

    public static RtcDataChannelInit CreateAudioChannelInit() => new()
    {
        Reliability = new RtcReliability
        {
            Unordered = 1,
            Unreliable = 1,
            MaxPacketLifeTime = 0,
            MaxRetransmits = 0
        }
    };
}
