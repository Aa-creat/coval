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
    public uint MaxRetransmitAttempts;
    public uint HeartbeatIntervalMs;
}

public static partial class RtcNative
{
    public const int CongestionControlRtcc = 3;

    [LibraryImport("datachannel", EntryPoint = "rtcSetSctpSettings")]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void RtcSetSctpSettings(in RtcSctpSettings settings);

    public static RtcSctpSettings CreateLowLatencyProfile() => new()
    {
        CongestionControlModule = CongestionControlRtcc,
        InitialRetransmitTimeoutMs = 80,
        MinRetransmitTimeoutMs = 40,
        MaxRetransmitTimeoutMs = 1000,
        DelayedSackTimeMs = 5
    };
}
