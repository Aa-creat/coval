using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Coval.Transport.WebRtc;

/// <summary>
/// Zero-reflection, PublishTrimmed-safe P/Invoke bindings for native libopus (opus.dll).
/// Matches the 48 kHz 20ms In-band FEC audio profile compiled into Android libcoval_rtc.so.
/// </summary>
public static partial class OpusNative
{
    public const int OpusOk = 0;
    public const int ApplicationVoip = 2048;
    public const int ApplicationAudio = 2049;
    public const int ApplicationRestrictedLowDelay = 2051;

    public const int SetBitrateRequest = 4002;
    public const int SetInbandFecRequest = 4012;
    public const int SetPacketLossPercRequest = 4014;
    public const int SetComplexityRequest = 4010;
    public const int SetSignalRequest = 4024;
    public const int SignalMusic = 3002;

    [LibraryImport("opus", EntryPoint = "opus_encoder_create")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial nint OpusEncoderCreate(int fs, int channels, int application, out int error);

    [LibraryImport("opus", EntryPoint = "opus_encoder_destroy")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void OpusEncoderDestroy(nint st);

    [LibraryImport("opus", EntryPoint = "opus_encode")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int OpusEncode(nint st, nint pcm, int frameSize, nint data, int maxDataBytes);

    [LibraryImport("opus", EntryPoint = "opus_encoder_ctl")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int OpusEncoderCtlInt(nint st, int request, int value);

    [LibraryImport("opus", EntryPoint = "opus_decoder_create")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial nint OpusDecoderCreate(int fs, int channels, out int error);

    [LibraryImport("opus", EntryPoint = "opus_decoder_destroy")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial void OpusDecoderDestroy(nint st);

    [LibraryImport("opus", EntryPoint = "opus_decode")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial int OpusDecode(nint st, nint data, int len, nint pcm, int frameSize, int decodeFec);

    [LibraryImport("opus", EntryPoint = "opus_get_version_string")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    public static partial nint OpusGetVersionStringPtr();

    public static string? TryGetVersionString()
    {
        try
        {
            nint ptr = OpusGetVersionStringPtr();
            return ptr == 0 ? null : Marshal.PtrToStringUTF8(ptr);
        }
        catch (DllNotFoundException)
        {
            return null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }
}
