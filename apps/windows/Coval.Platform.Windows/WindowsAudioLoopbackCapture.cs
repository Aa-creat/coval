using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Coval.Platform.Windows;

/// <summary>
/// Zero-reflection WASAPI system audio loopback capture using direct COM vtable calls.
/// Captures default render endpoint audio, converts IEEE float32/PCM16 mix format to 48kHz stereo PCM16
/// in 20ms (3840-byte) chunks for low-latency CVMD audio streaming, and automatically rebinds when the
/// default audio render endpoint changes or becomes invalidated (e.g. Bluetooth headset hot-swap, #115).
/// </summary>
public sealed unsafe partial class WindowsAudioLoopbackCapture : IDisposable
{
    public const int AudclntEDeviceInvalidated = unchecked((int)0x88890004);

    private const int TargetSampleRate = 48_000;
    private const int TargetChannels = 2;
    private const int ChunkFrames = 960; // 20ms @ 48kHz
    private const int ChunkBytes = ChunkFrames * TargetChannels * sizeof(short);
    private const long EndpointPollIntervalMs = 500;
    private const int RebindBackoffMs = 200;

    private const uint ClsctxAll = 23;
    private const uint CoinitMultithreaded = 0;
    private const uint AudclntSharemodeShared = 0;
    private const uint AudclntStreamflagsLoopback = 0x00020000;
    private const uint AudclntBufferflagsSilent = 0x2;
    private const ushort WaveFormatPcm = 1;
    private const ushort WaveFormatIeeeFloat = 3;
    private const ushort WaveFormatExtensible = 0xFFFE;

    private static readonly Guid ClsidMMDeviceEnumerator = new("BCDE0395-E52F-467C-8E3D-C4579291692E");
    private static readonly Guid IidIMMDeviceEnumerator = new("A95664D2-9614-4F35-A746-DE8DB63617E6");
    private static readonly Guid IidIAudioClient = new("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2");
    private static readonly Guid IidIAudioCaptureClient = new("C8ADBD64-E71E-48a0-A4DE-185C395CD317");
    private static readonly Guid SubformatIeeeFloat = new("00000003-0000-0010-8000-00AA00389B71");

    private readonly Action<byte[], int, int, long> _onPcmChunk;
    private readonly Lock _gate = new();
    private CancellationTokenSource? _cts;
    private Thread? _thread;
    private volatile bool _running;

    public WindowsAudioLoopbackCapture(Action<byte[], int, int, long> onPcmChunk)
    {
        _onPcmChunk = onPcmChunk;
    }

    public static bool ShouldRebindEndpoint(string? activeEndpointId, string? latestDefaultEndpointId, int lastHResult)
    {
        if (lastHResult == AudclntEDeviceInvalidated || lastHResult < 0) return true;
        if (!string.IsNullOrEmpty(activeEndpointId) &&
            !string.IsNullOrEmpty(latestDefaultEndpointId) &&
            !string.Equals(activeEndpointId, latestDefaultEndpointId, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        return false;
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_running) return;
            _running = true;
            _cts = new CancellationTokenSource();
            CancellationToken ct = _cts.Token;
            _thread = new Thread(() => CaptureLoop(ct))
            {
                IsBackground = true,
                Name = "CovalWasapiLoopback"
            };
            _thread.Start();
        }
    }

    private void CaptureLoop(CancellationToken ct)
    {
        int hrCom = CoInitializeEx(0, CoinitMultithreaded);
        bool comInit = hrCom >= 0;
        void* pEnum = null;

        try
        {
            Guid clsid = ClsidMMDeviceEnumerator;
            Guid iidEnum = IidIMMDeviceEnumerator;
            if (CoCreateInstance(&clsid, 0, ClsctxAll, &iidEnum, &pEnum) < 0 || pEnum == null) return;

            while (!ct.IsCancellationRequested && _running)
            {
                bool rebindRequested = RunSingleEndpointSession(pEnum, ct);
                if (!rebindRequested || ct.IsCancellationRequested || !_running) break;
                WaitInterruptible(RebindBackoffMs, ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            // Audio endpoint unavailable or disconnected; video stream continues unaffected.
        }
        finally
        {
            ReleaseCom(pEnum);
            if (comInit) CoUninitialize();
        }
    }

    private bool RunSingleEndpointSession(void* pEnum, CancellationToken ct)
    {
        void* pDev = null;
        void* pClient = null;
        void* pCap = null;
        WaveFormatEx* pMix = null;
        bool clientStarted = false;

        try
        {
            // IMMDeviceEnumerator::GetDefaultAudioEndpoint (vtable index 4): eRender=0, eConsole=0
            var getDefault = (delegate* unmanaged[Stdcall]<void*, int, int, void**, int>)(*(void***)pEnum)[4];
            if (getDefault(pEnum, 0, 0, &pDev) < 0 || pDev == null) return true;

            string? activeEndpointId = GetEndpointId(pDev);

            // IMMDevice::Activate (vtable index 3)
            Guid iidClient = IidIAudioClient;
            var activate = (delegate* unmanaged[Stdcall]<void*, Guid*, uint, void*, void**, int>)(*(void***)pDev)[3];
            if (activate(pDev, &iidClient, ClsctxAll, null, &pClient) < 0 || pClient == null) return true;

            // IAudioClient::GetMixFormat (vtable index 8)
            var getMix = (delegate* unmanaged[Stdcall]<void*, WaveFormatEx**, int>)(*(void***)pClient)[8];
            if (getMix(pClient, &pMix) < 0 || pMix == null) return true;

            int srcRate = (int)pMix->SamplesPerSec;
            int srcCh = pMix->Channels;
            bool isFloat = IsFloatFormat(pMix);
            if (srcRate < 8_000 || srcCh < 1) return true;

            // IAudioClient::Initialize (vtable index 3): 40ms buffer (400_000 * 100ns)
            var initClient = (delegate* unmanaged[Stdcall]<void*, uint, uint, long, long, WaveFormatEx*, Guid*, int>)(*(void***)pClient)[3];
            if (initClient(pClient, AudclntSharemodeShared, AudclntStreamflagsLoopback, 400_000L, 0L, pMix, null) < 0) return true;

            // IAudioClient::GetService (vtable index 14)
            Guid iidCap = IidIAudioCaptureClient;
            var getSvc = (delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)(*(void***)pClient)[14];
            if (getSvc(pClient, &iidCap, &pCap) < 0 || pCap == null) return true;

            // IAudioClient::Start (vtable index 10)
            var startClient = (delegate* unmanaged[Stdcall]<void*, int>)(*(void***)pClient)[10];
            if (startClient(pClient) < 0) return true;
            clientStarted = true;

            var getNextPkt = (delegate* unmanaged[Stdcall]<void*, uint*, int>)(*(void***)pCap)[5];
            var getBuf = (delegate* unmanaged[Stdcall]<void*, byte**, uint*, uint*, ulong*, ulong*, int>)(*(void***)pCap)[3];
            var relBuf = (delegate* unmanaged[Stdcall]<void*, uint, int>)(*(void***)pCap)[4];

            byte[] outAccum = new byte[ChunkBytes];
            int outOffset = 0;
            double resampleStep = (double)srcRate / TargetSampleRate;
            double resamplePos = 0.0;
            short prevL = 0, prevR = 0;
            bool hasPrev = false;
            long lastEndpointPollTicks = Stopwatch.GetTimestamp();
            long endpointPollTicks = Stopwatch.Frequency * EndpointPollIntervalMs / 1000L;

            while (!ct.IsCancellationRequested && _running)
            {
                long nowTicks = Stopwatch.GetTimestamp();
                if (nowTicks - lastEndpointPollTicks >= endpointPollTicks)
                {
                    lastEndpointPollTicks = nowTicks;
                    string? latestId = GetDefaultEndpointId(pEnum);
                    if (ShouldRebindEndpoint(activeEndpointId, latestId, 0))
                    {
                        return true;
                    }
                }

                uint pktFrames = 0;
                int hrPkt = getNextPkt(pCap, &pktFrames);
                if (ShouldRebindEndpoint(activeEndpointId, activeEndpointId, hrPkt)) return true;
                if (pktFrames == 0)
                {
                    Thread.Sleep(5);
                    continue;
                }

                while (pktFrames > 0 && !ct.IsCancellationRequested && _running)
                {
                    byte* pData = null;
                    uint numFrames = 0;
                    uint flags = 0;
                    ulong devPos = 0, qpcPos = 0;
                    int hrBuf = getBuf(pCap, &pData, &numFrames, &flags, &devPos, &qpcPos);
                    if (ShouldRebindEndpoint(activeEndpointId, activeEndpointId, hrBuf)) return true;

                    try
                    {
                        bool silent = (flags & AudclntBufferflagsSilent) != 0 || pData == null;
                        int frames = (int)numFrames;
                        if (frames > 0)
                        {
                            // Delay interpolation by 1 source frame (stop at frames - 1) so resamplePos -= frames
                            // enters the next packet in [-1, 0), bridging prevL/prevR -> frame[0] with zero ZOH step.
                            while (resamplePos < frames - 1)
                            {
                                short l = 0, r = 0;
                                if (!silent || (hasPrev && resamplePos < 0.0))
                                {
                                    int idx0 = (int)Math.Floor(resamplePos);
                                    double frac = resamplePos - idx0;
                                    short l0, r0, l1, r1;
                                    if (idx0 < 0)
                                    {
                                        l0 = hasPrev ? prevL : (short)0;
                                        r0 = hasPrev ? prevR : (short)0;
                                        if (silent) { l1 = 0; r1 = 0; }
                                        else ReadStereoSample(pData, 0, srcCh, isFloat, pMix->BitsPerSample, out l1, out r1);
                                    }
                                    else
                                    {
                                        ReadStereoSample(pData, idx0, srcCh, isFloat, pMix->BitsPerSample, out l0, out r0);
                                        ReadStereoSample(pData, idx0 + 1, srcCh, isFloat, pMix->BitsPerSample, out l1, out r1);
                                    }
                                    l = (short)Math.Clamp((int)Math.Round(l0 + (l1 - l0) * frac), short.MinValue, short.MaxValue);
                                    r = (short)Math.Clamp((int)Math.Round(r0 + (r1 - r0) * frac), short.MinValue, short.MaxValue);
                                }
                                outAccum[outOffset++] = (byte)(l & 0xFF);
                                outAccum[outOffset++] = (byte)((l >> 8) & 0xFF);
                                outAccum[outOffset++] = (byte)(r & 0xFF);
                                outAccum[outOffset++] = (byte)((r >> 8) & 0xFF);
                                if (outOffset >= ChunkBytes)
                                {
                                    byte[] copy = new byte[ChunkBytes];
                                    Buffer.BlockCopy(outAccum, 0, copy, 0, ChunkBytes);
                                    long monoUs = Stopwatch.GetTimestamp() * 1_000_000L / Stopwatch.Frequency;
                                    _onPcmChunk(copy, TargetSampleRate, TargetChannels, monoUs);
                                    outOffset = 0;
                                }
                                resamplePos += resampleStep;
                            }
                            if (silent) { prevL = 0; prevR = 0; }
                            else ReadStereoSample(pData, frames - 1, srcCh, isFloat, pMix->BitsPerSample, out prevL, out prevR);
                            hasPrev = true;
                            resamplePos -= frames;
                        }
                    }
                    finally
                    {
                        _ = relBuf(pCap, numFrames);
                    }

                    hrPkt = getNextPkt(pCap, &pktFrames);
                    if (ShouldRebindEndpoint(activeEndpointId, activeEndpointId, hrPkt)) return true;
                }
            }

            return false;
        }
        finally
        {
            if (clientStarted && pClient != null)
            {
                // IAudioClient::Stop (vtable index 11)
                var stopClient = (delegate* unmanaged[Stdcall]<void*, int>)(*(void***)pClient)[11];
                _ = stopClient(pClient);
            }
            if (pMix != null) CoTaskMemFree(pMix);
            ReleaseCom(pCap);
            ReleaseCom(pClient);
            ReleaseCom(pDev);
        }
    }

    private void WaitInterruptible(int totalMs, CancellationToken ct)
    {
        int remaining = totalMs;
        while (remaining > 0 && !ct.IsCancellationRequested && _running)
        {
            int slice = Math.Min(remaining, 50);
            Thread.Sleep(slice);
            remaining -= slice;
        }
    }

    private static string? GetDefaultEndpointId(void* pEnum)
    {
        if (pEnum == null) return null;
        void* pDev = null;
        var getDefault = (delegate* unmanaged[Stdcall]<void*, int, int, void**, int>)(*(void***)pEnum)[4];
        if (getDefault(pEnum, 0, 0, &pDev) < 0 || pDev == null) return null;
        try
        {
            return GetEndpointId(pDev);
        }
        finally
        {
            ReleaseCom(pDev);
        }
    }

    private static string? GetEndpointId(void* pDevice)
    {
        if (pDevice == null) return null;
        char* pId = null;
        // IMMDevice::GetId (vtable index 5)
        var getId = (delegate* unmanaged[Stdcall]<void*, char**, int>)(*(void***)pDevice)[5];
        if (getId(pDevice, &pId) < 0 || pId == null) return null;
        try
        {
            return Marshal.PtrToStringUni((nint)pId);
        }
        finally
        {
            CoTaskMemFree(pId);
        }
    }

    private static bool IsFloatFormat(WaveFormatEx* fmt)
    {
        if (fmt->FormatTag == WaveFormatIeeeFloat) return true;
        if (fmt->FormatTag == WaveFormatExtensible && fmt->Size >= 22)
        {
            Guid sub = *(Guid*)((byte*)fmt + sizeof(WaveFormatEx) + 6);
            return sub == SubformatIeeeFloat;
        }
        return false;
    }

    private static void ReadStereoSample(byte* data, int frameIdx, int channels, bool isFloat, ushort bits, out short left, out short right)
    {
        if (isFloat && bits == 32)
        {
            float* fp = (float*)data + frameIdx * channels;
            float fl = Math.Clamp(fp[0], -1.0f, 1.0f);
            float fr = channels >= 2 ? Math.Clamp(fp[1], -1.0f, 1.0f) : fl;
            left = (short)(fl * 32767.0f);
            right = (short)(fr * 32767.0f);
            return;
        }
        if (bits == 16)
        {
            short* sp = (short*)data + frameIdx * channels;
            left = sp[0];
            right = channels >= 2 ? sp[1] : left;
            return;
        }
        left = 0;
        right = 0;
    }

    private static void ReleaseCom(void* ptr)
    {
        if (ptr == null) return;
        var release = (delegate* unmanaged[Stdcall]<void*, uint>)(*(void***)ptr)[2];
        _ = release(ptr);
    }

    public void Dispose()
    {
        CancellationTokenSource? cts;
        Thread? thread;
        lock (_gate)
        {
            _running = false;
            cts = _cts;
            _cts = null;
            thread = _thread;
            _thread = null;
        }
        try { cts?.Cancel(); } catch (ObjectDisposedException) { }
        if (thread is not null && thread != Thread.CurrentThread)
        {
            try { thread.Join(500); } catch { }
        }
        try { cts?.Dispose(); } catch (ObjectDisposedException) { }
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(Guid* rclsid, nint pUnkOuter, uint dwClsContext, Guid* riid, void** ppv);

    [LibraryImport("ole32.dll")]
    private static partial void CoTaskMemFree(void* pv);

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct WaveFormatEx
    {
        public ushort FormatTag;
        public ushort Channels;
        public uint SamplesPerSec;
        public uint AvgBytesPerSec;
        public ushort BlockAlign;
        public ushort BitsPerSample;
        public ushort Size;
    }
}
