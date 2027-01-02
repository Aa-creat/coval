using System.Buffers;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Coval.Core.Media;

namespace Coval.Platform.Windows;

/// <summary>
/// Zero-reflection Win32 waveOut PCM16 low-latency playback engine with MinRttClockSync-driven
/// +/-0.3% AudioDriftResampler clock drift compensation for incoming screencast audio streams.
/// </summary>
public sealed unsafe partial class WindowsAudioPlaybackEngine : IDisposable
{
    private const uint WaveMapper = 0xFFFFFFFF;
    private const uint WhdrDone = 0x00000001;
    private const uint WhdrPrepared = 0x00000002;
    private const int RingSize = 8;
    private const int TargetQueuedChunks = 3;
    private const int MaxResidentScratchSamples = 16_384;

    private readonly object _lock = new();
    private readonly AudioClockDriftController _clockDrift = new();
    private nint _hWaveOut;
    private int _sampleRate;
    private int _channels;
    private AudioDriftResampler? _resampler;
    private short[] _resampleScratch = [];
    private GCHandle[] _bufHandles = [];
    private byte[][] _buffers = [];
    private WaveHdr* _headers;
    private int _nextSlot;
    private volatile bool _muted;
    private volatile bool _disposed;

    public bool IsMuted
    {
        get => _muted;
        set => _muted = value;
    }

    public double LastResampleRatio => _clockDrift.LastResampleRatio;

    public static int AlignPcm16ByteLength(int byteLength, int channels)
    {
        if (byteLength <= 0 || channels < 1 || channels > 2) return 0;
        int frameBytes = channels * sizeof(short);
        return (byteLength / frameBytes) * frameBytes;
    }

    public static int ComputeResampleBufferSamples(int inputSamples, int channels, double ratio)
    {
        if (inputSamples <= 0 || channels < 1 || channels > 2) return 0;
        int inputFrames = inputSamples / channels;
        if (inputFrames <= 0) return 0;
        double clampedRatio = double.IsFinite(ratio)
            ? Math.Clamp(ratio, AudioDriftResampler.MinRatio, AudioDriftResampler.MaxRatio)
            : 1.0;
        double maxFramesD = Math.Ceiling(inputFrames / clampedRatio) + 8.0;
        if (!double.IsFinite(maxFramesD) || maxFramesD > (double)(int.MaxValue / channels)) return 0;
        return (int)maxFramesD * channels;
    }

    public void EnqueuePcm16(ReadOnlySpan<byte> pcmBytes, int sampleRate, int channels, long captureMonoUs = 0)
    {
        if (_disposed || _muted) return;
        int sr = Math.Clamp(sampleRate <= 0 ? 48_000 : sampleRate, 8_000, 96_000);
        int ch = Math.Clamp(channels <= 0 ? 2 : channels, 1, 2);
        int alignedBytes = AlignPcm16ByteLength(pcmBytes.Length, ch);
        if (alignedBytes < ch * sizeof(short)) return;
        pcmBytes = pcmBytes[..alignedBytes];

        long localRecvMonoUs = Stopwatch.GetTimestamp() * 1_000_000L / Stopwatch.Frequency;
        int inputFrames = alignedBytes / (ch * sizeof(short));
        double chunkDurationUs = inputFrames * 1_000_000.0 / sr;

        lock (_lock)
        {
            if (_disposed) return;
            if (_hWaveOut == 0 || _sampleRate != sr || _channels != ch)
            {
                if (!OpenDeviceLocked(sr, ch)) return;
            }

            int queued = CountQueuedLocked();
            double ratio = _clockDrift.ComputeResampleRatio(
                captureMonoUs,
                localRecvMonoUs,
                queued,
                TargetQueuedChunks,
                chunkDurationUs);

            ReadOnlySpan<short> inSamples = MemoryMarshal.Cast<byte, short>(pcmBytes);
            int maxOutSamples = ComputeResampleBufferSamples(inSamples.Length, ch, ratio);
            if (maxOutSamples <= 0) return;
            short[]? rented = null;
            short[] resampled;
            if (maxOutSamples <= MaxResidentScratchSamples)
            {
                if (_resampleScratch.Length < maxOutSamples) _resampleScratch = new short[maxOutSamples];
                resampled = _resampleScratch;
            }
            else
            {
                rented = ArrayPool<short>.Shared.Rent(maxOutSamples);
                resampled = rented;
            }
            try
            {
                int outSamples = _resampler!.Resample(inSamples, ratio, resampled.AsSpan(0, maxOutSamples));
                if (outSamples <= 0) return;

                int outBytes = outSamples * sizeof(short);
                int slot = FindAvailableSlotLocked();
                if (slot < 0) return;

                WaveHdr* hdr = &_headers[slot];
                if ((hdr->Flags & WhdrPrepared) != 0)
                {
                    _ = waveOutUnprepareHeader(_hWaveOut, hdr, (uint)sizeof(WaveHdr));
                }

                if (_buffers[slot].Length < outBytes)
                {
                    if (_bufHandles[slot].IsAllocated) _bufHandles[slot].Free();
                    _buffers[slot] = new byte[outBytes];
                    _bufHandles[slot] = GCHandle.Alloc(_buffers[slot], GCHandleType.Pinned);
                }

                MemoryMarshal.AsBytes(resampled.AsSpan(0, outSamples)).CopyTo(_buffers[slot]);
                hdr->LpData = _bufHandles[slot].AddrOfPinnedObject();
                hdr->BufferLength = (uint)outBytes;
                hdr->BytesRecorded = 0;
                hdr->User = 0;
                hdr->Flags = 0;
                hdr->Loops = 0;
                hdr->Next = 0;
                hdr->Reserved = 0;

                if (waveOutPrepareHeader(_hWaveOut, hdr, (uint)sizeof(WaveHdr)) == 0)
                {
                    _ = waveOutWrite(_hWaveOut, hdr, (uint)sizeof(WaveHdr));
                }
            }
            finally
            {
                if (rented is not null) ArrayPool<short>.Shared.Return(rented);
            }
        }
    }

    private bool OpenDeviceLocked(int sampleRate, int channels)
    {
        CloseDeviceLocked();
        var fmt = new WaveFormatEx
        {
            FormatTag = 1, // WAVE_FORMAT_PCM
            Channels = (ushort)channels,
            SamplesPerSec = (uint)sampleRate,
            BitsPerSample = 16,
            BlockAlign = (ushort)(channels * 2),
            AvgBytesPerSec = (uint)(sampleRate * channels * 2),
            Size = 0
        };

        uint err = waveOutOpen(out nint hwo, WaveMapper, &fmt, 0, 0, 0);
        if (err != 0 || hwo == 0) return false;

        _hWaveOut = hwo;
        _sampleRate = sampleRate;
        _channels = channels;
        _resampler = new AudioDriftResampler(channels);
        _clockDrift.Reset();
        _buffers = new byte[RingSize][];
        _bufHandles = new GCHandle[RingSize];
        _headers = (WaveHdr*)NativeMemory.AllocZeroed((nuint)RingSize, (nuint)sizeof(WaveHdr));
        int defaultBytes = (sampleRate / 50) * channels * 2 + 64;
        for (int i = 0; i < RingSize; i++)
        {
            _buffers[i] = new byte[defaultBytes];
            _bufHandles[i] = GCHandle.Alloc(_buffers[i], GCHandleType.Pinned);
            _headers[i].Flags = WhdrDone;
        }
        _nextSlot = 0;
        return true;
    }

    private int CountQueuedLocked()
    {
        int count = 0;
        for (int i = 0; i < RingSize; i++)
        {
            if ((_headers[i].Flags & WhdrPrepared) != 0 && (_headers[i].Flags & WhdrDone) == 0)
            {
                count++;
            }
        }
        return count;
    }

    private int FindAvailableSlotLocked()
    {
        for (int i = 0; i < RingSize; i++)
        {
            int idx = (_nextSlot + i) % RingSize;
            uint flags = _headers[idx].Flags;
            if ((flags & WhdrPrepared) == 0 || (flags & WhdrDone) != 0)
            {
                _nextSlot = (idx + 1) % RingSize;
                return idx;
            }
        }
        return -1;
    }

    private void CloseDeviceLocked()
    {
        if (_hWaveOut != 0)
        {
            _ = waveOutReset(_hWaveOut);
            if (_headers != null)
            {
                for (int i = 0; i < RingSize; i++)
                {
                    if ((_headers[i].Flags & WhdrPrepared) != 0)
                    {
                        _ = waveOutUnprepareHeader(_hWaveOut, &_headers[i], (uint)sizeof(WaveHdr));
                    }
                }
            }
            _ = waveOutClose(_hWaveOut);
            _hWaveOut = 0;
        }
        if (_headers != null)
        {
            NativeMemory.Free(_headers);
            _headers = null;
        }
        for (int i = 0; i < _bufHandles.Length; i++)
        {
            if (_bufHandles[i].IsAllocated) _bufHandles[i].Free();
        }
        _bufHandles = [];
        _buffers = [];
        _resampleScratch = [];
        _resampler = null;
        _clockDrift.Reset();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        lock (_lock) { CloseDeviceLocked(); }
    }

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutOpen(out nint phwo, uint uDeviceID, WaveFormatEx* pwfx, nint dwCallback, nint dwInstance, uint fdwOpen);

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutPrepareHeader(nint hwo, WaveHdr* pwh, uint cbwh);

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutWrite(nint hwo, WaveHdr* pwh, uint cbwh);

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutUnprepareHeader(nint hwo, WaveHdr* pwh, uint cbwh);

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutReset(nint hwo);

    [LibraryImport("winmm.dll")]
    private static partial uint waveOutClose(nint hwo);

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

    [StructLayout(LayoutKind.Sequential)]
    private struct WaveHdr
    {
        public nint LpData;
        public uint BufferLength;
        public uint BytesRecorded;
        public nint User;
        public uint Flags;
        public uint Loops;
        public nint Next;
        public nint Reserved;
    }
}
