using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Coval.Core.Media;
using Coval.Core.Security;
using Coval.Core.Session;
using Coval.Core.Transport;
using Coval.Transport.WebRtc;

namespace Coval.Platform.Windows;

/// <summary>
/// Real Windows desktop capture + GPU Hardware HEVC (default) / H.264 encoder streaming over "CVMD" mTLS.
/// Supports seamless in-place live resolution and bitrate reconfiguration without dropping the stream.
/// </summary>
public sealed partial class WindowsScreenCastSender : IDisposable
{
    private const string NativeDll = "Coval.ScreenEnc.dll";

    [LibraryImport(NativeDll)]
    private static partial nint coval_enc_create(int maxLongEdge, int fps, int bitrateBps, out int outWidth, out int outHeight, out int outCodecFlag);

    [LibraryImport(NativeDll)]
    private static partial int coval_enc_reconfigure(nint handle, int maxLongEdge, int bitrateBps, out int outWidth, out int outHeight, out int outCodecFlag);

    [LibraryImport(NativeDll)]
    private static partial int coval_enc_capture_frame(nint handle, [Out] byte[] outBuf, int outBufCap, out int outFlags, out int outWidth, out int outHeight);

    [LibraryImport(NativeDll)]
    private static partial void coval_enc_set_bitrate(nint handle, int bitrateBps);

    [LibraryImport(NativeDll)]
    private static partial void coval_enc_destroy(nint handle);

    private readonly string _peerId;
    private readonly string _host;
    private readonly int _port;
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly int _fps;
    private readonly Action<string>? _onStatus;
    private readonly Action? _onStopped;
    private readonly bool _enableAudio;
    private readonly ConcurrentQueue<CvmdVideoFrame> _audioQueue = new();

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private WindowsAudioLoopbackCapture? _audioCapture;
    private CvmdAudioOpusEncoder? _opusEncoder;
    private readonly ReaderWriterLockSlim _handleLock = new();
    private nint _encHandle;
    private int _maxLongEdge;
    private int _bitrateBps;
    private volatile bool _running;

    public bool IsRunning => _running;
    public string PeerId => _peerId;
    public int Width { get; private set; }
    public int Height { get; private set; }

    public WindowsScreenCastSender(
        string peerId,
        string host,
        int port,
        DeviceIdentity identity,
        TrustStore trustStore,
        int maxLongEdge = 0,
        int fps = 60,
        int initialBitrateBps = 10_000_000,
        Action<string>? onStatus = null,
        Action? onStopped = null,
        bool enableAudio = true)
    {
        _peerId = peerId;
        _host = host;
        _port = port;
        _identity = identity;
        _trustStore = trustStore;
        _maxLongEdge = Math.Max(0, maxLongEdge);
        _fps = Math.Clamp(fps, 15, 60);
        _bitrateBps = Math.Clamp(initialBitrateBps, 1_500_000, 50_000_000);
        _onStatus = onStatus;
        _onStopped = onStopped;
        _enableAudio = enableAudio;
    }

    public void Start()
    {
        if (_running) return;
        _running = true;
        _cts = new CancellationTokenSource();
        CancellationToken ct = _cts.Token;
        _loopTask = Task.Run(() => RunLoopAsync(ct), ct);
    }

    public void UpdateBitrate(int bitrateBps)
    {
        _bitrateBps = Math.Clamp(bitrateBps, 1_500_000, 50_000_000);
        _handleLock.EnterReadLock();
        try
        {
            if (_encHandle != 0) coval_enc_set_bitrate(_encHandle, _bitrateBps);
        }
        catch (Exception ex) { Trace.TraceWarning($"[ScreenCastSender] UpdateBitrate failed: {ex.Message}"); }
        finally { _handleLock.ExitReadLock(); }
    }

    public void ReconfigureResolution(int maxLongEdge)
    {
        _maxLongEdge = Math.Max(0, maxLongEdge);
        string? statusMsg = null;
        _handleLock.EnterReadLock();
        try
        {
            if (_encHandle != 0 && coval_enc_reconfigure(_encHandle, _maxLongEdge, _bitrateBps, out int w, out int hgt, out int codecFlag) != 0)
            {
                Width = w;
                Height = hgt;
                string codecName = codecFlag == CvmdStreamProtocol.CodecAv1 ? "AV1" : codecFlag == CvmdStreamProtocol.CodecHevc ? "HEVC" : "H.264";
                statusMsg = $"正在共享电脑屏幕 · {codecName} · {w}×{hgt}";
            }
        }
        catch (Exception ex) { Trace.TraceWarning($"[ScreenCastSender] ReconfigureResolution failed: {ex.Message}"); }
        finally { _handleLock.ExitReadLock(); }
        if (statusMsg is not null) _onStatus?.Invoke(statusMsg);
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        nint enc = 0;
        try
        {
            _onStatus?.Invoke("正在连接对端接收通道…");
            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dialCts.CancelAfter(TimeSpan.FromSeconds(6));
            await using LanTlsSessionTransport transport = await LanTlsSessionTransport.ConnectAsync(
                _host, _port, _identity, _trustStore, TransportLinkKind.Lan, _peerId, dialCts.Token).ConfigureAwait(false);

            await transport.RawStream.WriteAsync(CvmdStreamProtocol.MagicBytes, ct).ConfigureAwait(false);
            await transport.RawStream.FlushAsync(ct).ConfigureAwait(false);

            enc = coval_enc_create(_maxLongEdge, _fps, _bitrateBps, out int w, out int h, out int codecFlag);
            if (enc == 0)
            {
                _onStatus?.Invoke("本机屏幕编码器初始化失败");
                return;
            }
            _handleLock.EnterWriteLock();
            try { _encHandle = enc; } finally { _handleLock.ExitWriteLock(); }
            Width = w;
            Height = h;
            string codecName = codecFlag == CvmdStreamProtocol.CodecAv1 ? "AV1" : codecFlag == CvmdStreamProtocol.CodecHevc ? "HEVC" : "H.264";
            _onStatus?.Invoke($"正在共享电脑屏幕 · {codecName} · {w}×{h}");

            if (_enableAudio)
            {
                _opusEncoder = CvmdAudioOpusEncoder.TryCreate();
                _audioCapture = new WindowsAudioLoopbackCapture((pcm, sr, ch, monoUs) =>
                {
                    while (_audioQueue.Count >= 16) _audioQueue.TryDequeue(out _);
                    CvmdVideoFrame audioFrame = _opusEncoder is not null
                        && sr == _opusEncoder.SampleRate
                        && ch == _opusEncoder.Channels
                        && _opusEncoder.TryEncodePcm16Bytes(pcm, out byte[] opusPacket)
                            ? CvmdStreamProtocol.CreateAudioOpusFrame(sr, ch, monoUs, opusPacket)
                            : CvmdStreamProtocol.CreateAudioPcmFrame(sr, ch, monoUs, pcm);
                    _audioQueue.Enqueue(audioFrame);
                });
                _audioCapture.Start();
            }

            byte[] frameBuf = new byte[4 * 1024 * 1024];
            int baseIntervalMs = Math.Max(1, 1000 / _fps);
            long frameIntervalTicks = Stopwatch.Frequency / _fps;
            long nextTick = Stopwatch.GetTimestamp();
            int emptyFrames = 0;

            while (!ct.IsCancellationRequested)
            {
                int drainedAudio = 0;
                while (drainedAudio < 4 && _audioQueue.TryDequeue(out CvmdVideoFrame audioFrame))
                {
                    await CvmdStreamProtocol.WriteFrameAsync(transport.RawStream, audioFrame, ct).ConfigureAwait(false);
                    drainedAudio++;
                }

                int len = coval_enc_capture_frame(enc, frameBuf, frameBuf.Length, out int flags, out int fw, out int fh);
                if (len == -1)
                {
                    _onStatus?.Invoke("编码器异常，已停止共享电脑屏幕");
                    break;
                }
                if (len > 0)
                {
                    emptyFrames = 0;
                    byte[] payload = new byte[len];
                    Buffer.BlockCopy(frameBuf, 0, payload, 0, len);
                    long monoUs = Stopwatch.GetTimestamp() * 1_000_000L / Stopwatch.Frequency;
                    var frame = new CvmdVideoFrame((byte)(flags & 0xFF), fw, fh, monoUs, payload);
                    await CvmdStreamProtocol.WriteFrameAsync(transport.RawStream, frame, ct).ConfigureAwait(false);
                }
                else
                {
                    emptyFrames++;
                }
                if (emptyFrames > 2)
                {
                    int backoffMs = PowerAdaptivePolicy.ScreenCastNextFrameDelayMs(baseIntervalMs, emptyFrames);
                    await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                    nextTick = Stopwatch.GetTimestamp();
                }
                else
                {
                    nextTick += frameIntervalTicks;
                    long now = Stopwatch.GetTimestamp();
                    if (nextTick > now)
                    {
                        int sleepMs = (int)((nextTick - now) * 1000L / Stopwatch.Frequency);
                        if (sleepMs > 0) await Task.Delay(sleepMs, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        nextTick = now;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _onStatus?.Invoke($"屏幕共享中断：{ex.Message}");
        }
        finally
        {
            _audioCapture?.Dispose();
            _audioCapture = null;
            _opusEncoder?.Dispose();
            _opusEncoder = null;
            while (_audioQueue.TryDequeue(out _)) { }
            nint toDestroy;
            _handleLock.EnterWriteLock();
            try
            {
                toDestroy = _encHandle != 0 ? _encHandle : enc;
                _encHandle = 0;
            }
            finally { _handleLock.ExitWriteLock(); }
            if (toDestroy != 0) { try { coval_enc_destroy(toDestroy); } catch (Exception ex) { Trace.TraceWarning($"[ScreenCastSender] Encoder destroy failed: {ex.Message}"); } }
            _running = false;
            _onStopped?.Invoke();
        }
    }

    public void Stop()
    {
        _running = false;
        try { _cts?.Cancel(); } catch (ObjectDisposedException) { /* already disposed */ } catch (Exception ex) { Trace.TraceWarning($"[ScreenCastSender] Stop cancel failed: {ex.Message}"); }
    }

    public void Dispose()
    {
        Stop();
    }
}
