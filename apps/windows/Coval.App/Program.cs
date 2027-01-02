using System.Text.Json;
using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Session;
using Coval.Core.Vfs;
using Coval.Platform.Windows;
using Coval.Transport.WebRtc;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Contains("--ci-smoke-test", StringComparer.Ordinal))
        {
            return RunHeadlessTrimSmokeTest();
        }

        int usbHostIdx = Array.IndexOf(args, "--usb-host");
        if (usbHostIdx >= 0 && usbHostIdx + 1 < args.Length && int.TryParse(args[usbHostIdx + 1], out int hostPort))
        {
            return RunLiveHostOnceAsync(hostPort, broadcastLanBeacon: false).GetAwaiter().GetResult();
        }

        int lanHostIdx = Array.IndexOf(args, "--lan-host");
        if (lanHostIdx >= 0 && lanHostIdx + 1 < args.Length && int.TryParse(args[lanHostIdx + 1], out int lanPort))
        {
            return RunLiveHostOnceAsync(lanPort, broadcastLanBeacon: true).GetAwaiter().GetResult();
        }

        using var singleInstanceMutex = new Mutex(initiallyOwned: true, name: @"Local\CovalWindowsAppSingleInstance", out bool createdNew);
        if (!createdNew)
        {
            WindowsTrayHost.SignalExistingInstanceToShow();
            return 0;
        }

        App.StartMinimized = args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(p =>
        {
            _ = p;
            var context = new SafeDispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new App();
        });
        return 0;
    }

    private static int RunHeadlessTrimSmokeTest()
    {
        WinRT.ComWrappersSupport.InitializeComWrappers();

        using JsonDocument doc = JsonDocument.Parse("{\"status\":\"smoke\"}");
        var env = new ControlEnvelope(5, "smoke-msg-0001", null, MonotonicClock.NowMs(), "ping", doc.RootElement.Clone());
        string json = JsonSerializer.Serialize(env, CovalJsonContext.Default.ControlEnvelope);
        ControlEnvelope? parsed = JsonSerializer.Deserialize(json, CovalJsonContext.Default.ControlEnvelope);
        if (parsed is null || parsed.V != 5 || parsed.Type != "ping")
        {
            throw new InvalidOperationException("Source-generated JSON round-trip failed under PublishTrimmed.");
        }

        byte[] idBlob = FileIdentityCodec.Encode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "/DCIM/test:1.jpg");
        CloudFileIdentity decoded = FileIdentityCodec.Decode(idBlob);
        if (decoded.PosixPath != "/DCIM/test:1.jpg")
        {
            throw new InvalidOperationException("FileIdentity round-trip failed.");
        }

        RtcSctpSettings sctp = RtcNative.CreateLowLatencyProfile();
        if (sctp.CongestionControlModule != RtcNative.CongestionControlRtcc || sctp.MinRetransmitTimeoutMs != 40)
        {
            throw new InvalidOperationException("Invalid SCTP settings profile.");
        }

        if (!RtcPeerSession.IsNativeLibraryAvailable)
        {
            throw new InvalidOperationException("Native datachannel.dll failed to load or initialize under PublishTrimmed.");
        }

        using (var rtcSmoke = new RtcPeerSession("smoke-peer", "smoke-session"))
        {
            if (!rtcSmoke.TryOpenAsOfferer())
            {
                throw new InvalidOperationException("Native datachannel.dll offerer creation failed under PublishTrimmed.");
            }
        }

        if (!OpusAudioCodec.TryLoadNativeLibrary())
        {
            throw new InvalidOperationException("Native opus.dll failed to load under PublishTrimmed.");
        }

        using (var opusEnc = new OpusEncoderSession())
        using (var opusDec = new OpusDecoderSession())
        {
            short[] pcmIn = new short[OpusAudioCodec.DefaultFrameSamplesPerChannel * OpusAudioCodec.DefaultChannels];
            for (int i = 0; i < OpusAudioCodec.DefaultFrameSamplesPerChannel; i++)
            {
                short s = (short)(Math.Sin(2.0 * Math.PI * 440.0 * i / OpusAudioCodec.DefaultSampleRate) * 8000.0);
                pcmIn[i * 2] = s;
                pcmIn[i * 2 + 1] = s;
            }
            byte[] encoded = new byte[OpusAudioCodec.MaxPacketBytes];
            short[] pcmOut = new short[pcmIn.Length];
            int nBytes = opusEnc.Encode(pcmIn, encoded);
            int nDecoded = opusDec.Decode(encoded.AsSpan(0, nBytes), pcmOut);
            if (nBytes <= 0 || nDecoded != OpusAudioCodec.DefaultFrameSamplesPerChannel)
            {
                throw new InvalidOperationException("Native opus.dll encode/decode smoke round-trip failed.");
            }
        }

        _ = SingleSyncRootLayout.GetDeviceVirtualFolderPath("OnePlus 13");
        _ = AdbSmartSocketProtocol.EncodeCommand("host:track-devices");
        _ = AdbUsbWakeClient.BuildUsbWakeShellCommand(47820);

        using (var smokeIdentity = Coval.Core.Security.DeviceIdentity.Generate("coval-smoke"))
        {
            if (smokeIdentity.DeviceId.Length != 64)
            {
                throw new InvalidOperationException("DeviceIdentity SPKI fingerprint generation failed.");
            }
            var qrUri = QrPairUriCodec.Encode(new QrPairUriPayload(
                5, smokeIdentity.DeviceId, new string('3', 64), ["127.0.0.1"], 47820, 1_800_000_000_000));
            QrPairUriPayload qrDecoded = QrPairUriCodec.Decode(qrUri);
            if (qrDecoded.FpHost != smokeIdentity.DeviceId)
            {
                throw new InvalidOperationException("QrPairUriCodec round-trip failed under PublishTrimmed.");
            }
        }

        var controller = DispatcherQueueController.CreateOnCurrentThread();
        if (controller.DispatcherQueue is null)
        {
            throw new InvalidOperationException("WinUI DispatcherQueue initialization failed.");
        }
        controller.ShutdownQueueAsync().AsTask().GetAwaiter().GetResult();

        Console.WriteLine("COVAL_V5_CI_SMOKE_OK");
        return 0;
    }

    private static async Task<int> RunLiveHostOnceAsync(int port, bool broadcastLanBeacon)
    {
        string logPath = Path.Combine(Path.GetTempPath(), "coval-usb-host-live.log");
        void Log(string msg)
        {
            Console.WriteLine(msg);
            File.AppendAllText(logPath, msg + Environment.NewLine);
        }
        File.WriteAllText(logPath, string.Empty);

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            using var identity = Coval.Core.Security.DeviceIdentity.Generate("coval-win-live-host");
            var trustStore = new Coval.Core.Security.TrustStore();
            var sessionMgr = new PeerSessionManager(identity, trustStore, Environment.MachineName, powerScore: 100);

            System.Net.IPAddress bindAddr = broadcastLanBeacon ? System.Net.IPAddress.Any : System.Net.IPAddress.Loopback;
            using var listener = new Coval.Core.Transport.LanTlsListener(bindAddr, port);
            listener.Start();
            Log($"COVAL_HOST_LISTENING mode={(broadcastLanBeacon ? "lan" : "usb")} port={listener.BoundPort} deviceId={identity.DeviceId[..12]}");

            using var beaconCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            Task? beaconTask = null;
            if (broadcastLanBeacon)
            {
                beaconTask = Task.Run(async () =>
                {
                    using var discovery = new LanBeaconDiscovery(listenPort: 0);
                    var beacon = new PeerBeaconPayload(5, identity.DeviceId, Environment.MachineName, "windows", listener.BoundPort, 100);
                    while (!beaconCts.IsCancellationRequested)
                    {
                        try { await discovery.BroadcastAsync(beacon, LanBeaconDiscovery.DefaultBeaconPort, beaconCts.Token); } catch { }
                        try { await Task.Delay(1500, beaconCts.Token); } catch { break; }
                    }
                });
            }

            await using Coval.Core.Transport.LanTlsSessionTransport transport = await listener.AcceptSessionAsync(
                identity, trustStore, broadcastLanBeacon ? TransportLinkKind.Lan : TransportLinkKind.Usb, cts.Token);
            beaconCts.Cancel();
            if (beaconTask is not null) { try { await beaconTask; } catch { } }
            ActivePeerSession session = await sessionMgr.HandshakeAsResponderAsync(transport, MonotonicClock.NowMs(), cts.Token);

            var responder = new Coval.Core.Pairing.SasPairingResponder(transport.RemoteSpkiFingerprint, identity.SpkiFingerprintBytes);

            ControlEnvelope commitEnv = await transport.ReceiveControlAsync(cts.Token)
                ?? throw new IOException("Peer closed before sas_commit.");
            SasCommitPayload commit = QrPairUriCodec.FromJsonElement(commitEnv.Payload, CovalJsonContext.Default.SasCommitPayload);
            SasReplyNoncePayload replyNonce = responder.OnInitiatorCommit(commit.CommitHex);
            await transport.SendControlAsync(
                sessionMgr.CreateEnvelope("sas_reply_nonce", replyNonce, CovalJsonContext.Default.SasReplyNoncePayload, MonotonicClock.NowMs(), commitEnv.Id),
                cts.Token);

            ControlEnvelope revealEnv = await transport.ReceiveControlAsync(cts.Token)
                ?? throw new IOException("Peer closed before sas_reveal.");
            SasRevealPayload reveal = QrPairUriCodec.FromJsonElement(revealEnv.Payload, CovalJsonContext.Default.SasRevealPayload);
            if (!responder.TryVerifyRevealAndDerive(reveal.NonceInitiatorHex, out string? sasCode, out string? err))
            {
                throw new InvalidOperationException($"SAS reveal verification failed: {err}");
            }

            await transport.SendControlAsync(
                sessionMgr.CreateEnvelope("pairing_confirm", new PairingConfirmPayload(sasCode), CovalJsonContext.Default.PairingConfirmPayload, MonotonicClock.NowMs(), revealEnv.Id),
                cts.Token);

            ControlEnvelope pingEnv = await transport.ReceiveControlAsync(cts.Token)
                ?? throw new IOException("Peer closed before ping.");
            if (pingEnv.Type != "ping")
            {
                throw new InvalidDataException($"Expected ping, got {pingEnv.Type}.");
            }
            using JsonDocument pongDoc = JsonDocument.Parse("{\"origin\":\"windows\"}");
            var pongEnv = new ControlEnvelope(5, "pong-00000001", pingEnv.Id, MonotonicClock.NowMs(), "pong", pongDoc.RootElement.Clone());
            await transport.SendControlAsync(pongEnv, cts.Token);

            Log($"COVAL_LIVE_USB_MTLS_OK peer={transport.PeerDeviceId[..12]} name={session.RemoteManifest.DeviceName} version={session.EffectiveVersion} sas={sasCode}");
            return 0;
        }
        catch (Exception ex)
        {
            Log($"COVAL_USB_HOST_ERROR {ex}");
            return 1;
        }
    }

    private sealed class SafeDispatcherQueueSynchronizationContext(DispatcherQueue dispatcherQueue) : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state)
        {
            dispatcherQueue.TryEnqueue(() =>
            {
                try { d(state); }
                catch (Exception ex)
                {
                    if (!string.Equals(Environment.GetEnvironmentVariable("COVAL_DIAG_LOG"), "1", StringComparison.Ordinal)) return;
                    try
                    {
                        string logPath = Path.Combine(Path.GetTempPath(), "coval-ui-sync-err.log");
                        if (File.Exists(logPath) && new FileInfo(logPath).Length > 2 * 1024 * 1024)
                            File.Move(logPath, logPath + ".1", overwrite: true);
                        File.AppendAllText(logPath, $"{DateTime.Now:HH:mm:ss.fff} {ex}\n---\n");
                    }
                    catch { }
                }
            });
        }

        public override SynchronizationContext CreateCopy() => new SafeDispatcherQueueSynchronizationContext(dispatcherQueue);
    }
}
