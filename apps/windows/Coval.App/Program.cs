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

        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(p =>
        {
            _ = p;
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new CovalWinUiApplication();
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

        _ = SingleSyncRootLayout.GetDeviceVirtualFolderPath("OnePlus 13");
        _ = AdbSmartSocketProtocol.EncodeCommand("host:track-devices");

        var controller = DispatcherQueueController.CreateOnCurrentThread();
        if (controller.DispatcherQueue is null)
        {
            throw new InvalidOperationException("WinUI DispatcherQueue initialization failed.");
        }
        controller.ShutdownQueueAsync().AsTask().GetAwaiter().GetResult();

        Console.WriteLine("COVAL_V5_CI_SMOKE_OK");
        return 0;
    }
}

public sealed class CovalWinUiApplication : Application
{
    private Window? _mainWindow;

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _mainWindow = new Window
        {
            Title = "Coval",
            Content = new Grid
            {
                Padding = new Thickness(24),
                Children =
                {
                    new TextBlock
                    {
                        Text = "Coval 多设备协同中心已就绪",
                        FontSize = 20
                    }
                }
            }
        };

        // Never destroy the last message-pump host window on close; hide to tray and release heavy GPU state.
        _mainWindow.AppWindow.Closing += (sender, closingArgs) =>
        {
            closingArgs.Cancel = true;
            sender.Hide();
        };

        _mainWindow.Activate();
    }
}
