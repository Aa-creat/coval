using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class AdbUsbWakeClientTests
{
    [Fact]
    public void BuildReverseTunnelAndWakeCommands_ValidateSerialAndPort()
    {
        Assert.Equal(
            "host-serial:R5CX12345:reverse:forward:tcp:47820;tcp:47820",
            AdbUsbWakeClient.BuildReverseTunnelCommand("R5CX12345", 47820));
        Assert.Equal(
            "content call --uri content://dev.coval.app.usbbootstrap --method wake_usb --extra port:i:47820",
            AdbUsbWakeClient.BuildUsbWakeShellCommand(47820));

        Assert.Throws<ArgumentException>(() => AdbUsbWakeClient.BuildReverseTunnelCommand("", 47820));
        Assert.Throws<ArgumentException>(() => AdbUsbWakeClient.BuildReverseTunnelCommand("abc:host:kill", 47820));
        Assert.Throws<ArgumentException>(() => AdbUsbWakeClient.BuildReverseTunnelCommand("abc\ndef", 47820));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdbUsbWakeClient.BuildReverseTunnelCommand("R5CX12345", 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdbUsbWakeClient.BuildUsbWakeShellCommand(65536));
    }

    [Fact]
    public void ParseHexLength_ParsesValidAndThrowsIoExceptionOnMalformed()
    {
        Assert.Equal(0, AdbUsbWakeClient.ParseHexLength("0000"));
        Assert.Equal(26, AdbUsbWakeClient.ParseHexLength("001a"));
        Assert.Equal(65535, AdbUsbWakeClient.ParseHexLength("FFFF"));

        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength(""));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("001"));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("00001"));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength(" 001"));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("001 "));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("-001"));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("+001"));
        Assert.Throws<IOException>(() => AdbUsbWakeClient.ParseHexLength("ZZZZ"));
    }

    [Fact]
    public void ParseTrackDevicesPayload_ParsesEntriesAndSkipsBlankLines()
    {
        IReadOnlyList<AdbDeviceEntry> entries = AdbUsbWakeClient.ParseTrackDevicesPayload("SER1\tdevice\n\nSER2\toffline\r\n");
        Assert.Equal(2, entries.Count);
        Assert.Equal(new AdbDeviceEntry("SER1", "device"), entries[0]);
        Assert.Equal(new AdbDeviceEntry("SER2", "offline"), entries[1]);
    }
}
