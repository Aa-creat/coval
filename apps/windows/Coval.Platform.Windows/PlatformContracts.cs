using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Text;

namespace Coval.Platform.Windows;

public static class MonotonicClock
{
    public static long NowMs() => Environment.TickCount64;
}

public static class AdbSmartSocketProtocol
{
    public const int DefaultServerPort = 5037;

    public static byte[] EncodeCommand(string command)
    {
        byte[] payload = Encoding.UTF8.GetBytes(command);
        if (payload.Length > 0xFFFF)
        {
            throw new ArgumentOutOfRangeException(nameof(command), "ADB smart-socket command too long.");
        }
        string lenPrefix = payload.Length.ToString("X4");
        byte[] result = new byte[4 + payload.Length];
        Encoding.ASCII.GetBytes(lenPrefix, result.AsSpan(0, 4));
        payload.CopyTo(result.AsSpan(4));
        return result;
    }
}

[StructLayout(LayoutKind.Sequential)]
public struct NotificationUserInputData
{
    public nint Key;
    public nint Value;
}

[GeneratedComInterface]
[Guid("53E31837-6600-4A81-9395-75CFFE746F94")]
public partial interface INotificationActivationCallback
{
    [PreserveSig]
    int Activate(
        [MarshalAs(UnmanagedType.LPWStr)] string appUserModelId,
        [MarshalAs(UnmanagedType.LPWStr)] string invokedArgs,
        [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 3)] NotificationUserInputData[] data,
        uint count);
}
