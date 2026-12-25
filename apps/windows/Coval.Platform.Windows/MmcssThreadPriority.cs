using System.Runtime.InteropServices;

namespace Coval.Platform.Windows;

/// <summary>
/// Registers a media decode/render or audio consumption thread with Windows MMCSS
/// ("Games" profile per spec/media-sctp.md) using zero-reflection [LibraryImport].
/// </summary>
public sealed partial class MmcssThreadPriority : IDisposable
{
    private nint _mmcssHandle;
    public bool IsActive => _mmcssHandle != 0;

    private MmcssThreadPriority(nint handle)
    {
        _mmcssHandle = handle;
    }

    public static MmcssThreadPriority Enter(string taskName = "Games")
    {
        uint taskIndex = 0;
        nint handle = AvSetMmThreadCharacteristicsW(taskName, ref taskIndex);
        return new MmcssThreadPriority(handle);
    }

    public void Dispose()
    {
        nint h = Interlocked.Exchange(ref _mmcssHandle, 0);
        if (h != 0)
        {
            AvRevertMmThreadCharacteristics(h);
        }
    }

    [LibraryImport("avrt.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint AvSetMmThreadCharacteristicsW(string taskName, ref uint taskIndex);

    [LibraryImport("avrt.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AvRevertMmThreadCharacteristics(nint avrtHandle);
}
