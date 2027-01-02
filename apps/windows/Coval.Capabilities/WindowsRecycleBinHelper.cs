using System.Runtime.InteropServices;

namespace Coval.Capabilities;

/// <summary>
/// Moves local files and directories to the Windows Recycle Bin via Shell <c>SHFileOperationW</c>
/// (<c>FO_DELETE | FOF_ALLOWUNDO</c>) so remote VFS delete requests never permanently destroy data.
/// Uses compile-time <c>[LibraryImport]</c> with blittable pointers for .NET 10 PublishTrimmed compatibility.
/// </summary>
public static partial class WindowsRecycleBinHelper
{
    private const uint FO_DELETE = 0x0003;
    private const ushort FOF_SILENT = 0x0004;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOERRORUI = 0x0400;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SHFILEOPSTRUCTW
    {
        public IntPtr hwnd;
        public uint wFunc;
        public char* pFrom;
        public char* pTo;
        public ushort fFlags;
        public int fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public char* lpszProgressTitle;
    }

    [LibraryImport("shell32.dll", EntryPoint = "SHFileOperationW")]
    private static unsafe partial int SHFileOperationW(ref SHFILEOPSTRUCTW lpFileOp);

    public static unsafe bool TryMoveToRecycleBin(string physicalPath, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(physicalPath))
        {
            error = "无效路径";
            return false;
        }

        string normalized = NormalizeForShell(physicalPath);
        if (!File.Exists(normalized) && !Directory.Exists(normalized))
        {
            return true;
        }

        string doubleNull = normalized + "\0\0";
        fixed (char* pFrom = doubleNull)
        {
            var op = new SHFILEOPSTRUCTW
            {
                hwnd = IntPtr.Zero,
                wFunc = FO_DELETE,
                pFrom = pFrom,
                pTo = null,
                fFlags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI),
                fAnyOperationsAborted = 0,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = null
            };

            int rc = SHFileOperationW(ref op);
            if (rc == 0 && op.fAnyOperationsAborted == 0)
            {
                return true;
            }

            error = op.fAnyOperationsAborted != 0
                ? "移入回收站操作被中止"
                : $"移入回收站失败（错误码 0x{rc:X}）";
            return false;
        }
    }

    internal static string NormalizeForShell(string physicalPath)
    {
        string trimmed = physicalPath.Trim();
        if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }
        string full = Path.GetFullPath(trimmed);
        return full.Length > 3
            ? full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            : full;
    }
}
