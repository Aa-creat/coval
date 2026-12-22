using Coval.Core.Vfs;

namespace Coval.Capabilities;

public static class SingleSyncRootLayout
{
    public const string SyncRootDisplayName = "Coval";
    public const long DefaultHydrationQuotaBytes = 2L * 1024 * 1024 * 1024;
    public const int FetchDataProgressTimeoutMs = 8_000;

    public static string GetRootPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), SyncRootDisplayName);

    public static string GetDeviceVirtualFolderPath(string rawDeviceDisplayName) =>
        Path.Combine(GetRootPath(), FileIdentityCodec.SanitizeNtfsDisplayName(rawDeviceDisplayName));
}
