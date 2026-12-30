using System.Text;
using Coval.Capabilities;
using Coval.Core.Protocol;
using Coval.Core.Vfs;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class CapabilitiesAndPlatformTests
{
    [Fact]
    public void WinFspPathMapperSanitizesResolvesRenamesAndInvalidates()
    {
        var mapper = new WinFspPathMapper();
        Assert.True(WinFspPathMapper.IsSystemNoisePath(@"\desktop.ini"));
        Assert.True(WinFspPathMapper.IsSystemNoisePath(@"\DCIM\Thumbs.db"));
        Assert.False(WinFspPathMapper.IsSystemNoisePath(@"\DCIM\IMG_001.jpg"));
        Assert.Equal(@"\", WinFspPathMapper.NormalizeWinPath("/"));
        Assert.Equal(@"\DCIM", WinFspPathMapper.GetParentWinPath(@"\DCIM\IMG_001.jpg"));

        var entries = new[]
        {
            new VfsEntryDto("2026:12:29*a?.jpg", "/DCIM/2026:12:29*a?.jpg", false, 1024, 1798560000000),
            new VfsEntryDto("2026_12_29_a_.jpg", "/DCIM/2026_12_29_a_.jpg", false, 2048, 1798560000001),
        };
        List<(string WinName, VfsEntryDto Entry)> mapped = mapper.RegisterDirectoryEntries(@"\DCIM", entries);
        Assert.Equal(2, mapped.Count);
        Assert.NotEqual(mapped[0].WinName, mapped[1].WinName);

        string firstWinPath = @"\DCIM\" + mapped[0].WinName;
        Assert.True(WinFspPathMapper.HasSanitizedCandidateChars(firstWinPath));
        Assert.Equal("/DCIM/2026:12:29*a?.jpg", mapper.ResolveWinToPosix(firstWinPath));

        mapper.OnRename(firstWinPath, @"\DCIM\renamed.jpg", "/DCIM/renamed.jpg");
        Assert.Equal("/DCIM/renamed.jpg", mapper.ResolveWinToPosix(@"\DCIM\renamed.jpg"));

        int removed = mapper.InvalidateDirectory(@"\DCIM");
        Assert.True(removed >= 1);
        mapper.OnDelete(@"\DCIM\renamed.jpg");
        mapper.Clear();
    }

    [Fact]
    public void SingleSyncRootLayoutSanitizesDeviceFolderUnderCovalRoot()
    {
        string root = SingleSyncRootLayout.GetRootPath();
        Assert.EndsWith(SingleSyncRootLayout.SyncRootDisplayName, root, StringComparison.Ordinal);

        string devFolder = SingleSyncRootLayout.GetDeviceVirtualFolderPath("Pixel 9: Pro*");
        Assert.StartsWith(root, devFolder, StringComparison.Ordinal);
        string leaf = Path.GetFileName(devFolder);
        Assert.DoesNotContain(":", leaf, StringComparison.Ordinal);
        Assert.DoesNotContain("*", leaf, StringComparison.Ordinal);
        Assert.Equal(2L * 1024 * 1024 * 1024, SingleSyncRootLayout.DefaultHydrationQuotaBytes);
        Assert.Equal(8_000, SingleSyncRootLayout.FetchDataProgressTimeoutMs);
    }

    [Fact]
    public void AdbSmartSocketProtocolEncodesHexLengthPrefixAndGuardsOverflow()
    {
        Assert.Equal(5037, AdbSmartSocketProtocol.DefaultServerPort);
        byte[] encoded = AdbSmartSocketProtocol.EncodeCommand("host:version");
        Assert.Equal("000Chost:version", Encoding.ASCII.GetString(encoded));

        string oversized = new string('a', 0x10000);
        Assert.Throws<ArgumentOutOfRangeException>(() => AdbSmartSocketProtocol.EncodeCommand(oversized));
        Assert.True(MonotonicClock.NowMs() >= 0);
    }

    [Fact]
    public void CvdtSessionRegistryValidatesVersionSessionAndPoolToken()
    {
        var registry = new CvdtSessionRegistry();
        byte[] fpA = Enumerable.Repeat((byte)0x11, 32).ToArray();
        byte[] fpB = Enumerable.Repeat((byte)0x22, 32).ToArray();
        CvdtSessionCredentials creds = CvdtProtocol.DeriveSessionCredentials(fpA, fpB, "reg-test");

        registry.Register("peer-1", "127.0.0.1", 49152, creds);
        Assert.True(registry.TryGet("peer-1", out ActivePeerDataEndpoint? ep));
        Assert.NotNull(ep);
        Assert.Equal(49152, ep.RemotePort);

        Assert.Equal(CvdtHandshakeStatus.Ok, registry.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, creds.SessionId16, creds.PoolToken32));
        Assert.Equal(CvdtHandshakeStatus.ErrVer, registry.ValidateHandshake("peer-1", 99, creds.SessionId16, creds.PoolToken32));

        byte[] badSession = creds.SessionId16.ToArray();
        badSession[0] ^= 0xFF;
        Assert.Equal(CvdtHandshakeStatus.ErrStaleSession, registry.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, badSession, creds.PoolToken32));

        byte[] badToken = creds.PoolToken32.ToArray();
        badToken[0] ^= 0xFF;
        Assert.Equal(CvdtHandshakeStatus.ErrAuth, registry.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, creds.SessionId16, badToken));

        registry.Unregister("peer-1");
        Assert.False(registry.TryGet("peer-1", out _));
        Assert.Equal(CvdtHandshakeStatus.ErrStaleSession, registry.ValidateHandshake("peer-1", CvdtProtocol.ProtoVersion, creds.SessionId16, creds.PoolToken32));
    }

    [Fact]
    public void ClipboardGuardAndImeKeyMapEnforceSafetyAndLogicalKeyMapping()
    {
        Assert.True(ClipboardGuard.ShouldBlockSensitive("-----BEGIN PRIVATE KEY-----\nabc", false));
        Assert.True(ClipboardGuard.ShouldBlockSensitive("normal", true));
        Assert.False(ClipboardGuard.ShouldBlockSensitive("normal", false));
        Assert.Equal("/DCIM/a.jpg", ClipboardGuard.NormalizeSafePosixPath(@"\DCIM\sub\..\a.jpg"));
        Assert.Equal("/", ClipboardGuard.NormalizeSafePosixPath("../../.."));

        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkControl));
        Assert.False(ImeKeyMap.IsImePassThroughVk('A'));
        Assert.True(ImeKeyMap.TryMapLogicalKeyToVk("paste", out int vkPaste, out bool impliedCtrl));
        Assert.Equal('V', vkPaste);
        Assert.True(impliedCtrl);
        Assert.False(ImeKeyMap.TryMapLogicalKeyToVk("unknown_key", out _, out _));
    }
}
