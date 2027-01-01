using System.Net;
using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class AppSettingsCodecTests
{
    [Fact]
    public void Parse_ReturnsDefaultsOnNullOrEmptyAndIgnoresMalformedLines()
    {
        AppSettingsData def = AppSettingsCodec.Parse(null);
        Assert.Equal("mica", def.BackdropMode);
        Assert.Equal("default", def.ThemeMode);
        Assert.Equal(int.MinValue, def.WindowX);
        Assert.Equal(int.MinValue, def.WindowY);
        Assert.Equal(1060, def.WindowWidth);
        Assert.Equal(720, def.WindowHeight);
        Assert.True(def.IsPaneOpen);
        Assert.Equal("devices", def.LastPageTag);
        Assert.Equal(0.25f, def.TintOpacity);
        Assert.Equal(0.55f, def.LuminosityOpacity);

        AppSettingsData malformed = AppSettingsCodec.Parse(
        [
            "",
            "no_separator",
            "=missing_key",
            "backdrop=invalid",
            "theme=neon",
            "win_w=100",
            "win_h=9999",
            "last_page=unknown",
            "tint_opacity=NaN",
            "luminosity_opacity=Infinity",
        ]);
        Assert.Equal(def, malformed);
    }

    [Fact]
    public void SerializeAndParse_RoundTripValidSettingsAndClampsOpacity()
    {
        var input = new AppSettingsData(
            BackdropMode: "acrylic",
            ThemeMode: "dark",
            WindowX: 120,
            WindowY: 80,
            WindowWidth: 1440,
            WindowHeight: 900,
            IsPaneOpen: false,
            LastPageTag: "settings",
            TintOpacity: 1.5f,
            LuminosityOpacity: -0.2f);

        List<string> lines = AppSettingsCodec.Serialize(input);
        Assert.Contains("win_x=120", lines);
        Assert.Contains("win_y=80", lines);
        Assert.Contains("tint_opacity=1.00", lines);
        Assert.Contains("luminosity_opacity=0.00", lines);

        AppSettingsData parsed = AppSettingsCodec.Parse(lines);
        Assert.Equal("acrylic", parsed.BackdropMode);
        Assert.Equal("dark", parsed.ThemeMode);
        Assert.Equal(120, parsed.WindowX);
        Assert.Equal(80, parsed.WindowY);
        Assert.Equal(1440, parsed.WindowWidth);
        Assert.Equal(900, parsed.WindowHeight);
        Assert.False(parsed.IsPaneOpen);
        Assert.Equal("settings", parsed.LastPageTag);
        Assert.Equal(1.0f, parsed.TintOpacity);
        Assert.Equal(0.0f, parsed.LuminosityOpacity);

        List<string> sentinelLines = AppSettingsCodec.Serialize(AppSettingsCodec.CreateDefault());
        Assert.DoesNotContain(sentinelLines, l => l.StartsWith("win_x=", StringComparison.Ordinal));
        Assert.DoesNotContain(sentinelLines, l => l.StartsWith("win_y=", StringComparison.Ordinal));
    }

    [Fact]
    public void IsVirtualAdapterDescription_IdentifiesVirtualNicsCaseInsensitively()
    {
        Assert.False(AppSettingsCodec.IsVirtualAdapterDescription(null));
        Assert.False(AppSettingsCodec.IsVirtualAdapterDescription("   "));
        Assert.False(AppSettingsCodec.IsVirtualAdapterDescription("Wi-Fi Intel(R) Wi-Fi 6E AX211"));
        Assert.True(AppSettingsCodec.IsVirtualAdapterDescription("vEthernet (WSL)"));
        Assert.True(AppSettingsCodec.IsVirtualAdapterDescription("Mihomo Meta TUN Adapter"));
        Assert.True(AppSettingsCodec.IsVirtualAdapterDescription("Tailscale Tunnel"));
    }

    [Fact]
    public void ComputeSubnetBroadcast_HandlesIpv4AndRejectsNullOrIpv6()
    {
        Assert.Equal(
            IPAddress.Parse("192.168.1.255"),
            AppSettingsCodec.ComputeSubnetBroadcast(IPAddress.Parse("192.168.1.42"), IPAddress.Parse("255.255.255.0")));
        Assert.Equal(
            IPAddress.Parse("10.0.255.255"),
            AppSettingsCodec.ComputeSubnetBroadcast(IPAddress.Parse("10.0.12.34"), IPAddress.Parse("255.255.0.0")));
        Assert.Null(AppSettingsCodec.ComputeSubnetBroadcast(IPAddress.Parse("192.168.1.42"), null));
        Assert.Null(AppSettingsCodec.ComputeSubnetBroadcast(IPAddress.IPv6Loopback, IPAddress.Parse("255.255.255.0")));
    }
}
