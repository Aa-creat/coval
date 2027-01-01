using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Coval.Core.Session;

/// <summary>
/// UI-free snapshot of persisted Windows desktop settings.
/// </summary>
public sealed record AppSettingsData(
    string BackdropMode,
    string ThemeMode,
    int WindowX,
    int WindowY,
    int WindowWidth,
    int WindowHeight,
    bool IsPaneOpen,
    string LastPageTag,
    float TintOpacity = 0.25f,
    float LuminosityOpacity = 0.55f);

/// <summary>
/// Pure parser/serializer for <c>settings.txt</c> and physical LAN IPv4 adapter filtering helpers
/// extracted from <c>AppLocalState</c>.
/// </summary>
public static class AppSettingsCodec
{
    public const int DefaultWindowWidth = 1060;
    public const int DefaultWindowHeight = 720;
    public const int MinWindowWidth = 640;
    public const int MaxWindowWidth = 3840;
    public const int MinWindowHeight = 480;
    public const int MaxWindowHeight = 2160;
    public const int MinValidWindowCoord = -10000;

    private static readonly string[] VirtualAdapterHints =
    [
        "vEthernet", "WSL", "Hyper-V", "VMware", "VirtualBox",
        "Docker", "Tailscale", "ZeroTier", "TAP", "TUN", "Clash", "Mihomo", "Meta"
    ];

    public static AppSettingsData CreateDefault() => new(
        BackdropMode: "mica",
        ThemeMode: "default",
        WindowX: int.MinValue,
        WindowY: int.MinValue,
        WindowWidth: DefaultWindowWidth,
        WindowHeight: DefaultWindowHeight,
        IsPaneOpen: true,
        LastPageTag: "devices",
        TintOpacity: 0.25f,
        LuminosityOpacity: 0.55f);

    public static AppSettingsData Parse(IEnumerable<string>? lines)
    {
        string backdrop = "mica";
        string theme = "default";
        int winX = int.MinValue, winY = int.MinValue;
        int winW = DefaultWindowWidth, winH = DefaultWindowHeight;
        bool paneOpen = true;
        string lastPage = "devices";
        float tintOp = 0.25f, lumOp = 0.55f;

        if (lines is null)
            return new AppSettingsData(backdrop, theme, winX, winY, winW, winH, paneOpen, lastPage, tintOp, lumOp);

        foreach (string line in lines)
        {
            if (string.IsNullOrEmpty(line)) continue;
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            string key = line[..sep].Trim();
            string val = line[(sep + 1)..].Trim();
            switch (key)
            {
                case "backdrop" when val is "mica" or "mica_alt" or "acrylic":
                    backdrop = val;
                    break;
                case "theme":
                    theme = val is "light" or "dark" ? val : "default";
                    break;
                case "win_x" when int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int x):
                    winX = x;
                    break;
                case "win_y" when int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int y):
                    winY = y;
                    break;
                case "win_w" when int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int w) && w >= MinWindowWidth && w <= MaxWindowWidth:
                    winW = w;
                    break;
                case "win_h" when int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int h) && h >= MinWindowHeight && h <= MaxWindowHeight:
                    winH = h;
                    break;
                case "pane_open" when bool.TryParse(val, out bool po):
                    paneOpen = po;
                    break;
                case "last_page" when val is "devices" or "features" or "settings":
                    lastPage = val;
                    break;
                case "tint_opacity" when float.TryParse(val, NumberStyles.Float, CultureInfo.InvariantCulture, out float t) && float.IsFinite(t):
                    tintOp = Math.Clamp(t, 0f, 1f);
                    break;
                case "luminosity_opacity" when float.TryParse(val, NumberStyles.Float, CultureInfo.InvariantCulture, out float l) && float.IsFinite(l):
                    lumOp = Math.Clamp(l, 0f, 1f);
                    break;
            }
        }

        return new AppSettingsData(backdrop, theme, winX, winY, winW, winH, paneOpen, lastPage, tintOp, lumOp);
    }

    public static List<string> Serialize(AppSettingsData s)
    {
        ArgumentNullException.ThrowIfNull(s);
        List<string> lines =
        [
            $"backdrop={s.BackdropMode}",
            $"theme={s.ThemeMode}",
            $"win_w={s.WindowWidth}",
            $"win_h={s.WindowHeight}",
            $"pane_open={s.IsPaneOpen}",
            $"last_page={s.LastPageTag}",
            $"tint_opacity={Math.Clamp(float.IsFinite(s.TintOpacity) ? s.TintOpacity : 0.25f, 0f, 1f).ToString("F2", CultureInfo.InvariantCulture)}",
            $"luminosity_opacity={Math.Clamp(float.IsFinite(s.LuminosityOpacity) ? s.LuminosityOpacity : 0.55f, 0f, 1f).ToString("F2", CultureInfo.InvariantCulture)}"
        ];
        if (s.WindowX > MinValidWindowCoord && s.WindowY > MinValidWindowCoord)
        {
            lines.Add($"win_x={s.WindowX}");
            lines.Add($"win_y={s.WindowY}");
        }
        return lines;
    }

    public static bool IsVirtualAdapterDescription(string? nameOrDescription)
    {
        if (string.IsNullOrWhiteSpace(nameOrDescription)) return false;
        foreach (string hint in VirtualAdapterHints)
        {
            if (nameOrDescription.Contains(hint, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static IPAddress? ComputeSubnetBroadcast(IPAddress? address, IPAddress? mask)
    {
        if (address is null || mask is null) return null;
        if (address.AddressFamily != AddressFamily.InterNetwork || mask.AddressFamily != AddressFamily.InterNetwork)
            return null;
        byte[] ipBytes = address.GetAddressBytes();
        byte[] maskBytes = mask.GetAddressBytes();
        if (ipBytes.Length != 4 || maskBytes.Length != 4) return null;
        byte[] bcast = new byte[4];
        for (int i = 0; i < 4; i++) bcast[i] = (byte)(ipBytes[i] | ~maskBytes[i]);
        return new IPAddress(bcast);
    }
}
