using Coval.Core.Doorbell;
using Coval.Platform.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

internal sealed record EdgeRelaySettings(
    string BaseUrl,
    string IssueToken,
    bool LocalStandbyListenerEnabled = false,
    string AccountEmail = "",
    bool IsDeviceEnrolled = false);

internal static class EdgeSettingsStore
{
    private static string ConfigPath => Path.Combine(AppLocalState.GetDataDir(), "edge-relay.txt");

    static EdgeSettingsStore()
    {
        EdgeDoorbellClient.ClientCertBytesLoader = WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes;
    }

    public static EdgeRelaySettings Load()
    {
        if (!File.Exists(ConfigPath))
        {
            return new EdgeRelaySettings(string.Empty, string.Empty);
        }
        string url = string.Empty;
        string token = string.Empty;
        string accountEmail = string.Empty;
        bool localStandby = false;
        bool deviceEnrolled = false;
        bool needsMigration = false;
        foreach (string line in File.ReadAllLines(ConfigPath))
        {
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            string key = line[..sep].Trim();
            string val = line[(sep + 1)..].Trim();
            if (key == "base_url") url = val;
            else if (key == "issue_token_dpapi")
            {
                if (WindowsEdgeCredentialProtector.TryUnprotectString(val, out string decoded, out bool usedLegacy))
                {
                    token = decoded;
                    if (usedLegacy) needsMigration = true;
                }
            }
            else if (key == "issue_token")
            {
                needsMigration = true;
                if (string.IsNullOrEmpty(token)) token = val;
            }
            else if (key == "local_standby_enabled")
                localStandby = val == "1" || string.Equals(val, "true", StringComparison.OrdinalIgnoreCase);
            else if (key == "account_email")
                accountEmail = val;
            else if (key == "device_enrolled")
                deviceEnrolled = val == "1" || string.Equals(val, "true", StringComparison.OrdinalIgnoreCase);
        }
        var loaded = new EdgeRelaySettings(url, token, localStandby, accountEmail, deviceEnrolled);
        if (needsMigration)
        {
            try { Save(loaded); } catch { }
        }
        return loaded;
    }

    public static void Save(EdgeRelaySettings settings)
    {
        string url = settings.BaseUrl.Trim();
        string token = settings.IssueToken.Trim();
        string email = SanitizeSingleLine(settings.AccountEmail);
        bool enrolled = !string.IsNullOrEmpty(url) && settings.IsDeviceEnrolled;
        if (string.IsNullOrEmpty(url) && string.IsNullOrEmpty(token) && !settings.LocalStandbyListenerEnabled)
        {
            if (File.Exists(ConfigPath)) File.Delete(ConfigPath);
            return;
        }
        string protectedToken = string.IsNullOrEmpty(token) ? string.Empty : WindowsEdgeCredentialProtector.ProtectString(token);
        if (!string.IsNullOrEmpty(token) && string.IsNullOrEmpty(protectedToken))
        {
            throw new InvalidOperationException("Failed to protect Edge issue token with DPAPI; refusing to overwrite settings.");
        }
        string[] lines =
        [
            $"base_url={url}",
            $"issue_token_dpapi={protectedToken}",
            $"local_standby_enabled={(settings.LocalStandbyListenerEnabled ? "1" : "0")}",
            $"account_email={(enrolled ? email : string.Empty)}",
            $"device_enrolled={(enrolled ? "1" : "0")}"
        ];
        string tmp = $"{ConfigPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllLines(tmp, lines);
            File.Move(tmp, ConfigPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    internal static string UnprotectDpapiBase64(string b64) =>
        WindowsEdgeCredentialProtector.TryUnprotectString(b64, out string plain, out _) ? plain : string.Empty;

    internal static byte[] ProtectBytes(byte[] plain) =>
        WindowsEdgeCredentialProtector.ProtectBytes(plain, WindowsEdgeCredentialProtector.TokenEntropy);

    internal static bool TryUnprotectBytes(byte[] cipher, out byte[] plain) =>
        WindowsEdgeCredentialProtector.TryUnprotectBytes(cipher, out plain, out _, WindowsEdgeCredentialProtector.TokenEntropy);

    public static Border BuildEdgeSettingsCard(WindowsQuickPairRuntime? quickPairRuntime = null)
    {
        EdgeRelaySettings current = Load();
        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var info = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new TextBlock { Text = "远程连接与账号", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        var summaryText = new TextBlock
        {
            Text = QuickPairUiHelper.BuildSummaryLabel(current),
            FontSize = 12,
            Opacity = 0.72,
            TextWrapping = TextWrapping.Wrap
        };
        info.Children.Add(summaryText);
        Grid.SetColumn(info, 0);
        grid.Children.Add(info);

        Button openBtn = AppLocalState.CreatePrimaryButton("配置");
        openBtn.VerticalAlignment = VerticalAlignment.Center;
        openBtn.Click += async (_, _) =>
        {
            if (openBtn.XamlRoot is null) return;
            await EdgeAccountDialogHelper.ShowEdgeAndAccountDialogAsync(openBtn.XamlRoot, quickPairRuntime, summaryText);
        };
        Grid.SetColumn(openBtn, 1);
        grid.Children.Add(openBtn);
        return AppLocalState.WrapFluentCard(grid);
    }

    private static string SanitizeSingleLine(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        return value.Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal)
            .Trim();
    }
}
