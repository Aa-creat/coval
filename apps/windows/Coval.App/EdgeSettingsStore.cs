using System.Runtime.InteropServices;
using System.Text;
using Coval.Core.Doorbell;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

internal sealed record EdgeRelaySettings(string BaseUrl, string IssueToken, bool LocalStandbyListenerEnabled = false);

internal static partial class EdgeSettingsStore
{
    private const uint CryptProtectUiForbidden = 0x1;
    private static string ConfigPath => Path.Combine(AppLocalState.GetDataDir(), "edge-relay.txt");

    public static EdgeRelaySettings Load()
    {
        if (!File.Exists(ConfigPath))
        {
            return new EdgeRelaySettings(string.Empty, string.Empty);
        }
        string url = string.Empty;
        string token = string.Empty;
        bool localStandby = false;
        foreach (string line in File.ReadAllLines(ConfigPath))
        {
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            string key = line[..sep].Trim();
            string val = line[(sep + 1)..].Trim();
            if (key == "base_url") url = val;
            else if (key == "issue_token_dpapi") token = UnprotectDpapiBase64(val);
            else if (key == "issue_token" && string.IsNullOrEmpty(token)) token = val;
            else if (key == "local_standby_enabled") localStandby = val == "1" || string.Equals(val, "true", StringComparison.OrdinalIgnoreCase);
        }
        return new EdgeRelaySettings(url, token, localStandby);
    }

    public static void Save(EdgeRelaySettings settings)
    {
        string url = settings.BaseUrl.Trim();
        string token = settings.IssueToken.Trim();
        if (string.IsNullOrEmpty(url) && string.IsNullOrEmpty(token) && !settings.LocalStandbyListenerEnabled)
        {
            if (File.Exists(ConfigPath)) File.Delete(ConfigPath);
            return;
        }
        string protectedToken = string.IsNullOrEmpty(token) ? string.Empty : ProtectDpapiBase64(token);
        File.WriteAllLines(ConfigPath, [$"base_url={url}", $"issue_token_dpapi={protectedToken}", $"local_standby_enabled={(settings.LocalStandbyListenerEnabled ? "1" : "0")}"]);
    }

    private static unsafe string ProtectDpapiBase64(string plain)
    {
        byte[] raw = Encoding.UTF8.GetBytes(plain);
        fixed (byte* pIn = raw)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)raw.Length, pbData = (nint)pIn };
            if (!CryptProtectData(in inBlob, null, nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                return string.Empty;
            try
            {
                byte[] cipher = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, cipher, 0, cipher.Length);
                return Convert.ToBase64String(cipher);
            }
            finally { _ = LocalFree(outBlob.pbData); }
        }
    }

    internal static unsafe string UnprotectDpapiBase64(string b64)
    {
        if (string.IsNullOrWhiteSpace(b64)) return string.Empty;
        try
        {
            byte[] cipher = Convert.FromBase64String(b64);
            fixed (byte* pIn = cipher)
            {
                var inBlob = new DATA_BLOB { cbData = (uint)cipher.Length, pbData = (nint)pIn };
                if (!CryptUnprotectData(in inBlob, nint.Zero, nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                    return string.Empty;
                try
                {
                    byte[] plain = new byte[outBlob.cbData];
                    Marshal.Copy(outBlob.pbData, plain, 0, plain.Length);
                    return Encoding.UTF8.GetString(plain);
                }
                finally { _ = LocalFree(outBlob.pbData); }
            }
        }
        catch { return string.Empty; }
    }

    internal static unsafe byte[] ProtectBytes(byte[] plain)
    {
        if (plain.Length == 0) return [];
        fixed (byte* pIn = plain)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)plain.Length, pbData = (nint)pIn };
            if (!CryptProtectData(in inBlob, "CovalSecret", nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                return [];
            try
            {
                byte[] cipher = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, cipher, 0, cipher.Length);
                return cipher;
            }
            finally { _ = LocalFree(outBlob.pbData); }
        }
    }

    internal static unsafe bool TryUnprotectBytes(byte[] cipher, out byte[] plain)
    {
        plain = [];
        if (cipher.Length == 0) return false;
        fixed (byte* pIn = cipher)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)cipher.Length, pbData = (nint)pIn };
            if (!CryptUnprotectData(in inBlob, nint.Zero, nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                return false;
            try
            {
                plain = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, plain, 0, plain.Length);
                return true;
            }
            finally { _ = LocalFree(outBlob.pbData); }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB { public uint cbData; public nint pbData; }

    [LibraryImport("crypt32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(in DATA_BLOB pDataIn, string? szDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, uint dwFlags, out DATA_BLOB pDataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(in DATA_BLOB pDataIn, nint ppszDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, uint dwFlags, out DATA_BLOB pDataOut);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint hMem);

    public static Border BuildEdgeSettingsCard()
    {
        EdgeRelaySettings current = Load();
        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var info = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new TextBlock { Text = "远程唤醒服务", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        var summaryText = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(current.BaseUrl) ? "未配置（纯局域网与近场蓝牙模式）" : "已配置自托管远程唤醒服务",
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
            await ShowEdgeSettingsDialogAsync(openBtn.XamlRoot, summaryText);
        };
        Grid.SetColumn(openBtn, 1);
        grid.Children.Add(openBtn);
        return AppLocalState.WrapFluentCard(grid);
    }

    private static async Task ShowEdgeSettingsDialogAsync(XamlRoot xamlRoot, TextBlock summaryText)
    {
        EdgeRelaySettings current = Load();
        var panel = new StackPanel { Spacing = 10, MinWidth = 420 };
        panel.Children.Add(new TextBlock
        {
            Text = "默认留空即纯局域网与近场蓝牙运行，不依赖任何外部服务器。如需跨网唤醒，可填写个人自建的 HTTPS 服务地址与访问令牌。",
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.78
        });

        var urlBox = new TextBox
        {
            Header = "自托管服务地址（HTTPS）",
            PlaceholderText = "https://your-service.example.com",
            Text = current.BaseUrl
        };
        var tokenBox = new PasswordBox
        {
            Header = "访问令牌（可选）",
            PlaceholderText = "仅在启用自定义唤醒服务时填写",
            Password = current.IssueToken
        };
        var localStandbyToggle = new ToggleSwitch
        {
            Header = "离线局域网被动监听（默认关闭，优先门铃唤醒）",
            OnContent = "已开启（断联 30 分钟后保留本地被动监听）",
            OffContent = "已关闭（断联 30 分钟后零监听，极致省电）",
            IsOn = current.LocalStandbyListenerEnabled
        };
        var statusText = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(current.BaseUrl) ? "当前状态：未配置（纯局域网模式）" : "当前状态：已配置自托管服务",
            FontSize = 12,
            Opacity = 0.75,
            TextWrapping = TextWrapping.Wrap
        };

        Button saveBtn = AppLocalState.CreatePrimaryButton("保存配置");
        saveBtn.Click += (_, _) =>
        {
            string trimmedUrl = urlBox.Text.Trim();
            if (!string.IsNullOrEmpty(trimmedUrl) &&
                (!Uri.TryCreate(trimmedUrl, UriKind.Absolute, out Uri? u) || !string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                statusText.Text = "服务地址必须以 https:// 开头";
                return;
            }
            Save(new EdgeRelaySettings(trimmedUrl, tokenBox.Password, localStandbyToggle.IsOn));
            statusText.Text = string.IsNullOrEmpty(trimmedUrl) ? "已清空并切回纯局域网模式" : "已保存自托管配置";
            summaryText.Text = string.IsNullOrEmpty(trimmedUrl) ? "未配置（纯局域网与近场蓝牙模式）" : "已配置自托管远程唤醒服务";
        };

        var testBtn = new Button { Content = "测试连通" };
        testBtn.Click += async (_, _) =>
        {
            string trimmedUrl = urlBox.Text.Trim();
            if (!Uri.TryCreate(trimmedUrl, UriKind.Absolute, out Uri? uri) || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                statusText.Text = "请先填写有效的 https:// 服务地址";
                return;
            }
            statusText.Text = "正在检测服务连通性...";
            try
            {
                string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
                using EdgeDoorbellClient client = EdgeDoorbellClient.CreateWithOptionalPfx(pfxPath);
                (bool ok, int code) = await client.CheckHealthDetailedAsync(uri, tokenBox.Password);
                statusText.Text = ok
                    ? $"连通测试成功（HTTP {code}），双向认证已通过"
                    : $"服务拒绝访问（HTTP {code}），请检查令牌或客户端证书（证书={(pfxPath is not null ? "存在" : "缺失")}）";
            }
            catch (Exception ex)
            {
                string reason = ex.InnerException?.Message ?? ex.Message;
                statusText.Text = $"无法连接到该服务地址：{reason}";
            }
        };

        var clearBtn = new Button { Content = "清空停用" };
        clearBtn.Click += (_, _) =>
        {
            urlBox.Text = string.Empty;
            tokenBox.Password = string.Empty;
            Save(new EdgeRelaySettings(string.Empty, string.Empty, localStandbyToggle.IsOn));
            statusText.Text = "已清空并切回纯局域网模式";
            summaryText.Text = "未配置（纯局域网与近场蓝牙模式）";
        };

        panel.Children.Add(urlBox);
        panel.Children.Add(tokenBox);
        panel.Children.Add(localStandbyToggle);
        panel.Children.Add(UiLayoutHelpers.CreateFlowGroup([saveBtn, testBtn, clearBtn], maxPerRow: 3));
        panel.Children.Add(statusText);

        var dialog = new ContentDialog
        {
            Title = "远程唤醒服务（可选自托管）",
            Content = panel,
            CloseButtonText = "关闭",
            XamlRoot = xamlRoot
        };
        await dialog.ShowAsync();
    }
}
