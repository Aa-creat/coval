using Coval.Core.Doorbell;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

internal sealed record EdgeRelaySettings(string BaseUrl, string IssueToken);

internal static class EdgeSettingsStore
{
    private static string ConfigPath => Path.Combine(AppLocalState.GetDataDir(), "edge-relay.txt");

    public static EdgeRelaySettings Load()
    {
        if (!File.Exists(ConfigPath))
        {
            return new EdgeRelaySettings(string.Empty, string.Empty);
        }
        string url = string.Empty;
        string token = string.Empty;
        foreach (string line in File.ReadAllLines(ConfigPath))
        {
            int sep = line.IndexOf('=');
            if (sep <= 0) continue;
            string key = line[..sep].Trim();
            string val = line[(sep + 1)..].Trim();
            if (key == "base_url") url = val;
            else if (key == "issue_token") token = val;
        }
        return new EdgeRelaySettings(url, token);
    }

    public static void Save(EdgeRelaySettings settings)
    {
        string url = settings.BaseUrl.Trim();
        string token = settings.IssueToken.Trim();
        if (string.IsNullOrEmpty(url) && string.IsNullOrEmpty(token))
        {
            if (File.Exists(ConfigPath)) File.Delete(ConfigPath);
            return;
        }
        File.WriteAllLines(ConfigPath, [$"base_url={url}", $"issue_token={token}"]);
    }

    public static Border BuildEdgeSettingsCard()
    {
        EdgeRelaySettings current = Load();
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(new TextBlock { Text = "远程唤醒服务（可选自托管）", FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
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
        var statusText = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(current.BaseUrl) ? "当前状态：未配置（纯局域网模式）" : "当前状态：已配置自托管服务",
            FontSize = 12,
            Opacity = 0.75
        };

        var btnRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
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
            Save(new EdgeRelaySettings(trimmedUrl, tokenBox.Password));
            statusText.Text = string.IsNullOrEmpty(trimmedUrl) ? "已清空并切回纯局域网模式" : "已保存自托管配置";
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
                string pfxPath = Path.Combine(AppLocalState.GetDataDir(), "edge-client.pfx");
                using HttpClient http = EdgeDoorbellClient.CreateHttpClientWithOptionalPfx(pfxPath);
                var client = new EdgeDoorbellClient(http);
                bool ok = await client.CheckHealthAsync(uri, tokenBox.Password);
                statusText.Text = ok ? "连通测试成功，双向认证已通过" : "服务拒绝访问，请检查令牌或客户端证书";
            }
            catch
            {
                statusText.Text = "无法连接到该服务地址，请检查网络或证书";
            }
        };

        var clearBtn = new Button { Content = "清空停用" };
        clearBtn.Click += (_, _) =>
        {
            urlBox.Text = string.Empty;
            tokenBox.Password = string.Empty;
            Save(new EdgeRelaySettings(string.Empty, string.Empty));
            statusText.Text = "已清空并切回纯局域网模式";
        };

        btnRow.Children.Add(saveBtn);
        btnRow.Children.Add(testBtn);
        btnRow.Children.Add(clearBtn);

        panel.Children.Add(urlBox);
        panel.Children.Add(tokenBox);
        panel.Children.Add(btnRow);
        panel.Children.Add(statusText);
        return AppLocalState.WrapFluentCard(panel);
    }
}
