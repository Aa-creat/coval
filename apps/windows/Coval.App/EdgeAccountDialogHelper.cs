using System.Diagnostics;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Coval.App;

/// <summary>
/// Flat single-subpage "远程连接与账号" dialog for Issue #116 &amp; #173:
/// self-hosted HTTPS service config, Cloudflare Access one-time enrollment,
/// and inline "账号下的设备" directory with per-device revocation (no nested sub-pages).
/// </summary>
internal static class EdgeAccountDialogHelper
{
    public static async Task ShowEdgeAndAccountDialogAsync(
        XamlRoot xamlRoot,
        WindowsQuickPairRuntime? runtime,
        TextBlock summaryText)
    {
        EdgeRelaySettings current = EdgeSettingsStore.Load();
        var panel = new StackPanel { Spacing = 10, MinWidth = 460 };
        panel.Children.Add(new TextBlock
        {
            Text = "默认留空即纯局域网与近场蓝牙运行。填写自托管 HTTPS 地址后，可通过 Cloudflare Access 绑定本机设备公钥并管理同账号下的设备。",
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.78
        });

        var urlBox = new TextBox
        {
            Header = "自托管服务地址（HTTPS）",
            PlaceholderText = "https://your-service.example.com",
            Text = current.BaseUrl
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
            Text = QuickPairUiHelper.BuildSummaryLabel(current),
            FontSize = 12,
            Opacity = 0.78,
            TextWrapping = TextWrapping.Wrap
        };
        var accountDevicesHost = new StackPanel { Spacing = 8 };
        using var dialogClosedCts = new CancellationTokenSource();
        bool initialDirRefreshTriggered = false;

        void RebuildAccountSection()
        {
            accountDevicesHost.Children.Clear();
            EdgeRelaySettings latest = EdgeSettingsStore.Load();
            summaryText.Text = QuickPairUiHelper.BuildSummaryLabel(latest);
            if (runtime is null) return;

            accountDevicesHost.Children.Add(new TextBlock
            {
                Text = "账号登录与设备目录",
                FontSize = 14,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                Margin = new Thickness(0, 6, 0, 0)
            });

            if (!latest.IsDeviceEnrolled)
            {
                initialDirRefreshTriggered = false;
                BuildEnrollmentControls(accountDevicesHost, runtime, urlBox, statusText, RebuildAccountSection, dialogClosedCts.Token);
                return;
            }

            BuildEnrolledAccountControls(accountDevicesHost, runtime, latest, statusText, RebuildAccountSection, dialogClosedCts.Token, ref initialDirRefreshTriggered);
        }

        Button saveBtn = AppLocalState.CreatePrimaryButton("保存配置");
        saveBtn.Click += (_, _) =>
        {
            string trimmedUrl = urlBox.Text.Trim();
            if (!string.IsNullOrEmpty(trimmedUrl) && !IsHttpsUrl(trimmedUrl, out _))
            {
                statusText.Text = "服务地址必须以 https:// 开头";
                return;
            }
            EdgeRelaySettings latest = EdgeSettingsStore.Load();
            bool urlChanged = !string.Equals(trimmedUrl, latest.BaseUrl, StringComparison.OrdinalIgnoreCase);
            var updated = latest with
            {
                BaseUrl = trimmedUrl,
                IssueToken = latest.IssueToken,
                LocalStandbyListenerEnabled = localStandbyToggle.IsOn,
                IsDeviceEnrolled = urlChanged ? false : latest.IsDeviceEnrolled,
                AccountEmail = urlChanged ? string.Empty : latest.AccountEmail
            };
            try { EdgeSettingsStore.Save(updated); }
            catch (Exception ex) { statusText.Text = $"保存失败（凭据加密异常）：{ex.Message}"; return; }
            if (urlChanged) runtime?.ResetCachedState();
            statusText.Text = string.IsNullOrEmpty(trimmedUrl) ? "已清空并切回纯局域网模式" : "已保存自托管配置";
            RebuildAccountSection();
        };

        var testBtn = new Button { Content = "测试连通" };
        testBtn.Click += async (_, _) =>
        {
            if (!IsHttpsUrl(urlBox.Text.Trim(), out Uri? uri))
            {
                statusText.Text = "请先填写有效的 https:// 服务地址";
                return;
            }
            statusText.Text = "正在检测服务连通性…";
            try
            {
                EdgeRelaySettings latest = EdgeSettingsStore.Load();
                string? pfxPath = EdgeDoorbellClient.ResolveClientCertPath(AppLocalState.GetDataDir());
                EdgeRequestPopSigner? popSigner = WindowsQuickPairRuntime.CreateOptionalPopSigner();
                if (popSigner is null && string.IsNullOrWhiteSpace(latest.IssueToken))
                {
                    statusText.Text = "本机尚未完成账号登录绑定，请先点击下方「一键浏览器登录授权」后再测试连通。";
                    return;
                }
                using EdgeDoorbellClient client = EdgeDoorbellClient.CreateWithOptionalPfx(pfxPath, popSigner: popSigner, popCacheIdentity: WindowsQuickPairRuntime.ActiveDeviceId);
                (bool ok, int code) = await client.CheckHealthDetailedAsync(uri!, latest.IssueToken);
                statusText.Text = ok
                    ? $"连通测试成功（HTTP {code}），{(popSigner is not null ? "设备 PoP 鉴权" : "认证")}已通过"
                    : $"服务拒绝访问（HTTP {code}），请检查账号绑定或客户端证书";
            }
            catch (Exception ex) { statusText.Text = $"无法连接到该服务地址：{ex.InnerException?.Message ?? ex.Message}"; }
        };

        var clearBtn = new Button { Content = "清空停用" };
        clearBtn.Click += (_, _) =>
        {
            try { EdgeSettingsStore.Save(new EdgeRelaySettings(string.Empty, string.Empty, localStandbyToggle.IsOn)); }
            catch (Exception ex) { statusText.Text = $"清空失败：{ex.Message}"; return; }
            runtime?.ResetCachedState();
            urlBox.Text = string.Empty;
            statusText.Text = "已清空并切回纯局域网模式";
            RebuildAccountSection();
        };

        panel.Children.Add(urlBox);
        panel.Children.Add(localStandbyToggle);
        panel.Children.Add(UiLayoutHelpers.CreateFlowGroup([saveBtn, testBtn, clearBtn], maxPerRow: 3));
        panel.Children.Add(statusText);
        panel.Children.Add(accountDevicesHost);
        RebuildAccountSection();

        var dialog = new ContentDialog
        {
            Title = "远程连接与账号",
            Content = new ScrollViewer { Content = panel, MaxHeight = 520 },
            CloseButtonText = "关闭",
            XamlRoot = xamlRoot
        };
        try
        {
            await dialog.ShowAsync();
        }
        finally
        {
            try { dialogClosedCts.Cancel(); } catch { }
        }
    }

    private static void BuildEnrollmentControls(
        StackPanel host,
        WindowsQuickPairRuntime runtime,
        TextBox urlBox,
        TextBlock statusText,
        Action rebuild,
        CancellationToken dialogClosedToken)
    {
        CancellationTokenSource? browserAuthCts = null;
        Button browserLoginBtn = AppLocalState.CreatePrimaryButton("一键浏览器登录授权");
        var cancelBrowserBtn = new Button { Content = "取消等待", Visibility = Visibility.Collapsed };
        cancelBrowserBtn.Click += (_, _) =>
        {
            try { browserAuthCts?.Cancel(); } catch { }
        };
        browserLoginBtn.Click += async (_, _) =>
        {
            if (dialogClosedToken.IsCancellationRequested) return;
            string u = urlBox.Text.Trim();
            if (!IsHttpsUrl(u, out _)) { statusText.Text = "请先填写有效的 https:// 服务地址"; return; }
            browserLoginBtn.IsEnabled = false;
            cancelBrowserBtn.Visibility = Visibility.Visible;
            browserAuthCts = CancellationTokenSource.CreateLinkedTokenSource(dialogClosedToken);
            statusText.Text = "正在拉起系统浏览器完成 Cloudflare Access 登录并自动绑定本机公钥…";
            try
            {
                EdgeEnrollOutcome outcome = await runtime.EnrollWithBrowserCallbackAsync(
                    u,
                    authorizeUrl => Process.Start(new ProcessStartInfo(authorizeUrl) { UseShellExecute = true }),
                    browserAuthCts.Token);
                if (dialogClosedToken.IsCancellationRequested) return;
                statusText.Text = outcome.Ok
                    ? $"设备绑定成功（{outcome.Alg}），后续后台请求将自动使用单设备 PoP 鉴权。"
                    : $"设备绑定失败（HTTP {outcome.StatusCode}）：{outcome.Error}";
                rebuild();
            }
            catch (OperationCanceledException)
            {
                if (!dialogClosedToken.IsCancellationRequested)
                {
                    statusText.Text = "已取消等待浏览器登录回调。";
                }
            }
            catch (Exception ex)
            {
                if (!dialogClosedToken.IsCancellationRequested)
                {
                    statusText.Text = $"浏览器登录授权异常：{ex.Message}";
                }
            }
            finally
            {
                browserAuthCts?.Dispose();
                browserAuthCts = null;
                browserLoginBtn.IsEnabled = true;
                cancelBrowserBtn.Visibility = Visibility.Collapsed;
            }
        };

        host.Children.Add(UiLayoutHelpers.CreateFlowGroup([browserLoginBtn, cancelBrowserBtn], maxPerRow: 2));
    }

    private static void BuildEnrolledAccountControls(
        StackPanel host,
        WindowsQuickPairRuntime runtime,
        EdgeRelaySettings latest,
        TextBlock statusText,
        Action rebuild,
        CancellationToken dialogClosedToken,
        ref bool initialDirRefreshTriggered)
    {
        string accountTitle = string.IsNullOrWhiteSpace(latest.AccountEmail)
            ? "已绑定本机设备（按设备公钥 PoP 鉴权）"
            : $"已登录账号：{latest.AccountEmail}";
        host.Children.Add(new TextBlock { Text = accountTitle, FontSize = 13, TextWrapping = TextWrapping.Wrap });

        var refreshDirBtn = new Button { Content = "刷新设备列表" };
        refreshDirBtn.Click += async (_, _) =>
        {
            refreshDirBtn.IsEnabled = false;
            statusText.Text = "正在刷新账号下的设备列表…";
            try
            {
                await runtime.RefreshAsync();
                statusText.Text = "账号设备列表已刷新。";
                rebuild();
            }
            catch (Exception ex) { statusText.Text = $"刷新失败：{ex.Message}"; }
            finally { refreshDirBtn.IsEnabled = true; }
        };

        var rotateKeyBtn = new Button { Content = "轮换本机密钥" };
        rotateKeyBtn.Click += async (_, _) =>
        {
            rotateKeyBtn.IsEnabled = false;
            statusText.Text = "正在生成新 CNG 不可导出密钥并执行双证明无缝轮换…";
            try
            {
                EdgeRotateDeviceOutcome r = await runtime.RotateDeviceKeyAsync("user_requested_rotation");
                statusText.Text = r.Ok
                    ? $"本机密钥轮换成功（新指纹 {QuickPairUiPresenter.FormatShortFingerprint(r.NewDeviceId ?? runtime.LocalDeviceId)} · {r.Alg ?? "ES256"}）。"
                    : $"密钥轮换失败（HTTP {r.StatusCode}）：{r.Error}";
                rebuild();
            }
            catch (Exception ex) { statusText.Text = $"密钥轮换异常：{ex.Message}"; }
            finally { rotateKeyBtn.IsEnabled = true; }
        };

        var signOutBtn = new Button { Content = "退出此设备" };
        signOutBtn.Click += async (_, _) =>
        {
            signOutBtn.IsEnabled = false;
            statusText.Text = "正在吊销本机 Edge 授权并退出账号…";
            try
            {
                EdgeRevokeOutcome res = await runtime.RevokeDeviceFromAccountAsync(runtime.LocalDeviceId, Environment.MachineName, "user_sign_out");
                statusText.Text = res.Ok ? "已退出此设备并吊销服务端授权。" : $"本机已退出（服务端返回 HTTP {res.StatusCode}）。";
                rebuild();
            }
            catch (Exception ex) { statusText.Text = $"退出异常：{ex.Message}"; }
            finally { signOutBtn.IsEnabled = true; }
        };
        host.Children.Add(UiLayoutHelpers.CreateFlowGroup([refreshDirBtn, rotateKeyBtn, signOutBtn], maxPerRow: 3));

        (_, SameAccountDirectorySnapshot? dir, _) = runtime.GetSnapshot();
        if (dir?.Reconciliation is null)
        {
            host.Children.Add(new TextBlock
            {
                Text = "正在加载账号下的设备列表…",
                FontSize = 12,
                Opacity = 0.72
            });
            if (!initialDirRefreshTriggered && !dialogClosedToken.IsCancellationRequested)
            {
                initialDirRefreshTriggered = true;
                _ = Task.Run(async () =>
                {
                    try { await runtime.RefreshAsync(dialogClosedToken).ConfigureAwait(false); } catch { }
                    if (!dialogClosedToken.IsCancellationRequested)
                    {
                        host.DispatcherQueue?.TryEnqueue(() =>
                        {
                            if (!dialogClosedToken.IsCancellationRequested) rebuild();
                        });
                    }
                }, CancellationToken.None);
            }
            return;
        }

        List<ReconciledAccountDevice> activeDevices = dir.Reconciliation.Devices
            .Where(d => d.State != AccountDeviceTrustState.RevokedRemote)
            .ToList();
        int revokedCount = dir.Reconciliation.Devices.Count - activeDevices.Count;

        host.Children.Add(new TextBlock
        {
            Text = $"账号下的设备（{activeDevices.Count}）",
            FontSize = 13,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Margin = new Thickness(0, 4, 0, 0)
        });
        if (activeDevices.Count == 0)
        {
            host.Children.Add(new TextBlock
            {
                Text = "当前账号下暂无其他活跃设备。",
                FontSize = 12,
                Opacity = 0.72
            });
        }
        foreach (ReconciledAccountDevice dev in activeDevices)
        {
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            bool isSelf = string.Equals(dev.DeviceId, runtime.LocalDeviceId, StringComparison.OrdinalIgnoreCase);
            string fp = QuickPairUiPresenter.FormatShortFingerprint(dev.DeviceId);
            string displayName = string.IsNullOrWhiteSpace(dev.Label) ? $"设备 {fp}" : dev.Label;
            string stateLabel = isSelf ? "本机" : (dev.State == AccountDeviceTrustState.Paired ? "已配对" : "未配对");
            var devInfo = new TextBlock
            {
                Text = $"{displayName}（{stateLabel} · {fp}）",
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetColumn(devInfo, 0);
            row.Children.Add(devInfo);

            if (!isSelf)
            {
                var removeBtn = new Button { Content = "从此账号移除", FontSize = 12 };
                removeBtn.Click += async (_, _) =>
                {
                    removeBtn.IsEnabled = false;
                    try
                    {
                        EdgeRevokeOutcome r = await runtime.RevokeDeviceFromAccountAsync(dev.DeviceId, displayName, "user_removed_from_account");
                        statusText.Text = r.Ok ? $"已从账号移除「{displayName}」并吊销授权。" : $"移除失败（HTTP {r.StatusCode}）：{r.Error}";
                        rebuild();
                    }
                    catch (Exception ex) { statusText.Text = $"移除异常：{ex.Message}"; }
                    finally { removeBtn.IsEnabled = true; }
                };
                Grid.SetColumn(removeBtn, 1);
                row.Children.Add(removeBtn);
            }
            host.Children.Add(row);
        }
        if (revokedCount > 0)
        {
            host.Children.Add(new TextBlock
            {
                Text = $"已从账号移除 {revokedCount} 台历史设备（授权已吊销）。",
                FontSize = 11,
                Opacity = 0.65
            });
        }
    }

    private static bool IsHttpsUrl(string value, out Uri? uri) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri) &&
        string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
}
