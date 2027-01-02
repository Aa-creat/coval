namespace Coval.Core.Doorbell;

public sealed record QuickPairNotificationContent(
    string RequestId,
    string Title,
    string Body);

/// <summary>
/// Pure policy and user-facing copy builder for background incoming same-account Quick Pair
/// notifications on Windows (#173: foreground shows dialog directly; background notifies via
/// system tray balloon and wakes the consent dialog on click).
/// </summary>
public static class QuickPairNotificationPolicy
{
    public const int MaxTrayTitleChars = 63;
    public const int MaxTrayBodyChars = 255;

    public static bool ShouldNotifyInBackground(
        bool isWindowVisible,
        QuickPairIncomingPrompt? prompt,
        string? lastNotifiedRequestId)
    {
        if (isWindowVisible || prompt is null) return false;
        if (string.IsNullOrWhiteSpace(prompt.RequestId)) return false;
        return !string.Equals(prompt.RequestId, lastNotifiedRequestId, StringComparison.Ordinal);
    }

    public static string ResolveCallerDisplayName(QuickPairIncomingPrompt prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        string name = prompt.CallerDisplayName?.Trim() ?? string.Empty;
        if (name.Length > 0) return name;
        string shortId = prompt.CallerDeviceId?.Trim() ?? string.Empty;
        if (shortId.Length > 8) shortId = shortId[..8];
        return shortId.Length > 0 ? shortId : "同账号设备";
    }

    public static QuickPairNotificationContent BuildNotification(QuickPairIncomingPrompt prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        string caller = ResolveCallerDisplayName(prompt);
        string title = prompt.RequiresRePairConfirmation
            ? "同账号重新配对请求"
            : "同账号快捷配对请求";
        string body = prompt.RequiresRePairConfirmation
            ? $"「{caller}」请求重新配对（曾取消信任），点击打开确认或拒绝。"
            : $"「{caller}」请求快捷配对，点击打开确认或拒绝。";
        return new QuickPairNotificationContent(
            prompt.RequestId,
            Truncate(title, MaxTrayTitleChars),
            Truncate(body, MaxTrayBodyChars));
    }

    private static string Truncate(string value, int maxChars) =>
        value.Length <= maxChars ? value : value[..maxChars];
}
