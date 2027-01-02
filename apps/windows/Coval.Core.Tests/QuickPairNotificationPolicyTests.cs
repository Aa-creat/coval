using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairNotificationPolicyTests
{
    private static QuickPairIncomingPrompt MakePrompt(
        string requestId = "req-1",
        string callerId = "abcdef1234567890",
        string callerName = "Pixel 9 Pro",
        bool requiresRePair = false) =>
        new(
            RequestId: requestId,
            CallerDeviceId: callerId,
            CallerDisplayName: callerName,
            Alg: "X25519MLKEM768",
            IsHybridPqc: true,
            RemainingMs: 120_000,
            RequiresRePairConfirmation: requiresRePair,
            RawItem: new EdgeQuickPairItem(
                RequestId: requestId,
                CallerDeviceId: callerId,
                TargetDeviceId: "target-1",
                Alg: "X25519MLKEM768",
                Status: "pending",
                CreatedAtMs: 1_000,
                ExpiresAtMs: 181_000,
                CallerLabel: callerName));

    [Fact]
    public void ShouldNotifyInBackground_SuppressesForegroundAndDuplicates()
    {
        var prompt = MakePrompt("req-1");
        Assert.False(QuickPairNotificationPolicy.ShouldNotifyInBackground(true, prompt, null));
        Assert.False(QuickPairNotificationPolicy.ShouldNotifyInBackground(false, null, null));
        Assert.False(QuickPairNotificationPolicy.ShouldNotifyInBackground(false, prompt, "req-1"));
        Assert.True(QuickPairNotificationPolicy.ShouldNotifyInBackground(false, prompt, null));
        Assert.True(QuickPairNotificationPolicy.ShouldNotifyInBackground(false, prompt, "req-0"));
    }

    [Fact]
    public void BuildNotification_UsesCleanChineseCopyAndEnforcesWin32Bounds()
    {
        var initial = QuickPairNotificationPolicy.BuildNotification(MakePrompt("req-1", callerName: "Xiaomi 15"));
        Assert.Equal("同账号快捷配对请求", initial.Title);
        Assert.Contains("Xiaomi 15", initial.Body);
        Assert.DoesNotContain("MLKEM", initial.Body, StringComparison.OrdinalIgnoreCase);
        Assert.True(initial.Title.Length <= QuickPairNotificationPolicy.MaxTrayTitleChars);
        Assert.True(initial.Body.Length <= QuickPairNotificationPolicy.MaxTrayBodyChars);

        var rePair = QuickPairNotificationPolicy.BuildNotification(
            MakePrompt("req-2", callerId: "1122334455667788", callerName: "  ", requiresRePair: true));
        Assert.Equal("同账号重新配对请求", rePair.Title);
        Assert.Contains("11223344", rePair.Body);

        string longName = new('A', 400);
        var longNotice = QuickPairNotificationPolicy.BuildNotification(MakePrompt("req-3", callerName: longName));
        Assert.True(longNotice.Body.Length <= QuickPairNotificationPolicy.MaxTrayBodyChars);
    }
}
