using System.Text;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public enum QuickPairDeviceAction
{
    Unpair,
    InitiateQuickPair,
    RePairAfterUnpair,
    None,
}

public sealed record QuickPairDeviceCardModel(
    string DeviceId,
    string DisplayName,
    string ShortFingerprint,
    string StatusBadge,
    QuickPairDeviceAction PrimaryAction,
    string? PrimaryActionLabel,
    bool IsLocallyRevoked,
    bool IsRemotelyRevoked);

public sealed record QuickPairConsentDialogModel(
    string RequestId,
    string CallerDeviceId,
    string CallerDisplayName,
    string ShortFingerprint,
    string Title,
    string Subtitle,
    string SecurityBadge,
    string ConfirmLabel,
    string RejectLabel,
    long RemainingSeconds,
    bool RequiresRePairConfirmation,
    bool IsHybridPqc);

public sealed record QuickPairUiModel(
    IReadOnlyList<QuickPairDeviceCardModel> PairedCards,
    IReadOnlyList<QuickPairDeviceCardModel> CandidateCards,
    IReadOnlyList<QuickPairDeviceCardModel> RevokedCards,
    QuickPairConsentDialogModel? ActivePrompt,
    int PendingPromptCount);

/// <summary>
/// Pure, reflection-free presenter projecting <see cref="QuickPairConsentSnapshot"/> into flat
/// UI-ready card and single-step consent dialog models for Issue #173, symmetric with Android
/// <c>QuickPairUiPresenter.kt</c>.
/// </summary>
public static class QuickPairUiPresenter
{
    public const string BadgePaired = "已配对";
    public const string BadgeUnpaired = "未配对（同账号）";
    public const string BadgeUnpairedLocalRevoked = "已取消配对（可异地重配）";
    public const string BadgeRevokedRemote = "已在账号中吊销";

    public const string ActionUnpair = "取消配对";
    public const string ActionQuickPair = "发起快捷配对";
    public const string ActionRePair = "重新配对";

    public const string DialogConfirm = "同意";
    public const string DialogConfirmRePair = "重新配对并同意";
    public const string DialogReject = "拒绝";

    public const string SecurityBadgeHybridPqc = "抗量子混合加密（X25519 + ML-KEM-768）";
    public const string SecurityBadgeClassical = "X25519 端到端协商";

    public static string FormatShortFingerprint(string? deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
            return string.Empty;

        var sb = new StringBuilder(8);
        foreach (char c in deviceId)
        {
            if (char.IsLetterOrDigit(c))
            {
                sb.Append(char.ToUpperInvariant(c));
                if (sb.Length == 8) break;
            }
        }

        if (sb.Length == 0) return string.Empty;
        string prefix = sb.ToString();
        return prefix.Length > 4 ? $"{prefix[..4]}-{prefix[4..]}" : prefix;
    }

    public static QuickPairUiModel Project(QuickPairConsentSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var pairedCards = new List<QuickPairDeviceCardModel>(snapshot.PairedDevices.Count);
        foreach (QuickPairDirectoryEntry entry in snapshot.PairedDevices)
            pairedCards.Add(ToDeviceCard(entry));

        var candidateCards = new List<QuickPairDeviceCardModel>(snapshot.QuickPairCandidates.Count);
        foreach (QuickPairDirectoryEntry entry in snapshot.QuickPairCandidates)
            candidateCards.Add(ToDeviceCard(entry));

        var revokedCards = new List<QuickPairDeviceCardModel>(snapshot.RevokedDevices.Count);
        foreach (QuickPairDirectoryEntry entry in snapshot.RevokedDevices)
            revokedCards.Add(ToDeviceCard(entry));

        QuickPairConsentDialogModel? activePrompt = snapshot.IncomingPrompts.Count > 0
            ? ToDialogModel(snapshot.IncomingPrompts[0])
            : null;

        return new QuickPairUiModel(
            PairedCards: pairedCards,
            CandidateCards: candidateCards,
            RevokedCards: revokedCards,
            ActivePrompt: activePrompt,
            PendingPromptCount: snapshot.IncomingPrompts.Count);
    }

    public static QuickPairDeviceCardModel ToDeviceCard(QuickPairDirectoryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        bool isRemotelyRevoked = entry.State == AccountDeviceTrustState.RevokedRemote;
        string statusBadge;
        QuickPairDeviceAction primaryAction;
        string? primaryActionLabel;

        if (isRemotelyRevoked)
        {
            statusBadge = BadgeRevokedRemote;
            primaryAction = QuickPairDeviceAction.None;
            primaryActionLabel = null;
        }
        else if (entry.State == AccountDeviceTrustState.Paired && !entry.IsLocallyRevoked)
        {
            statusBadge = BadgePaired;
            primaryAction = QuickPairDeviceAction.Unpair;
            primaryActionLabel = ActionUnpair;
        }
        else if (entry.CanInitiateQuickPair && (entry.RequiresRePairConfirmation || entry.IsLocallyRevoked))
        {
            statusBadge = BadgeUnpairedLocalRevoked;
            primaryAction = QuickPairDeviceAction.RePairAfterUnpair;
            primaryActionLabel = ActionRePair;
        }
        else if (entry.CanInitiateQuickPair)
        {
            statusBadge = BadgeUnpaired;
            primaryAction = QuickPairDeviceAction.InitiateQuickPair;
            primaryActionLabel = ActionQuickPair;
        }
        else
        {
            statusBadge = entry.IsLocallyRevoked ? BadgeUnpairedLocalRevoked : BadgeUnpaired;
            primaryAction = QuickPairDeviceAction.None;
            primaryActionLabel = null;
        }

        return new QuickPairDeviceCardModel(
            DeviceId: entry.DeviceId,
            DisplayName: entry.DisplayName,
            ShortFingerprint: FormatShortFingerprint(entry.DeviceId),
            StatusBadge: statusBadge,
            PrimaryAction: primaryAction,
            PrimaryActionLabel: primaryActionLabel,
            IsLocallyRevoked: entry.IsLocallyRevoked,
            IsRemotelyRevoked: isRemotelyRevoked);
    }

    public static QuickPairConsentDialogModel ToDialogModel(QuickPairIncomingPrompt prompt)
    {
        ArgumentNullException.ThrowIfNull(prompt);

        string fingerprint = FormatShortFingerprint(prompt.CallerDeviceId);
        long remainingSec = 0;
        if (prompt.RemainingMs > 0)
        {
            remainingSec = prompt.RemainingMs / 1000;
            if (prompt.RemainingMs % 1000 > 0)
                remainingSec++;
        }
        string title = $"{prompt.CallerDisplayName}（同账号）请求配对";
        string subtitle = prompt.RequiresRePairConfirmation
            ? $"该设备此前已在本机取消配对，同意后将协商全新密钥并恢复信任（设备指纹：{fingerprint}）"
            : $"同账号设备跨网快捷配对，同意后将端到端协商全新密钥（设备指纹：{fingerprint}）";

        return new QuickPairConsentDialogModel(
            RequestId: prompt.RequestId,
            CallerDeviceId: prompt.CallerDeviceId,
            CallerDisplayName: prompt.CallerDisplayName,
            ShortFingerprint: fingerprint,
            Title: title,
            Subtitle: subtitle,
            SecurityBadge: prompt.IsHybridPqc ? SecurityBadgeHybridPqc : SecurityBadgeClassical,
            ConfirmLabel: prompt.RequiresRePairConfirmation ? DialogConfirmRePair : DialogConfirm,
            RejectLabel: DialogReject,
            RemainingSeconds: remainingSec,
            RequiresRePairConfirmation: prompt.RequiresRePairConfirmation,
            IsHybridPqc: prompt.IsHybridPqc);
    }
}
