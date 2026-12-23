namespace Coval.Core.Session;

public enum WeightedDialDecision
{
    DialRemote,
    WaitForRemote
}

public static class WeightedDialPolicy
{
    public const long NetworkBurstWindowMs = 20_000;

    /// <summary>
    /// Offline deadlock-free dialer selection: lower powerScore dials; on tie, lexicographically smaller deviceId dials.
    /// </summary>
    public static WeightedDialDecision Decide(
        string localDeviceId,
        int localPowerScore,
        string remoteDeviceId,
        int remotePowerScore)
    {
        if (localPowerScore < remotePowerScore)
        {
            return WeightedDialDecision.DialRemote;
        }
        if (localPowerScore > remotePowerScore)
        {
            return WeightedDialDecision.WaitForRemote;
        }
        int cmp = string.CompareOrdinal(localDeviceId, remoteDeviceId);
        return cmp < 0 ? WeightedDialDecision.DialRemote : WeightedDialDecision.WaitForRemote;
    }

    public static bool IsWithinBurstWindow(long burstStartedMonoMs, long nowMonoMs) =>
        burstStartedMonoMs > 0 && (nowMonoMs - burstStartedMonoMs) <= NetworkBurstWindowMs;
}
