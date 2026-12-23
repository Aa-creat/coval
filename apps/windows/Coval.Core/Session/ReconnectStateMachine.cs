namespace Coval.Core.Session;

public enum LinkState
{
    Disconnected,
    Connecting,
    PairingPending,
    Connected,
    BackoffWait
}

public sealed class ReconnectStateMachine
{
    public static readonly int[] BackoffScheduleSeconds = [2, 5, 15, 30, 60, 300];
    public const long IdleWatchdogTimeoutMs = 70_000;

    public LinkState State { get; private set; } = LinkState.Disconnected;
    public int AttemptCount { get; private set; }
    public long NextRetryMonoMs { get; private set; }
    public long LastActivityMonoMs { get; private set; }

    public void StartConnecting(long nowMonoMs)
    {
        State = LinkState.Connecting;
        LastActivityMonoMs = nowMonoMs;
    }

    public void EnterPairingPending(long nowMonoMs)
    {
        State = LinkState.PairingPending;
        LastActivityMonoMs = nowMonoMs;
    }

    public void MarkConnected(long nowMonoMs)
    {
        State = LinkState.Connected;
        AttemptCount = 0;
        NextRetryMonoMs = 0;
        LastActivityMonoMs = nowMonoMs;
    }

    public void RecordActivity(long nowMonoMs)
    {
        LastActivityMonoMs = nowMonoMs;
    }

    public bool IsIdleTimedOut(long nowMonoMs) =>
        State == LinkState.Connected && (nowMonoMs - LastActivityMonoMs) >= IdleWatchdogTimeoutMs;

    public long ScheduleBackoff(long nowMonoMs)
    {
        int idx = Math.Min(AttemptCount, BackoffScheduleSeconds.Length - 1);
        long delayMs = BackoffScheduleSeconds[idx] * 1_000L;
        AttemptCount++;
        State = LinkState.BackoffWait;
        NextRetryMonoMs = nowMonoMs + delayMs;
        return delayMs;
    }

    public bool ShouldRetryNow(long nowMonoMs) =>
        State == LinkState.BackoffWait && nowMonoMs >= NextRetryMonoMs;

    public void InterruptBackoff(long nowMonoMs)
    {
        if (State == LinkState.BackoffWait)
        {
            NextRetryMonoMs = nowMonoMs;
        }
    }

    public void Disconnect()
    {
        State = LinkState.Disconnected;
        AttemptCount = 0;
        NextRetryMonoMs = 0;
    }
}
