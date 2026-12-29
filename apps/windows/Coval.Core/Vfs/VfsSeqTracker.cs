namespace Coval.Core.Vfs;

/// <summary>
/// Lock-free sequential block-access detector used by CVDT read-ahead scheduling.
/// Allows up to 4 blocks of forward gap or late out-of-order overlap without breaking sequential mode.
/// </summary>
public sealed class VfsSeqTracker
{
    private long _lastEndBlock = -100;

    public bool ObserveAndCheckSequential(long startBlock, long endBlock)
    {
        while (true)
        {
            long prevEnd = Volatile.Read(ref _lastEndBlock);
            bool isSeq = startBlock >= prevEnd && startBlock <= prevEnd + 4;
            bool isLateOverlap = prevEnd >= 0 && startBlock < prevEnd && endBlock >= prevEnd - 4;
            if (isSeq || isLateOverlap)
            {
                long nextEnd = Math.Max(prevEnd, endBlock);
                if (nextEnd == prevEnd || Interlocked.CompareExchange(ref _lastEndBlock, nextEnd, prevEnd) == prevEnd)
                {
                    return true;
                }
            }
            else if (Interlocked.CompareExchange(ref _lastEndBlock, endBlock, prevEnd) == prevEnd)
            {
                return false;
            }
        }
    }
}
