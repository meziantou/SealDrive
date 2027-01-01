namespace SealDrive.Windows;

/// <summary>
/// Decides when a sync cycle looks for local changes in the folder of a vault, and when it compares the folder with the
/// vault. Both read the whole tree: an idle vault does it only from time to time.
/// </summary>
/// <remarks>
/// <see cref="LocalChanged"/> can be called at any time, from any thread. The rest is for the sync cycle, one at a time.
/// </remarks>
/// <param name="fullScanInterval">How long a change that nothing reported can wait.</param>
/// <param name="time">The clock.</param>
internal sealed class ScanSchedule(TimeSpan fullScanInterval, TimeProvider time)
{
    private int _changed = 1;
    private long _scannedAt;
    private bool _compare = true;
    private ulong _shown;

    /// <summary>Something changed in the folder, may have changed, or has to be tried again: the next cycle scans it.</summary>
    public void LocalChanged() => Interlocked.Exchange(ref _changed, 1);

    /// <summary>
    /// Whether to look for local changes now. If so, a change reported from this point on causes another scan: this one
    /// may already be past it.
    /// </summary>
    public bool BeginScan(bool force)
    {
        var changed = Interlocked.Exchange(ref _changed, 0) == 1;
        if (!changed && !force && time.GetElapsedTime(_scannedAt) < fullScanInterval)
        {
            return false;
        }

        _scannedAt = time.GetTimestamp();
        // Kept until it is done, even if the cycle fails before.
        _compare = true;
        return true;
    }

    /// <summary>Whether to compare the folder with the vault, whose change counter is <paramref name="counter"/>.</summary>
    public bool MustCompare(ulong counter) => _compare || counter != _shown;

    /// <summary>The folder was compared with the vault. <paramref name="complete"/>: otherwise the next cycle does it again.</summary>
    public void Compared(ulong counter, bool complete)
    {
        _shown = counter;
        _compare = !complete;
    }
}
