namespace SealDrive.Windows.Tests;

/// <summary>When a sync cycle reads the whole folder. Never missing a local change matters more than saving a scan.</summary>
public sealed class ScanScheduleTests
{
    private readonly Clock _clock = new();
    private readonly ScanSchedule _scans;

    public ScanScheduleTests() => _scans = new ScanSchedule(TimeSpan.FromMinutes(10), _clock);

    /// <summary>One cycle without problem, during which nothing changes.</summary>
    private (bool Scanned, bool Compared) Cycle(ulong counter, bool force = false)
    {
        var scanned = _scans.BeginScan(force);
        var compared = _scans.MustCompare(counter);
        if (compared)
        {
            _scans.Compared(counter, complete: true);
        }

        return (scanned, compared);
    }

    [Fact]
    public void An_idle_vault_is_only_read_from_time_to_time()
    {
        Assert.Equal((true, true), Cycle(1));
        for (var i = 0; i < 39; i++)
        {
            _clock.Now += TimeSpan.FromSeconds(15);
            Assert.Equal((false, false), Cycle(1));
        }

        _clock.Now += TimeSpan.FromSeconds(15);
        Assert.Equal((true, true), Cycle(1));
        Assert.Equal((false, false), Cycle(1));
        Assert.Equal((true, true), Cycle(1, force: true));
    }

    [Fact]
    public void A_change_of_the_vault_updates_the_folder_without_looking_for_local_changes()
    {
        Cycle(1);
        Assert.Equal((false, true), Cycle(2));
        Assert.Equal((false, false), Cycle(2));
    }

    [Fact]
    public void A_local_change_is_scanned_once()
    {
        Cycle(1);
        _scans.LocalChanged();
        _scans.LocalChanged();
        Assert.Equal((true, true), Cycle(1));
        Assert.Equal((false, false), Cycle(1));
    }

    [Fact]
    public void A_change_during_a_scan_causes_another_one()
    {
        Assert.True(_scans.BeginScan(force: false));
        _scans.LocalChanged();
        Assert.True(_scans.MustCompare(1));
        _scans.Compared(1, complete: true);

        Assert.Equal((true, true), Cycle(1));
        Assert.Equal((false, false), Cycle(1));
    }

    [Fact]
    public void An_unfinished_comparison_is_done_again()
    {
        Cycle(1);
        _scans.LocalChanged();
        Assert.True(_scans.BeginScan(force: false));
        // The sync fails here: the storage can't be reached. The next cycles don't scan again, but still owe the comparison.
        Assert.False(_scans.BeginScan(force: false));
        Assert.True(_scans.MustCompare(1));
        _scans.Compared(1, complete: false); // an item could not be shown
        Assert.Equal((false, true), Cycle(1));
        Assert.Equal((false, false), Cycle(1));
    }

    private sealed class Clock : TimeProvider
    {
        public TimeSpan Now { get; set; } = TimeSpan.FromDays(1);

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Now.Ticks;
    }
}
