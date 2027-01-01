using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace SealDrive.App;

/// <summary>Locks every vault when the session locks, the PC sleeps, or the user is idle (spec 16 §6).</summary>
internal sealed partial class AutoLock : IDisposable
{
    private readonly Func<AppSettings> _settings;
    private readonly Func<bool> _working;
    private readonly Func<Task> _lockAll;
    private readonly Timer _idle;

    /// <param name="settings">The current settings.</param>
    /// <param name="working">Whether an import, an export or another task runs: the idle lock waits for it.</param>
    /// <param name="lockAll">Locks every vault.</param>
    public AutoLock(Func<AppSettings> settings, Func<bool> working, Func<Task> lockAll)
    {
        _settings = settings;
        _working = working;
        _lockAll = lockAll;
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
        _idle = new Timer(_ => CheckIdle(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    public void Dispose()
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _idle.Dispose();
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff && _settings().LockOnSessionLock)
        {
            _ = _lockAll();
        }
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend && _settings().LockOnSleep)
        {
            _ = _lockAll();
        }
    }

    private void CheckIdle()
    {
        var minutes = _settings().AutoLockIdleMinutes;
        if (minutes > 0 && !_working() && IdleTime() >= TimeSpan.FromMinutes(minutes))
        {
            _ = _lockAll();
        }
    }

    /// <summary>Time since the last keyboard or mouse input in this session.</summary>
    private static TimeSpan IdleTime()
    {
        var info = new LastInputInfo { Size = (uint)Marshal.SizeOf<LastInputInfo>() };
        return GetLastInputInfo(ref info) ? TimeSpan.FromMilliseconds((uint)Environment.TickCount - info.Time) : TimeSpan.Zero;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo
    {
        public uint Size;
        public uint Time;
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetLastInputInfo(ref LastInputInfo info);
}
