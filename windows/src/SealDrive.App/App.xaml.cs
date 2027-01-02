using System.Collections.Concurrent;
using System.Text.Json;
using SealDrive.Kit;
using SealDrive.Windows;
using SealDrive.Windows.CloudFiles;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace SealDrive.App;

/// <summary>
/// The app: vault management, notifications, auto-lock and background maintenance. While a vault is unlocked, closing the
/// main window only minimizes it: the vault stays available in File Explorer.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "Lives as long as the process; QuitAsync disposes the fields.")]
public partial class App : Application
{
    private readonly bool _background;
    private DispatcherQueue _dispatcher = null!;
    private AutoLock? _autoLock;
    private Timer? _maintenance;
    private Timer? _keptFiles;
    private bool _quitting;
    private int _working;

    // What went wrong in the last maintenance of each vault, until one works, and when the user was last notified.
    private readonly ConcurrentDictionary<string, string> _maintenanceProblems = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _maintenanceNotified = new();

    public App(bool background)
    {
        _background = background;
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            e.Handled = true;
            Diagnostics.Log("unhandled", e.Exception);
        };
    }

    public static new App? Current => Application.Current as App;

    public static string IconPath { get; } = Path.Combine(AppContext.BaseDirectory, "Assets", "SealDrive.ico");

    public VaultManager Manager { get; private set; } = null!;

    public AppSettings Settings { get; private set; } = new();

    public MainWindow? Window { get; private set; }

    /// <summary>Runs a task that the idle lock must not interrupt, such as an import or an export.</summary>
    public async Task WorkAsync(Func<Task> action)
    {
        Interlocked.Increment(ref _working);
        try
        {
            await action();
        }
        finally
        {
            Interlocked.Decrement(ref _working);
        }
    }

    /// <summary>Runs <paramref name="action"/> on the UI thread.</summary>
    public void OnUi(Action action)
    {
        if (_dispatcher.HasThreadAccess)
        {
            action();
        }
        else
        {
            _dispatcher.TryEnqueue(() => action());
        }
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _dispatcher = DispatcherQueue.GetForCurrentThread();
        Manager = new VaultManager(AppPaths.Default) { IconPath = IconPath };
        Manager.Diagnostic += (vault, message) => Diagnostics.Log($"{vault}: {message}");
        Settings = AppSettings.Load(Manager.Paths);
        _autoLock = new AutoLock(() => Settings, () => Volatile.Read(ref _working) > 0, LockAllAsync);
        _maintenance = new Timer(_ => _ = RunBackgroundMaintenanceAsync(), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(30));
        Manager.FilesKept += (id, files) => OnUi(() => TellKept(id, files));
        Manager.UploadFailing += (id, problem) => OnUi(() => TellUploadFailing(id, problem));
        Manager.SyncFailing += (id, problem) => OnUi(() => TellSyncFailing(id, problem));
        _keptFiles = new Timer(_ => _ = Manager.RemoveKeptFilesAsync(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        _ = Manager.RemoveLeftoverCopiesAsync();
        Notifications.Register(ShowWindowFromAnyThread);
        if (Manager.Registry.Error is { } error)
        {
            Diagnostics.Log("read the list of vaults", error);
        }

        // Minimized, the app would look empty without a word: the window says why.
        if (_background && Manager.Registry.Problem is null)
        {
            CreateWindow().Minimize();
        }
        else
        {
            ShowWindow();
        }
    }

    public void SaveSettings(AppSettings settings)
    {
        Settings = settings;
        settings.Save(Manager.Paths);
    }

    public void ShowWindowFromAnyThread() => OnUi(ShowWindow);

    public void ShowWindow()
    {
        var window = Window ?? CreateWindow();
        window.Restore();
        window.AppWindow.Show();
        window.Activate();
    }

    private MainWindow CreateWindow()
    {
        var window = new MainWindow();
        window.Closed += (_, _) => Window = null;
        Window = window;
        return window;
    }

    /// <summary>Whether closing the main window should only minimize it (vaults stay available in File Explorer).</summary>
    public bool KeepRunningWhenWindowCloses => !_quitting && Manager.Registry.Vaults.Any(v => Manager.IsUnlocked(v.VaultId));

    /// <summary>Locks every vault, for the auto-lock and "Lock all": problems are logged and shown in a notification.</summary>
    public async Task LockAllAsync()
    {
        try
        {
            await Manager.LockAllAsync();
        }
        catch (Exception e)
        {
            Diagnostics.Log("lock", e);
            OnUi(() => Notifications.Show("SealDrive couldn't lock a vault properly", "Decrypted copies of its files may still be on this PC. See app.log for details."));
        }
    }

    private void TellSyncFailing(string vaultId, SyncProblem problem)
    {
        var title = Manager.Registry.Find(vaultId)?.Title ?? "The vault";
        Notifications.Show(
            "A vault can't be synced",
            $"{title}: what you change in its folder is only on this PC ({Dialogs.Describe(problem.Error).TrimEnd('.')}). SealDrive keeps trying.");
    }

    private void TellUploadFailing(string vaultId, UploadProblem problem)
    {
        var title = Manager.Registry.Find(vaultId)?.Title ?? "The vault";
        Notifications.Show(
            "A file can't be saved to the vault",
            $"{title}: \"{Path.GetFileName(problem.Path)}\" is only on this PC ({problem.Message.TrimEnd('.')}). SealDrive keeps trying.");
    }

    /// <summary>
    /// Tells the user that a locked vault still has decrypted files on this PC (spec 16 §5.5). On quit, in a message that
    /// waits for the user: notifications disappear with the app, and nothing would remove these files until it runs again.
    /// </summary>
    private void TellKept(string vaultId, IReadOnlyList<KeptFile> files)
    {
        var title = Manager.Registry.Find(vaultId)?.Title ?? "The vault";
        var text = $"{title}: {KeptFiles.Describe(files, _quitting)}";
        if (_quitting)
        {
            _ = MessageBox(0, text, "SealDrive", 0x30 /* MB_ICONWARNING */);
        }
        else
        {
            Notifications.Show("Decrypted files are still on this PC", text);
        }
    }

    [System.Runtime.InteropServices.LibraryImport("user32.dll", EntryPoint = "MessageBoxW", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    private static partial int MessageBox(nint owner, string text, string caption, uint type);

    public async Task QuitAsync()
    {
        _quitting = true;
        _maintenance?.Dispose();
        _keptFiles?.Dispose();
        _autoLock?.Dispose();
        try
        {
            await Manager.DisposeAsync();
        }
        catch (Exception e)
        {
            Diagnostics.Log("lock on quit", e);
        }

        await Notifications.UnregisterAsync();
        Window?.Close();
        Exit();
    }

    internal static string? MaintenanceWarning(JsonElement result)
    {
        if (DeferredMaintenance(result) is { } deferred)
            return deferred;

        var problems = result.GetProperty("problems").EnumerateArray().Select(p => p.GetString()).ToList();
        return problems.Count == 0 ? null : $"A part of the maintenance could not be done: {string.Join("; ", problems)}.";
    }

    private static string? DeferredMaintenance(JsonElement result)
    {
        if (result.GetProperty("maintenance_deferred").GetBoolean())
            return "Maintenance deferred. Check this PC's clock.";
        if (result.GetProperty("orphan_cleanup_deferred").GetBoolean())
            return "Orphan cleanup deferred because the fallback checkpoint is unavailable. Let storage sync and check the vault.";

        return null;
    }

    /// <summary>What went wrong in the last maintenance of a vault, to show on its page; null if nothing did.</summary>
    public string? MaintenanceProblem(string vaultId) => _maintenanceProblems.GetValueOrDefault(vaultId);

    /// <summary>Sets <see cref="MaintenanceProblem"/> after a maintenance. Can be called from any thread.</summary>
    internal void SetMaintenanceProblem(string vaultId, string? problem)
    {
        if (problem is null)
        {
            _maintenanceProblems.TryRemove(vaultId, out _);
            _maintenanceNotified.TryRemove(vaultId, out _);
        }
        else
        {
            _maintenanceProblems[vaultId] = problem;
        }
    }

    /// <summary>
    /// Shows a problem of the background maintenance: on the page of the vault, and in a notification, at most once a day as
    /// it is tried again every 30 minutes.
    /// </summary>
    private void TellMaintenanceProblem(string vaultId, string problem)
    {
        SetMaintenanceProblem(vaultId, problem);
        var now = DateTimeOffset.UtcNow;
        if (_maintenanceNotified.TryGetValue(vaultId, out var last) && now >= last && now - last < TimeSpan.FromDays(1))
        {
            return;
        }

        _maintenanceNotified[vaultId] = now;
        OnUi(() => Notifications.Show("Problem during the maintenance of a vault", $"{Manager.Registry.Find(vaultId)?.Title ?? "The vault"}: {problem}"));
    }

    /// <summary>Spec 16 §7: while a vault is unlocked, maintenance runs on AC power, at most once a day per vault.</summary>
    private async Task RunBackgroundMaintenanceAsync()
    {
        if (!Settings.BackgroundMaintenance || !OnAcPower())
        {
            return;
        }

        foreach (var v in Manager.Registry.Vaults)
        {
            var u = Manager.Unlocked(v.VaultId);
            var now = DateTimeOffset.UtcNow;
            if (u is null || (Settings.LastMaintenance.TryGetValue(v.VaultId, out var last) && now >= last && now - last < TimeSpan.FromDays(1)))
            {
                continue;
            }

            try
            {
                JsonElement result = default;
                await WorkAsync(async () => result = await u.Vault.MaintenanceAsync());
                if (DeferredMaintenance(result) is { } deferred)
                {
                    // Waits for the clock or the storage: not a failure, but the page of the vault says it.
                    Diagnostics.Log($"{v.VaultId}: {deferred}");
                    SetMaintenanceProblem(v.VaultId, deferred);
                    continue;
                }

                // The rest was done, and damage doesn't go away before the next day. The messages can name files: not in a log.
                var problems = result.GetProperty("problems").GetArrayLength();
                if (MaintenanceWarning(result) is { } warning)
                {
                    TellMaintenanceProblem(v.VaultId, warning);
                    Diagnostics.Log($"{v.VaultId}: {problems} problem(s) during maintenance. Run it from the settings of the vault for the details.");
                }
                else
                {
                    SetMaintenanceProblem(v.VaultId, null);
                }

                var times = new Dictionary<string, DateTimeOffset>(Settings.LastMaintenance) { [v.VaultId] = DateTimeOffset.UtcNow };
                OnUi(() => SaveSettings(Settings with { LastMaintenance = times }));
            }
            catch (SealDriveException e) when (e.Code == "Locked")
            {
                // The user locked the vault meanwhile: it runs after the next unlock.
            }
            catch (Exception e)
            {
                Diagnostics.Log($"{v.VaultId}: background maintenance failed", e);
                TellMaintenanceProblem(v.VaultId, $"The maintenance failed: {Dialogs.Describe(e)}");
            }
        }
    }

    private static bool OnAcPower()
    {
        var power = global::Windows.System.Power.PowerManager.PowerSupplyStatus;
        return power != global::Windows.System.Power.PowerSupplyStatus.NotPresent
            && global::Windows.System.Power.PowerManager.EnergySaverStatus != global::Windows.System.Power.EnergySaverStatus.On;
    }
}
