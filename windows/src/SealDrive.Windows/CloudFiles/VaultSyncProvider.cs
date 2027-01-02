using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SealDrive.Kit;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.CloudFilters;

namespace SealDrive.Windows.CloudFiles;

/// <summary>
/// Shows an unlocked vault in File Explorer through a Cloud Files sync root (spec 16 §5): every vault file and folder
/// is a placeholder that is decrypted when opened, and local changes (new files, edits, renames, moves, deletes) are
/// written to the vault.
/// </summary>
/// <remarks>
/// One sync cycle runs at a time: upload local changes, sync with other devices, then bring the placeholders up to date
/// with the vault. Cycles run after local changes (debounced), periodically, and on <see cref="SyncNowAsync"/>. The
/// Cloud Files callbacks (download, delete, rename) run on the platform's threads, independently of the cycle.
/// </remarks>
public sealed class VaultSyncProvider : IAsyncDisposable
{
    private const string RootNode = "00000000000000000000000000000000";
    private const int TransferChunk = 1 << 20;

    // How many placeholders are created at once: enough for a large folder, without a long call.
    private const int PlaceholderBatch = 512;
    private static readonly TimeSpan SettleTime = TimeSpan.FromSeconds(1);

    private static readonly CF_CALLBACK_REGISTRATION[] Callbacks = CreateCallbackTable();

    private readonly Vault _vault;
    private readonly string _root;
    private readonly string _rootNormalized;
    private readonly string _scratch;
    private readonly SemaphoreSlim _cycle = new(1, 1);
    private readonly ConcurrentDictionary<string, int> _ownOperations = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<long, CancellationTokenSource> _fetches = new();
    private readonly ConcurrentDictionary<Task, bool> _downloads = new();

    // The vault file each local path showed at the last cycle. An application that saves by replacing a file (or
    // overwriting it with truncation) leaves a plain file where the placeholder was: this tells it is an edit of that
    // vault file, made from that version, and not a new file.
    private readonly ConcurrentDictionary<string, PlaceholderIdentity> _known = new(StringComparer.OrdinalIgnoreCase);

    // Local files whose content is in the vault but that could not be marked so, because an application keeps them open
    // (Word denies writing to others). Only marking them is tried again, not the upload, until their content changes.
    private readonly ConcurrentDictionary<string, UploadedContent> _uploaded = new(StringComparer.OrdinalIgnoreCase);

    // Local files dated in the future (a camera with a wrong clock, an archive): their date never tells that they are no
    // longer being written, so it is when they last changed that counts.
    private readonly ConcurrentDictionary<string, (DateTime Modified, long Size, long SeenAt)> _future = new(StringComparer.OrdinalIgnoreCase);

    // Local files an application keeps open for writing, since when they last changed: they are uploaded while nothing
    // can write to them, or, if the application never closes them (Word keeps the documents it shows), once they have not
    // changed for a while.
    private readonly ConcurrentDictionary<string, (DateTime Modified, long Size, FileVersion? Version, long SeenAt)> _busy = new(StringComparer.OrdinalIgnoreCase);

    // Local files whose upload keeps failing, to tell the user (spec 16 §5.4).
    private readonly ConcurrentDictionary<string, Failure> _failures = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan FailingTime = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan FailingNotificationInterval = TimeSpan.FromMinutes(30);

    // Files an application renamed away, by their temporary path: many (Word, all that use ReplaceFile) save by renaming
    // the old file to a temporary name, giving the new one its name, then deleting the old one. The vault file stays the
    // one of the original path.
    private readonly ConcurrentDictionary<string, Aside> _aside = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan AsideTime = TimeSpan.FromSeconds(5);

    private readonly CancellationTokenSource _stop = new();
    private GCHandle _self;
    private CF_CONNECTION_KEY _connection;
    private bool _connected;
    private FileSystemWatcher? _watcher;
    private Task? _loop;
    private volatile bool _watcherFailed;
    private ScanSchedule _scans = new(DefaultFullScanInterval, TimeProvider.System);
    private static readonly TimeSpan DefaultFullScanInterval = TimeSpan.FromMinutes(10);
    private Failure? _cycleFailure;
    private bool _incomplete;
    private bool _unsettled;
    private readonly SemaphoreSlim _wake = new(0, int.MaxValue);

    public VaultSyncProvider(Vault vault, string rootDirectory, string scratchDirectory)
    {
        _vault = vault;
        _root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        _rootNormalized = Normalize(_root);
        _scratch = scratchDirectory;
    }

    /// <summary>A vault file whose local file has a temporary name, since <paramref name="Since"/>, instead of <paramref name="Original"/>.</summary>
    private readonly record struct Aside(string Original, PlaceholderIdentity Identity, long Since)
    {
        /// <summary>The application may still be saving.</summary>
        public bool IsRecent => Environment.TickCount64 - Since < AsideTime.TotalMilliseconds;
    }

    /// <summary>Something that fails each time it is tried, since <paramref name="Since"/> (UTC).</summary>
    private sealed record Failure(DateTime Since, int Count, Exception Error, DateTime? NotifiedAt)
    {
        /// <summary>Long enough to tell the user about it.</summary>
        public bool IsPersistent => Count >= 3 && DateTime.UtcNow - Since >= FailingTime;

        /// <summary>Whether to notify the user now: once it lasts, then from time to time.</summary>
        public bool MustNotify => IsPersistent && (NotifiedAt is not { } at || DateTime.UtcNow - at >= FailingNotificationInterval);

        public static Failure Next(Failure? last, Exception error) =>
            last is null ? new Failure(DateTime.UtcNow, 1, error, null) : last with { Count = last.Count + 1, Error = error };
    }

    /// <summary>
    /// A local file being uploaded. <paramref name="Guard"/>: a handle that keeps other programs from writing to it, null
    /// if one keeps it open for writing. <paramref name="Stamp"/> and <paramref name="Version"/>: the file when it was opened.
    /// </summary>
    private sealed record UploadSource(SafeFileHandle? Guard, (DateTime Modified, long Size) Stamp, FileVersion? Version) : IDisposable
    {
        public void Dispose() => Guard?.Dispose();
    }

    /// <summary>The local folder shown in File Explorer.</summary>
    public string RootDirectory => _root;

    /// <summary>
    /// Where the vault file each local file shows is kept across restarts: a file an application saved by replacing it
    /// while the app was not running (or had crashed) is then uploaded as a new version, not as a new file.
    /// </summary>
    public string? KnownItemsFile { get; init; }

    /// <summary>
    /// How often the vault is synced with other devices when nothing changes locally. The folder is not read then, unless
    /// something changed in it or in the vault.
    /// </summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>How often the folder is read anyway, for the changes that Windows didn't report.</summary>
    public TimeSpan FullScanInterval
    {
        init => _scans = new ScanSchedule(value, TimeProvider.System);
    }

    /// <summary>How long a file that an application keeps open for writing must stay unchanged to be uploaded. Shorter in tests.</summary>
    internal TimeSpan BusyTime { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Problems that don't stop the provider (a file in use, a name refused by the vault...), for a log: vault items are
    /// called by their ID, and no name or path is given (SEC-08).
    /// </summary>
    public event Action<string>? Diagnostic;

    /// <summary>
    /// Every decision the provider makes, for the tests. It names the files: never write it to a log.
    /// </summary>
    public event Action<string>? Trace;

    /// <summary>For the tests: a part of a file was given to Windows (argument: where the next one starts).</summary>
    internal Action<long>? PartTransferred { get; set; }

    /// <summary>What the last sync found (a suspected rollback, keys changed on another device).</summary>
    public SyncReport? LastSync { get; private set; }

    /// <summary>Raised after each sync cycle.</summary>
    public event Action? CycleCompleted;

    /// <summary>Why the last sync cycle failed, and since when they do; null if it didn't. They are tried again anyway.</summary>
    public SyncProblem? SyncProblem => _cycleFailure is { } f ? new SyncProblem(f.Error, f.Since) : null;

    /// <summary>Raised (from the sync cycle) when <see cref="SyncProblem"/> changes.</summary>
    public event Action? SyncProblemChanged;

    /// <summary>
    /// Raised (from the sync cycle) when syncing keeps failing: at most once every <see cref="FailingNotificationInterval"/>.
    /// </summary>
    public event Action<SyncProblem>? SyncFailing;

    /// <summary>
    /// Raised (from the sync cycle) when the upload of a local file keeps failing: at most once per file every
    /// <see cref="FailingNotificationInterval"/>.
    /// </summary>
    public event Action<UploadProblem>? UploadFailing;

    /// <summary>The local files whose upload keeps failing; empty once they are uploaded (or deleted).</summary>
    public IReadOnlyList<UploadProblem> UploadProblems =>
        [.. _failures.Where(f => f.Value.IsPersistent).Select(f => new UploadProblem(f.Key, f.Value.Error.Message, f.Value.Since)).OrderBy(p => p.Path, StringComparer.OrdinalIgnoreCase)];

    /// <summary>
    /// Connects to the (already registered) sync root, brings the folder up to date with the vault, and starts watching
    /// for changes.
    /// </summary>
    public async Task StartAsync()
    {
        EmptyScratch();
        _self = GCHandle.Alloc(this);
        _connection = Connect(_root, _self);
        _connected = true;
        LoadKnown();
        await RunCycleAsync(force: true).ConfigureAwait(false);

        _watcher = Watch();
        // What changed between the scan above and now was not reported.
        LocalChanged();
        _loop = Task.Run(LoopAsync);
    }

    private FileSystemWatcher Watch()
    {
        var watcher = new FileSystemWatcher(_root)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Attributes,
            InternalBufferSize = 64 * 1024,
        };
        watcher.Changed += (_, _) => LocalChanged();
        watcher.Created += (_, _) => LocalChanged();
        watcher.Renamed += (_, _) => LocalChanged();
        watcher.Deleted += (_, _) => LocalChanged();
        watcher.Error += (_, e) =>
        {
            // Too many changes at once: some were not reported, but it goes on. After any other error, it stops.
            if (e.GetException() is not InternalBufferOverflowException)
            {
                _watcherFailed = true;
            }

            LocalChanged();
        };
        try
        {
            watcher.EnableRaisingEvents = true;
            return watcher;
        }
        catch
        {
            watcher.Dispose();
            throw;
        }
    }

    /// <summary>Replaces a watcher that stopped. Until it works, each cycle scans the folder.</summary>
    private void WatchAgain()
    {
        _watcher?.Dispose();
        _watcher = null;
        _watcherFailed = false; // before it starts: the new one can fail too
        try
        {
            _watcher = Watch();
        }
        catch (Exception e)
        {
            _watcherFailed = true;
            Report($"watch the folder: {LogText.Describe(e)}");
        }

        // Nothing was reported meanwhile.
        _scans.LocalChanged();
    }

    private static unsafe CF_CONNECTION_KEY Connect(string root, GCHandle provider)
    {
        fixed (CF_CALLBACK_REGISTRATION* table = Callbacks)
        {
            CloudFilesApi.Check(
                PInvoke.CfConnectSyncRoot(
                    root,
                    new ReadOnlySpan<CF_CALLBACK_REGISTRATION>(table, Callbacks.Length),
                    (void*)GCHandle.ToIntPtr(provider),
                    CF_CONNECT_FLAGS.CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAGS.CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
                    out var connection),
                $"connect sync root {root}");
            return connection;
        }
    }

    /// <summary>
    /// Removes the decrypted copies in the folder of a locked vault, left there because the app or Windows stopped before
    /// it was locked. Files with changes that were not uploaded stay.
    /// </summary>
    /// <returns>The decrypted files that are still there.</returns>
    public static IReadOnlyList<KeptFile> RemoveLocalCopies(string rootDirectory, Action<string> report)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        List<KeptFile> kept = [];
        WhileConnected(root, report, () => Dehydrate(root, report, null, kept));
        return kept;
    }

    /// <summary>
    /// Tries again to remove the decrypted files that locking the vault left in its folder: an application may have closed
    /// them since.
    /// </summary>
    /// <returns>Those that are still there.</returns>
    public static IReadOnlyList<KeptFile> RemoveLocalCopies(string rootDirectory, IReadOnlyList<KeptFile> files, Action<string> report)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        IReadOnlyList<KeptFile> kept = files;
        WhileConnected(root, report, () => kept = RemoveAgain(files, report));
        return kept;
    }

    private static List<KeptFile> RemoveAgain(IReadOnlyList<KeptFile> files, Action<string> report)
    {
        List<KeptFile> kept = [];
        foreach (var file in files)
        {
            try
            {
                if (Directory.Exists(file.Path))
                {
                    Dehydrate(file.Path, report, null, kept); // a folder that could not be read
                    continue;
                }

                if (Entry(file.Path) is not { } entry)
                {
                    continue; // deleted since
                }

                var uploaded = false;
                if (file.Uploaded is { } u && IsUnchanged(file.Path, u))
                {
                    uploaded = Mark(file.Path, u, convert: !entry.IsPlaceholder);
                    entry = Entry(file.Path) ?? entry;
                }

                var before = kept.Count;
                DehydrateFile(file.Path, entry, _ => { }, null, kept);
                if (uploaded && kept.Count > before)
                {
                    kept[before] = file;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                kept.Add(file); // still open
            }
        }

        return kept;

        static LocalEntry? Entry(string path) =>
            CloudFilesApi.List(Path.GetDirectoryName(path)!).Where(e => e.Name == Path.GetFileName(path)).Select(e => (LocalEntry?)e).FirstOrDefault();
    }

    /// <summary>Runs <paramref name="action"/> with the folder of a locked vault connected: Windows removes content only then.</summary>
    private static void WhileConnected(string root, Action<string> report, Action action)
    {
        // This provider answers as if there were none: nothing is downloaded, and what the user deletes or renames
        // meanwhile is not sent to the vault.
        var none = GCHandle.Alloc(null);
        var connection = Connect(root, none);
        try
        {
            action();
        }
        finally
        {
            var disconnected = PInvoke.CfDisconnectSyncRoot(connection);
            if (disconnected.Failed)
            {
                report($"disconnect sync root: 0x{disconnected.Value:X8}");
            }
            else
            {
                none.Free();
            }
        }
    }

    /// <summary>Runs a full cycle now (upload local changes, sync, update placeholders) and waits for it.</summary>
    public Task SyncNowAsync() => RunCycleAsync(force: true);

    /// <summary>
    /// Stops the provider: uploads pending local changes, disconnects, and (with <paramref name="removeLocalCopies"/>)
    /// removes the decrypted copies of files that are in sync, leaving placeholders that open again after the next unlock.
    /// </summary>
    /// <returns>The decrypted files that should have been removed but are still there.</returns>
    public async Task<IReadOnlyList<KeptFile>> StopAsync(bool removeLocalCopies)
    {
        if (!_connected)
        {
            return [];
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        // Whatever fails below, go on: the decrypted copies must be removed and the folder disconnected.
        try
        {
            await EndLoopAsync().ConfigureAwait(false);
            await RunCycleAsync(force: true).ConfigureAwait(false);
            // A file saved just before is left alone until it has settled, but this is the last chance to upload it: it
            // would stay on the disk, decrypted. One that never settles is in the result.
            for (var i = 0; i < 5 && _unsettled; i++)
            {
                await Task.Delay(SettleTime).ConfigureAwait(false);
                await RunCycleAsync(force: true).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            Report($"final sync: {LogText.Describe(e)}");
        }

        await _cycle.WaitAsync().ConfigureAwait(false);
        try
        {
            await EndDownloadsAsync().ConfigureAwait(false);
            // While still connected: once disconnected, directory listings no longer show the placeholder states.
            return removeLocalCopies ? await RemoveCopiesAsync().ConfigureAwait(false) : [];
        }
        finally
        {
            Disconnect();
            _cycle.Release();
        }
    }

    /// <summary>Waits for the sync loop, which was cancelled, then stops watching the folder: the loop can replace the watcher.</summary>
    private async Task EndLoopAsync()
    {
        if (_loop is not null)
        {
            await _loop.ConfigureAwait(false);
        }

        _watcher?.Dispose();
    }

    /// <summary>
    /// Waits for the downloads, which were cancelled, to end: one that goes on would put more decrypted content on the disk
    /// after the copies were removed.
    /// </summary>
    private async Task EndDownloadsAsync()
    {
        try
        {
            await Task.WhenAll(_downloads.Keys).WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            Report("a download did not stop");
        }
    }

    private async Task<List<KeptFile>> RemoveCopiesAsync()
    {
        List<KeptFile> kept = [];
        Dehydrate(_root, Report, Log, kept);
        kept = [.. kept.Select(k => _uploaded.TryGetValue(k.Path, out var u) && IsUnchanged(k.Path, u) ? k with { InVault = true, Uploaded = u } : k)];
        // Some are open for a moment only: by the application whose download was just cancelled, an antivirus, the indexer.
        for (var i = 0; i < 4 && kept.Exists(k => k.InVault); i++)
        {
            await Task.Delay(500).ConfigureAwait(false);
            kept = RemoveAgain(kept, Report);
        }

        return kept;
    }

    private void Disconnect()
    {
        _connected = false;
        var disconnected = PInvoke.CfDisconnectSyncRoot(_connection);
        if (disconnected.Failed)
        {
            Report($"disconnect sync root: 0x{disconnected.Value:X8}");
        }
        else if (_self.IsAllocated)
        {
            // Only once disconnected: until then, Windows can still call back with this handle.
            _self.Free();
        }
    }

    /// <summary>For the tests: ends as when the app is killed. Nothing is uploaded or removed.</summary>
    internal async Task DisconnectAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        await EndLoopAsync().ConfigureAwait(false);
        Disconnect();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(removeLocalCopies: false).ConfigureAwait(false);
        _stop.Dispose();
        _cycle.Dispose();
        _wake.Dispose();
    }

    // ------------------------------------------------------------------ cycle

    private void LocalChanged()
    {
        _scans.LocalChanged();
        try
        {
            _wake.Release();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task LoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var signalled = await _wake.WaitAsync(PollInterval, _stop.Token).ConfigureAwait(false);
                if (signalled)
                {
                    // Let a burst of changes (an application saving, a copy of many files) settle first.
                    await Task.Delay(SettleTime, _stop.Token).ConfigureAwait(false);
                }

                while (_wake.CurrentCount > 0)
                {
                    await _wake.WaitAsync(_stop.Token).ConfigureAwait(false);
                }

                if (_watcherFailed)
                {
                    WatchAgain();
                }

                await RunCycleAsync(force: false).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                // Whatever it is, try again: without this loop, what the user saves in the folder would stay on this PC.
                Report($"sync cycle: {LogText.Describe(e)}");
            }
        }
    }

    private async Task RunCycleAsync(bool force)
    {
        await _cycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_scans.BeginScan(force))
            {
                try
                {
                    await ScanAsync().ConfigureAwait(false);
                }
                catch
                {
                    _scans.LocalChanged(); // it didn't see everything
                    throw;
                }
            }

            LastSync = await _vault.SyncAsync().ConfigureAwait(false);
            var counter = await _vault.ChangeCounterAsync().ConfigureAwait(false);
            if (_scans.MustCompare(counter))
            {
                _incomplete = false;
                await ReconcileAsync(_root, RootNode).ConfigureAwait(false);
                _scans.Compared(counter, complete: !_incomplete);
                SaveKnown();
            }

            CycleSucceeded();
        }
        catch (Exception e)
        {
            CycleFailed(e);
            throw;
        }
        finally
        {
            _cycle.Release();
        }

        CycleCompleted?.Invoke();
    }

    private void CycleSucceeded()
    {
        if (_cycleFailure is not null)
        {
            _cycleFailure = null;
            SyncProblemChanged?.Invoke();
        }
    }

    /// <summary>Remembers why a cycle failed, to show it, and tells the user if they keep failing (spec 16 §5.4).</summary>
    private void CycleFailed(Exception e)
    {
        var failure = Failure.Next(_cycleFailure, e);
        // While the vault is being locked, the user is told about the files that stay on this PC instead.
        var notify = failure.MustNotify && !_stop.IsCancellationRequested;
        _cycleFailure = notify ? failure with { NotifiedAt = DateTime.UtcNow } : failure;
        SyncProblemChanged?.Invoke();
        if (notify)
        {
            SyncFailing?.Invoke(new SyncProblem(e, failure.Since));
        }
    }

    /// <summary>Looks for local changes in the whole folder, and uploads them.</summary>
    private async Task ScanAsync()
    {
        _unsettled = false;
        foreach (var path in _uploaded.Keys)
        {
            if (!File.Exists(path))
            {
                _uploaded.TryRemove(path, out _);
            }
        }

        foreach (var path in _future.Keys)
        {
            if (!File.Exists(path))
            {
                _future.TryRemove(path, out _);
            }
        }

        foreach (var path in _busy.Keys)
        {
            if (!File.Exists(path))
            {
                _busy.TryRemove(path, out _);
            }
        }

        foreach (var path in _failures.Keys)
        {
            if (!Path.Exists(path))
            {
                _failures.TryRemove(path, out _);
            }
        }

        await ResolveAsidesAsync().ConfigureAwait(false);
        await UploadAsync(_root, RootNode).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------ local -> vault

    /// <summary>Uploads what changed in <paramref name="directory"/> (the folder <paramref name="node"/>) and below.</summary>
    private async Task UploadAsync(string directory, string node)
    {
        foreach (var entry in CloudFilesApi.List(directory))
        {
            var path = Path.Combine(directory, entry.Name);
            if (Ignored(entry) || _aside.ContainsKey(path))
            {
                continue;
            }

            Log($"upload scan {path}: {entry}");
            try
            {
                if (!entry.IsPlaceholder)
                {
                    if (entry.IsDirectory)
                    {
                        var folder = await UploadNewFolderAsync(path, node, entry.Name).ConfigureAwait(false);
                        await UploadAsync(path, folder).ConfigureAwait(false);
                    }
                    else
                    {
                        await UploadNewFileAsync(path, node, entry.Name).ConfigureAwait(false);
                    }
                }
                else if (entry.IsDirectory)
                {
                    var info = CloudFilesApi.GetPlaceholderInfo(path);
                    if (info?.Identity is { } id)
                    {
                        if (await IsGoneAsync(id.Node).ConfigureAwait(false))
                        {
                            if (!HasLocalChanges(path))
                            {
                                continue; // removed by the reconcile
                            }

                            // Deleted on another device, but there is something new in it: it needs a folder again. What
                            // didn't change here stays deleted.
                            await UploadNewFolderAsync(path, node, entry.Name, id).ConfigureAwait(false);
                            id = _known[path];
                        }

                        await UploadAsync(path, id.Node).ConfigureAwait(false);
                    }
                }
                else if (!entry.InSync && !entry.IsDehydrated)
                {
                    await UploadEditAsync(path, node, entry.Name).ConfigureAwait(false);
                }
            }
            catch (FileBusyException)
            {
                // Uploaded, but an application has it open for writing: marked once it closes it.
                _scans.LocalChanged();
                Log($"upload {path}: open in an application");
            }
            catch (Exception e)
            {
                // Retried at the next cycle. Whatever it is, it must not keep the other files from being uploaded.
                _scans.LocalChanged();
                UploadFailed(path, e);
            }
        }
    }

    /// <summary>Decides about the files renamed away a moment ago and that are still there: no application is saving them.</summary>
    private async Task ResolveAsidesAsync()
    {
        foreach (var (path, aside) in _aside)
        {
            if (!File.Exists(path))
            {
                _aside.TryRemove(path, out _);
                continue;
            }

            var name = Path.GetFileName(path);
            if (IgnoredName(name, isDirectory: false))
            {
                continue; // never shown in the vault
            }

            if (aside.IsRecent)
            {
                _unsettled = true;
                _scans.LocalChanged();
                continue;
            }

            try
            {
                var parent = ParentNode(Normalize(Path.GetDirectoryName(path)!));
                if (File.Exists(aside.Original))
                {
                    // The application keeps the old file as a backup, next to the new one: it is a file of its own.
                    if (Settled(path) is not { } before)
                    {
                        continue;
                    }

                    Log($"{path}: kept next to {aside.Original}");
                    if (!await ImportAsync(path, parent, name, before, replaces: aside.Identity.Node).ConfigureAwait(false))
                    {
                        continue; // open in an application
                    }
                }
                else
                {
                    // The user gave it this name.
                    Log($"{path}: renamed from {aside.Original}");
                    await _vault.MoveAsync(aside.Identity.Node, parent, name).ConfigureAwait(false);
                    MoveKnown(aside.Original, path);
                }

                _aside.TryRemove(path, out _);
            }
            catch (FileBusyException)
            {
                _scans.LocalChanged();
                Log($"upload {path}: open in an application");
                _aside.TryRemove(path, out _); // imported, only not marked so yet
            }
            catch (Exception e)
            {
                _scans.LocalChanged();
                UploadFailed(path, e);
                // Imported, only not marked so yet (Uploaded). Or refused by the vault: the reconcile puts the local
                // file back to what the vault has.
                if (_uploaded.ContainsKey(path) || e is SealDriveException { Code: "NameConflict" or "InvalidName" or "NotFound" })
                {
                    _aside.TryRemove(path, out _);
                }
            }
        }
    }

    /// <summary>Whether another device deleted a vault item (it is in the recycle bin, or purged).</summary>
    private async Task<bool> IsGoneAsync(string node)
    {
        try
        {
            return (await _vault.StatAsync(node).ConfigureAwait(false)).State != "active";
        }
        catch (SealDriveException e) when (e.Code == "NotFound")
        {
            return true;
        }
    }

    /// <summary>
    /// Creates a local folder in the vault. <paramref name="gone"/>: the local folder is a placeholder already, of a vault
    /// folder that was deleted.
    /// </summary>
    private async Task<string> UploadNewFolderAsync(string path, string parent, string name, PlaceholderIdentity? gone = null)
    {
        string folder;
        try
        {
            folder = await _vault.CreateFolderAsync(parent, name).ConfigureAwait(false);
        }
        catch (SealDriveException e) when (e.Code == "NameConflict")
        {
            var siblings = await _vault.ListAsync(parent).ConfigureAwait(false);
            // Another device created a folder with this name: the two folders become one. A file: both are kept, this
            // folder under a free name, and the next reconcile renames the local one to match.
            folder = siblings.FirstOrDefault(n => n.IsFolder && string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase))?.Id
                ?? await CreateWithFreeNameAsync(parent, name).ConfigureAwait(false);
        }

        var identity = new PlaceholderIdentity(folder, "");
        using var h = CloudFilesApi.OpenDirectoryForUpdate(path);
        CloudFilesApi.ExcludeFromIndexing(h);
        if (gone is null)
        {
            CloudFilesApi.Convert(h, identity, markInSync: true, path);
        }
        else
        {
            CloudFilesApi.Update(h, identity, null, CF_UPDATE_FLAGS.CF_UPDATE_FLAG_MARK_IN_SYNC, path);
        }

        _known[path] = identity;
        UploadSucceeded(path);
        return folder;
    }

    private async Task<string> CreateWithFreeNameAsync(string parent, string name)
    {
        name = name.Normalize();
        for (var i = 1; ; i++)
        {
            try
            {
                return await _vault.CreateFolderAsync(parent, LocalNames.WithSuffix(name, i, isFolder: true)).ConfigureAwait(false);
            }
            catch (SealDriveException e) when (e.Code == "NameConflict" && i < 1000)
            {
            }
        }
    }

    private async Task UploadNewFileAsync(string path, string parent, string name)
    {
        if (Settled(path) is not { } before)
        {
            return;
        }

        if (_uploaded.TryGetValue(path, out var done) && IsUnchanged(path, done))
        {
            MarkAgain(path, done, convert: true);
            return;
        }

        if (_known.TryGetValue(path, out var replaced) && replaced.Version.Length > 0)
        {
            try
            {
                // Still the vault file of this place? It may have moved with its folder, and another folder taken its name, or
                // been deleted on another device (while the app was not running, too).
                if (await _vault.StatAsync(replaced.Node).ConfigureAwait(false) is { State: "active" } stat && stat.Parent == parent)
                {
                    Log($"replaced placeholder {path}: new version of {replaced}");
                    await UploadVersionAsync(path, replaced, before, convert: true).ConfigureAwait(false);
                    return;
                }
            }
            catch (SealDriveException e) when (e.Code == "NotFound")
            {
                // The file is gone from the vault: upload it as a new one.
            }

            _known.TryRemove(path, out _);
            _uploaded.TryRemove(path, out _);
        }

        await ImportAsync(path, parent, name, before).ConfigureAwait(false);
    }

    /// <summary>
    /// Uploads a local file as a new one: a plain file, or with <paramref name="replaces"/>, one whose placeholder shows
    /// that vault file, which is gone.
    /// </summary>
    /// <returns>False if it was not uploaded yet because an application is writing to it.</returns>
    private async Task<bool> ImportAsync(string path, string parent, string name, (DateTime Modified, long Size) before, string? replaces = null)
    {
        using var source = OpenForUpload(path, before);
        if (source is null)
        {
            return false;
        }

        // A name taken in the vault (by another device) keeps both: the vault names this one "name (1)" and the next
        // reconcile renames the local file to match.
        var hash = await HashIfOpenAsync(path, source).ConfigureAwait(false);
        var saved = await _vault.ImportFileWithIdsAsync(path, parent, name, OnConflict.KeepBoth).ConfigureAwait(false)
            ?? throw new SealDriveException("Error", "The new file was not uploaded.");
        Uploaded(path, source, new UploadedContent(new PlaceholderIdentity(saved.Node, saved.Version), source.Stamp, replaces, source.Version, await SameHashAsync(path, source, hash).ConfigureAwait(false)), convert: replaces is null);
        return true;
    }

    /// <summary>Uploads the file at <paramref name="path"/> as a new version of <paramref name="id"/>'s node.</summary>
    private async Task UploadVersionAsync(string path, PlaceholderIdentity id, (DateTime Modified, long Size) before, bool convert, string? replaces = null)
    {
        using var source = OpenForUpload(path, before);
        if (source is null)
        {
            return;
        }

        var hash = await HashIfOpenAsync(path, source).ConfigureAwait(false);
        // The base version makes a concurrent edit on another device a version conflict, not a silent overwrite.
        var saved = await _vault.ImportVersionWithIdsAsync(path, id.Node, id.Version).ConfigureAwait(false);
        Uploaded(path, source, new UploadedContent(new PlaceholderIdentity(saved.Node, saved.Version), source.Stamp, replaces, source.Version, await SameHashAsync(path, source, hash).ConfigureAwait(false)), convert);
    }

    /// <summary>
    /// Opens a local file to upload it, keeping other programs from writing to it until it is marked uploaded: the vault
    /// gets one consistent content, and a change made meanwhile can't be marked as uploaded. Null if an application is
    /// writing to it (tried again at the next cycle), unless it has not changed for <see cref="BusyTime"/> or the vault is
    /// being locked: then it is read anyway, and marked uploaded only once nothing writes to it and it is still the same.
    /// </summary>
    private UploadSource? OpenForUpload(string path, (DateTime Modified, long Size) before)
    {
        if (CloudFilesApi.TryOpenDenyingWriters(path) is { } guard)
        {
            _busy.TryRemove(path, out _);
            try
            {
                // Before reading the version: this change is part of it.
                CloudFilesApi.ExcludeFromIndexing(guard);
                // What is uploaded is what it is now, which may have changed since it was seen settled.
                return new UploadSource(guard, Stamp(path), CloudFilesApi.ReadVersion(guard));
            }
            catch
            {
                guard.Dispose();
                throw;
            }
        }

        var version = CloudFilesApi.ReadVersion(path);
        var now = Environment.TickCount64;
        if (_busy.TryGetValue(path, out var last) && (last.Modified, last.Size) == before && last.Version == version)
        {
            if (now - last.SeenAt >= BusyTime.TotalMilliseconds)
            {
                Log($"{path}: open in an application, unchanged for {BusyTime}");
                return new UploadSource(null, before, version);
            }
        }
        else
        {
            _busy[path] = (before.Modified, before.Size, version, now);
        }

        if (_stop.IsCancellationRequested)
        {
            Log($"{path}: open in an application, uploaded as the vault is locked");
            return new UploadSource(null, before, version);
        }

        Log($"{path}: open in an application, waiting");
        _unsettled = true;
        _scans.LocalChanged();
        return null;
    }

    /// <summary>The hash of a file about to be uploaded while an application has it open for writing, otherwise null.</summary>
    private static Task<string?> HashIfOpenAsync(string path, UploadSource source) => source.Guard is null ? HashAsync(path) : Task.FromResult<string?>(null);

    /// <summary>
    /// <paramref name="before"/> if the file still has this hash after its upload: it is then the hash of what was uploaded.
    /// Otherwise null: the application wrote to it meanwhile, and what the vault got is not known.
    /// </summary>
    private static async Task<string?> SameHashAsync(string path, UploadSource source, string? before) =>
        before is not null && await HashIfOpenAsync(path, source).ConfigureAwait(false) == before ? before : null;

    /// <summary>The SHA-256 of a file's content, or null if it can't be read.</summary>
    private static async Task<string?> HashAsync(string path)
    {
        try
        {
            var file = OpenToHash(path);
            await using (file.ConfigureAwait(false))
            {
                return Convert.ToHexString(await SHA256.HashDataAsync(file).ConfigureAwait(false));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static FileStream OpenToHash(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    /// <summary>
    /// Makes the local file show what was uploaded from it: a plain file becomes a placeholder
    /// (<paramref name="convert"/>), a placeholder gets its new version. While an application has it open for writing, it
    /// is only remembered, and the next cycles try again (<see cref="MarkAgain"/>).
    /// </summary>
    private void Uploaded(string path, UploadSource source, UploadedContent uploaded, bool convert)
    {
        UploadSucceeded(path);
        _known[path] = uploaded.Identity;
        _uploaded[path] = uploaded;
        if (source.Guard is null)
        {
            _scans.LocalChanged();
            return;
        }

        // Renamed or deleted meanwhile (the guard allows it), and maybe another file given its name: not the one uploaded.
        if (CloudFilesApi.ReadVersion(path) is not { } current || source.Version is not { } read || !current.IsSameFile(read))
        {
            _uploaded.TryRemove(path, out _);
            _scans.LocalChanged();
            return;
        }

        Mark(path, uploaded, convert, source.Guard);
        _uploaded.TryRemove(path, out _);
    }

    /// <summary>Marks a file uploaded earlier, whose application had it open for writing.</summary>
    private void MarkAgain(string path, UploadedContent uploaded, bool convert)
    {
        Mark(path, uploaded, convert);
        _uploaded.TryRemove(path, out _);
    }

    /// <summary>Whether a file still has the content that was uploaded from it.</summary>
    private static bool IsUnchanged(string path, UploadedContent uploaded)
    {
        try
        {
            if (Stamp(path) != uploaded.Stamp)
            {
                return false;
            }

            // The date and size don't tell everything: an application may write without changing them (through a mapping
            // of the file, or setting the date back). The version changes with every write.
            if (uploaded.Version is not { } read)
            {
                return true;
            }

            if (CloudFilesApi.ReadVersion(path) is not { } current || !current.IsSameFile(read))
            {
                return false;
            }

            if (read.Usn == 0 || current.Usn == read.Usn)
            {
                return true;
            }

            // It also changes when an application that wrote to the file closes it: then only the content tells.
            if (uploaded.Hash is null)
            {
                return false;
            }

            using var file = OpenToHash(path);
            return Convert.ToHexString(SHA256.HashData(file)) == uploaded.Hash;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return false; // just deleted
        }
    }

    /// <summary>
    /// Marks a file uploaded, in sync only if it has not changed since it was read: otherwise it shows the new version, but
    /// not in sync, so the next cycle uploads the newer content. <paramref name="guard"/>: the handle it was read through,
    /// which kept others from writing to it; without it, this opens one, or throws <see cref="FileBusyException"/>.
    /// </summary>
    /// <returns>Whether it was marked in sync.</returns>
    private static bool Mark(string path, UploadedContent uploaded, bool convert, SafeFileHandle? guard = null)
    {
        using var own = guard is null ? CloudFilesApi.TryOpenDenyingWriters(path) ?? throw new FileBusyException(path) : null;
        var h = guard ?? own!;
        // Nothing can write to it while the handle is open: the check and the mark are one.
        var unchanged = guard is not null || IsUnchanged(path, uploaded);
        if (convert)
        {
            CloudFilesApi.Convert(h, uploaded.Identity, markInSync: unchanged, path);
        }
        else
        {
            CloudFilesApi.Update(h, uploaded.Identity, null, unchanged ? CF_UPDATE_FLAGS.CF_UPDATE_FLAG_MARK_IN_SYNC : CF_UPDATE_FLAGS.CF_UPDATE_FLAG_NONE, path);
        }

        return unchanged;
    }

    private async Task UploadEditAsync(string path, string parent, string name)
    {
        var info = CloudFilesApi.GetPlaceholderInfo(path);
        Log($"edit {path}: {info}");
        if (info?.Identity is not { } id || Settled(path) is not { } before)
        {
            return;
        }

        var shown = id.Node;
        string? replaces = null;
        if (_uploaded.TryGetValue(path, out var done) && done.IsFor(id))
        {
            if (IsUnchanged(path, done))
            {
                MarkAgain(path, done, convert: false);
                return;
            }

            id = done.Identity; // edited again: from the version uploaded last, which the placeholder doesn't show yet
            replaces = done.Replaces;
        }

        try
        {
            await UploadVersionAsync(path, id, before, convert: false, replaces).ConfigureAwait(false);
        }
        catch (SealDriveException e) when (e.Code == "NotFound")
        {
            // Deleted on another device while it was edited here: the edit is kept, as a new file.
            Log($"{path}: {id} is gone, uploading a new file");
            await ImportAsync(path, parent, name, before, replaces: shown).ConfigureAwait(false);
        }
    }

    /// <summary>The file's stamp, or null if it is still being written (tried again at the next cycle).</summary>
    private (DateTime Modified, long Size)? Settled(string path)
    {
        var stamp = Stamp(path);
        var age = DateTime.UtcNow - stamp.Modified;
        if (age >= SettleTime)
        {
            return stamp;
        }

        if (age < TimeSpan.Zero)
        {
            // Settled once it is still the same some time later.
            var now = Environment.TickCount64;
            if (_future.TryGetValue(path, out var last) && (last.Modified, last.Size) == stamp)
            {
                if (now - last.SeenAt >= SettleTime.TotalMilliseconds)
                {
                    return stamp;
                }
            }
            else
            {
                _future[path] = (stamp.Modified, stamp.Size, now);
            }
        }

        _unsettled = true;
        _scans.LocalChanged();
        return null;
    }

    // ------------------------------------------------------------------ vault -> local

    /// <summary>Brings <paramref name="directory"/> (the folder <paramref name="node"/>) and below up to date with the vault.</summary>
    /// <remarks>A problem with one item never stops the others: an item that can't be shown must not make the vault unusable.</remarks>
    private async Task ReconcileAsync(string directory, string node)
    {
        var remote = (await _vault.ListAsync(node).ConfigureAwait(false)).ToDictionary(n => n.Id, StringComparer.Ordinal);
        var names = LocalNames.Assign(remote.Values);
        var local = new List<(LocalEntry Entry, PlaceholderIdentity? Id)>();
        var unreadable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var present = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in CloudFilesApi.List(directory))
        {
            if (_aside.TryGetValue(Path.Combine(directory, entry.Name), out var aside))
            {
                // An application may be about to put the new file where this one was: nothing must take its place.
                unreadable.Add(entry.Name);
                if (aside.IsRecent || !Ignored(entry))
                {
                    present.Add(aside.Identity.Node);
                    _incomplete = true;
                }

                continue;
            }

            if (Ignored(entry))
            {
                unreadable.Add(entry.Name); // its name can't be used
                continue;
            }

            PlaceholderIdentity? id = null;
            if (entry.IsPlaceholder)
            {
                try
                {
                    id = CloudFilesApi.GetPlaceholderInfo(Path.Combine(directory, entry.Name))?.Identity;
                }
                catch (System.ComponentModel.Win32Exception e)
                {
                    Report($"read placeholder {LogId(Path.Combine(directory, entry.Name))}: {LogText.Describe(e, stack: false)}");
                    unreadable.Add(entry.Name);
                    continue;
                }
            }

            local.Add((entry, id));
        }

        var taken = new HashSet<string>(local.Select(l => l.Entry.Name).Concat(unreadable), StringComparer.OrdinalIgnoreCase);

        // Removed, moved away, renamed or changed in the vault.
        foreach (var (entry, id) in local)
        {
            if (id is null)
            {
                // A new local item, uploaded by the next cycle; or one already uploaded that an application keeps open, or
                // that replaced a vault file and becomes its new version.
                var path = Path.Combine(directory, entry.Name);
                if (_uploaded.TryGetValue(path, out var uploaded))
                {
                    present.Add(uploaded.Identity.Node);
                }
                else if (_known.TryGetValue(path, out var replaced))
                {
                    present.Add(replaced.Node);
                }

                continue;
            }

            try
            {
                await UpdateLocalAsync(directory, entry, id.Value, remote, names, taken, present).ConfigureAwait(false);
            }
            catch (Exception e) when (IsItemProblem(e))
            {
                _incomplete = true;
                Report($"update {id.Value.Node}: {LogText.Describe(e, stack: false)}");
            }
        }

        // New in the vault (or moved here).
        List<NewItem> items = [];
        foreach (var r in remote.Values)
        {
            if (present.Contains(r.Id))
            {
                continue;
            }

            var name = names[r.Id];
            if (IgnoredName(name, r.IsFolder))
            {
                Log($"not shown: {name} in {directory}");
                continue;
            }

            if (taken.Contains(name))
            {
                Report($"cannot show {r.Id}: a local item has the same name");
                continue;
            }

            try
            {
                items.Add(new NewItem(r.Id, LocalNames.Combine(directory, name), new NewPlaceholder(name, new PlaceholderIdentity(r.Id, r.Version ?? ""), Metadata(r), r.IsFolder)));
            }
            catch (Exception e) when (IsItemProblem(e))
            {
                CannotShow(r.Id, e);
            }
        }

        foreach (var batch in items.Chunk(PlaceholderBatch))
        {
            CreatePlaceholders(directory, batch);
        }

        foreach (var folder in items.Where(i => i.Placeholder.IsDirectory && i.Created))
        {
            try
            {
                await ReconcileAsync(folder.Path, folder.Node).ConfigureAwait(false);
            }
            catch (Exception e) when (IsItemProblem(e))
            {
                CannotShow(folder.Node, e);
            }
        }
    }

    /// <summary>A vault item to show in the folder.</summary>
    private sealed record NewItem(string Node, string Path, NewPlaceholder Placeholder)
    {
        public bool Created { get; set; }
    }

    private void CreatePlaceholders(string directory, NewItem[] batch)
    {
        // Known before they exist: as soon as one does, the user can rename it or save over it. What was known at the place
        // of one that can't be created is put back: an application may just have saved a new file there.
        var before = Array.ConvertAll(batch, i => _known.TryGetValue(i.Path, out var known) ? known : (PlaceholderIdentity?)null);
        foreach (var item in batch)
        {
            _known[item.Path] = item.Placeholder.Identity;
        }

        var results = CloudFilesApi.CreatePlaceholders(directory, Array.ConvertAll(batch, i => i.Placeholder));
        for (var i = 0; i < batch.Length; i++)
        {
            if (results[i].Succeeded)
            {
                batch[i].Created = true;
                continue;
            }

            if (before[i] is { } known)
            {
                _known.TryUpdate(batch[i].Path, known, batch[i].Placeholder.Identity);
            }
            else
            {
                _known.TryRemove(KeyValuePair.Create(batch[i].Path, batch[i].Placeholder.Identity));
            }

            _incomplete = true;
            Report($"cannot show {batch[i].Node}: 0x{results[i].Value:X8}");
        }
    }

    private void CannotShow(string node, Exception e)
    {
        _incomplete = true;
        Report($"cannot show {node}: {LogText.Describe(e, stack: false)}");
    }

    /// <summary>Brings one local item that shows a vault item up to date with it: removed, renamed, new content.</summary>
    private async Task UpdateLocalAsync(string directory, LocalEntry entry, PlaceholderIdentity id, Dictionary<string, NodeInfo> remote, Dictionary<string, string> names, HashSet<string> taken, HashSet<string> present)
    {
        var path = Path.Combine(directory, entry.Name);
        if (_uploaded.TryGetValue(path, out var pending) && pending.Replaces == id.Node)
        {
            present.Add(pending.Identity.Node); // uploaded as a new file: marked so at the next cycle
            return;
        }

        if (!remote.TryGetValue(id.Node, out var r))
        {
            if (RemoveLocal(path, entry))
            {
                taken.Remove(entry.Name);
            }

            return;
        }

        _known[path] = pending.Identity.Node == id.Node ? pending.Identity : id;
        present.Add(r.Id);
        var name = names[r.Id];
        if (!string.Equals(entry.Name, name, StringComparison.Ordinal))
        {
            var differsOnlyInCase = string.Equals(entry.Name, name, StringComparison.OrdinalIgnoreCase);
            if (differsOnlyInCase || !taken.Contains(name))
            {
                var target = LocalNames.Combine(directory, name);
                using (Own(path))
                {
                    if (entry.IsDirectory)
                    {
                        Directory.Move(path, target);
                    }
                    else
                    {
                        KeepInSync(path, target, () => File.Move(path, target));
                    }
                }

                taken.Remove(entry.Name);
                taken.Add(name);
                MoveKnown(path, target);
                path = target;
            }
            else
            {
                Report($"cannot rename {r.Id}: its new name is taken locally");
            }
        }

        if (entry.IsDirectory)
        {
            await ReconcileAsync(path, r.Id).ConfigureAwait(false);
        }
        else if (r.Version is { } v && (entry.InSync || entry.IsDehydrated))
        {
            // Without content on this PC, there is nothing to upload, whatever the "in sync" mark says: Windows clears it
            // when a file is renamed or one of its attributes changes.
            if (v != id.Version)
            {
                if (UpdateFile(path, r))
                {
                    _known[path] = new PlaceholderIdentity(r.Id, v);
                }
            }
            else if (!entry.InSync)
            {
                using var writable = MakeWritable(path);
                using var h = CloudFilesApi.TryOpenExclusive(path);
                if (h is null || !CloudFilesApi.SetInSyncIfDehydrated(h, path))
                {
                    _incomplete = true; // nothing tells when the application closes it
                }
            }
        }
    }

    /// <summary>
    /// Makes a change that clears the "in sync" mark of the file at <paramref name="path"/> without touching its content
    /// (it is at <paramref name="after"/> then), and puts the mark back, unless a program changed the file meanwhile: marked
    /// in sync, that change would never be uploaded. When in doubt, it is left out, and the file is only uploaded again.
    /// </summary>
    private static void KeepInSync(string path, string after, Action change)
    {
        // In this order: a write clears the mark, so one made before the mark is read shows there, and one made after
        // changes the stamp.
        var stamp = Stamp(path);
        var inSync = CloudFilesApi.GetPlaceholderInfo(path) is { InSync: true };
        change();
        if (!inSync)
        {
            return;
        }

        try
        {
            if (CloudFilesApi.IsDehydrated(File.GetAttributes(after)))
            {
                // It has nothing to upload, and is not opened for reading: it could download it.
                using var file = CloudFilesApi.OpenToMark(after);
                CloudFilesApi.SetInSyncWithoutContent(file, () => Stamp(after) == stamp, after);
                return;
            }

            // The date of a file is only certain once no program has it open for writing: this handle proves it, or is null.
            // Nothing can write to it while the handle is open: the check and the mark are one.
            using var h = CloudFilesApi.TryOpenDenyingWriters(after);
            if (h is not null && Stamp(after) == stamp)
            {
                CloudFilesApi.SetInSync(h, after);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            // The change was made, and the caller must take it into account: only the mark is missing.
        }
    }

    /// <summary>
    /// Lets the provider change a read-only file, until disposed: Windows refuses to update such a file or to remove its
    /// local copy. Null if the file is not read-only.
    /// </summary>
    private static Writable? MakeWritable(string path)
    {
        var attributes = File.GetAttributes(path);
        if (!attributes.HasFlag(FileAttributes.ReadOnly))
        {
            return null;
        }

        KeepInSync(path, path, () => File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly));
        return new Writable(path);
    }

    private sealed class Writable(string path) : IDisposable
    {
        public void Dispose()
        {
            if (File.Exists(path)) // not deleted meanwhile
            {
                KeepInSync(path, path, () => File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly));
            }
        }
    }

    private static bool IsItemProblem(Exception e) =>
        e is not SealDriveException { Code: "Locked" };

    /// <summary>Where a vault item is shown on this PC (it may not be there yet: the next cycle creates it).</summary>
    public async Task<string> LocalPathAsync(string node)
    {
        var parts = new Stack<string>();
        while (node.Length > 0 && node != RootNode)
        {
            var parent = (await _vault.StatAsync(node).ConfigureAwait(false)).Parent;
            var names = LocalNames.Assign(await _vault.ListAsync(parent).ConfigureAwait(false));
            parts.Push(names.TryGetValue(node, out var name) ? name : throw new SealDriveException("NotFound", "not found"));
            node = parent;
        }

        return parts.Aggregate(_root, LocalNames.Combine);
    }

    private bool UpdateFile(string path, NodeInfo r)
    {
        using var writable = MakeWritable(path);
        // Exclusive: an application that has the file open keeps its copy until it closes it (next cycle).
        using var h = CloudFilesApi.TryOpenExclusive(path);
        if (h is null || !CloudFilesApi.TryUpdate(
            h,
            new PlaceholderIdentity(r.Id, r.Version ?? ""),
            Metadata(r),
            CF_UPDATE_FLAGS.CF_UPDATE_FLAG_DEHYDRATE | CF_UPDATE_FLAGS.CF_UPDATE_FLAG_MARK_IN_SYNC | (CloudFilesApi.IsDehydrated(File.GetAttributes(path)) ? 0 : CF_UPDATE_FLAGS.CF_UPDATE_FLAG_VERIFY_IN_SYNC),
            path))
        {
            _scans.LocalChanged();
            return false;
        }

        return true;
    }

    /// <summary>
    /// Removes a local item whose node left this folder, except what holds local changes not uploaded yet: they stay, with
    /// the folders that contain them, and the next cycle uploads them.
    /// </summary>
    /// <returns>Whether it is gone.</returns>
    private bool RemoveLocal(string path, LocalEntry entry)
    {
        if (entry.IsDirectory ? HasLocalChanges(path) : !entry.InSync && !entry.IsDehydrated)
        {
            _scans.LocalChanged(); // they are uploaded by the next cycle
            Report($"kept {LogId(path)}: removed in the vault, but it has local changes");
            return false;
        }

        // What was checked above may have changed since: each item is checked again as it is deleted.
        List<string> kept = [];
        var removed = entry.IsDirectory ? RemoveTree(path, kept) : RemoveFile(path, entry, kept);
        foreach (var k in kept)
        {
            if (!IgnoredName(Path.GetFileName(k), isDirectory: false))
            {
                _scans.LocalChanged();
            }

            Report($"kept {LogId(k)}: removed in the vault, but it has local changes");
        }

        return removed;
    }

    /// <summary>
    /// Deletes what is below <paramref name="directory"/> (bottom-up) and the folder, except what is not in the vault, which
    /// is added to <paramref name="kept"/>. A file open in an application is left for the next cycle.
    /// </summary>
    /// <returns>Whether the folder is gone.</returns>
    private bool RemoveTree(string directory, List<string> kept)
    {
        foreach (var e in CloudFilesApi.List(directory))
        {
            var path = Path.Combine(directory, e.Name);
            if (!e.IsDirectory)
            {
                RemoveFile(path, e, kept);
            }
            else if (e.IsLink)
            {
                using (Own(path))
                {
                    Directory.Delete(path); // only the link
                }
            }
            else if (e.IsPlaceholder)
            {
                RemoveTree(path, kept);
            }
            else
            {
                kept.Add(path); // created here
            }
        }

        if (Directory.EnumerateFileSystemEntries(directory).Any())
        {
            return false;
        }

        var folder = new DirectoryInfo(directory);
        var attributes = folder.Attributes;
        using (Own(directory))
        {
            try
            {
                if (attributes.HasFlag(FileAttributes.ReadOnly))
                {
                    folder.Attributes = attributes & ~FileAttributes.ReadOnly;
                }

                // Not recursive: fails if something was created in it meanwhile.
                folder.Delete();
            }
            catch (IOException) when (Directory.Exists(directory))
            {
                folder.Attributes = attributes;
                _incomplete = true; // open in an application: nothing tells when it closes it
                return false;
            }
        }

        ForgetKnown(directory);
        return true;
    }

    /// <summary>
    /// Deletes a local file whose vault file is gone, only if its content is in the vault, checked as it is deleted:
    /// otherwise it is added to <paramref name="kept"/>.
    /// </summary>
    /// <returns>Whether it is gone.</returns>
    private bool RemoveFile(string path, LocalEntry entry, List<string> kept)
    {
        if (!entry.IsPlaceholder)
        {
            // Files Windows and Office leave next to others; "~name.tmp" may be a save in progress.
            if (Ignored(entry) && !entry.Name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    Delete(path, entry);
                    return true;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    Log($"cannot delete {path}: {e.Message}");
                    _incomplete = true;
                    return false;
                }
            }

            kept.Add(path);
            return false;
        }

        CloudFilesApi.DeleteResult result;
        using (Own(path))
        {
            using var writable = entry.Attributes.HasFlag(FileAttributes.ReadOnly) ? MakeWritable(path) : null;
            result = CloudFilesApi.DeleteIfInSync(path);
        }

        switch (result)
        {
            case CloudFilesApi.DeleteResult.Deleted or CloudFilesApi.DeleteResult.Gone:
                ForgetKnown(path);
                return true;
            case CloudFilesApi.DeleteResult.InUse:
                Log($"{path}: removed in the vault, open in an application");
                _incomplete = true;
                _scans.LocalChanged();
                return false;
            default:
                kept.Add(path);
                return false;
        }
    }

    /// <summary>Deletes a file, even a read-only one.</summary>
    private static void Delete(string path, LocalEntry entry)
    {
        if (entry.Attributes.HasFlag(FileAttributes.ReadOnly))
        {
            File.SetAttributes(path, File.GetAttributes(path) & ~FileAttributes.ReadOnly);
        }

        File.Delete(path);
    }

    /// <summary>Deletes a folder and all it contains, read-only files too: <see cref="Directory.Delete(string, bool)"/> stops at them.</summary>
    internal static void DeleteFolder(string directory)
    {
        foreach (var e in CloudFilesApi.List(directory))
        {
            var path = Path.Combine(directory, e.Name);
            if (!e.IsDirectory)
            {
                Delete(path, e);
            }
            else if (e.IsLink)
            {
                Directory.Delete(path); // only the link
            }
            else
            {
                DeleteFolder(path);
            }
        }

        var folder = new DirectoryInfo(directory);
        folder.Attributes &= ~FileAttributes.ReadOnly;
        folder.Delete();
    }

    /// <summary>A local item and everything below it was moved.</summary>
    private void MoveKnown(string path, string target)
    {
        Move(_known);
        Move(_uploaded);
        Move(_aside);
        foreach (var (p, aside) in _aside)
        {
            if (aside.Original.StartsWith(path + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                _aside.TryUpdate(p, aside with { Original = target + aside.Original[path.Length..] }, aside);
            }
        }

        void Move<T>(ConcurrentDictionary<string, T> paths)
        {
            foreach (var (p, value) in Below(paths, path))
            {
                if (paths.TryRemove(p, out _))
                {
                    paths[target + p[path.Length..]] = value;
                }
            }
        }
    }

    /// <summary>
    /// A local item and everything below it is gone. What is saved at these paths from now on is new: with their entries
    /// kept, it would replace the content of the vault files that used to be there.
    /// </summary>
    private void ForgetKnown(string path)
    {
        foreach (var (p, _) in Below(_known, path))
        {
            _known.TryRemove(p, out _);
        }

        foreach (var (p, _) in Below(_uploaded, path))
        {
            _uploaded.TryRemove(p, out _);
        }
    }

    private static List<KeyValuePair<string, T>> Below<T>(ConcurrentDictionary<string, T> paths, string path) =>
        [.. paths.Where(e => e.Key.StartsWith(path, StringComparison.OrdinalIgnoreCase) && (e.Key.Length == path.Length || e.Key[path.Length] == Path.DirectorySeparatorChar))];

    private static bool HasLocalChanges(string directory)
    {
        foreach (var e in CloudFilesApi.List(directory))
        {
            if (Ignored(e))
            {
                continue;
            }

            if (!e.IsPlaceholder
                || (e.IsDirectory ? HasLocalChanges(Path.Combine(directory, e.Name)) : !e.InSync && !e.IsDehydrated))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// The files in a vault's folder whose content is not in the vault: new, or changed since. Works whether the folder is
    /// connected or not: the listing doesn't show the state of the placeholders then, so each file is asked.
    /// </summary>
    internal static List<string> UnsavedFiles(string directory)
    {
        List<string> result = [];
        foreach (var e in CloudFilesApi.List(directory))
        {
            if (Ignored(e))
            {
                continue;
            }

            var path = Path.Combine(directory, e.Name);
            if (e.IsDirectory)
            {
                if (!e.IsLink)
                {
                    result.AddRange(UnsavedFiles(path));
                }
            }
            else if (CloudFilesApi.GetPlaceholderInfo(path) is not { InSync: true })
            {
                result.Add(path);
            }
        }

        return result;
    }

    /// <summary>
    /// Removes the decrypted copies below <paramref name="directory"/>, and adds what could not be removed to
    /// <paramref name="kept"/>. A problem with one item doesn't keep the others.
    /// </summary>
    private static void Dehydrate(string directory, Action<string> report, Action<string>? log, List<KeptFile> kept)
    {
        List<LocalEntry> entries;
        try
        {
            entries = CloudFilesApi.List(directory);
        }
        catch (Exception ex)
        {
            report($"remove local copies in {PlaceholderId(directory)}: {LogText.Describe(ex)}");
            kept.Add(new KeptFile(directory, InVault: false));
            return;
        }

        foreach (var e in entries)
        {
            var path = Path.Combine(directory, e.Name);
            log?.Invoke($"dehydrate scan {path}: {e}");
            if (e.IsLink)
            {
                continue; // what it leads to is not the vault's
            }

            if (e.IsDirectory)
            {
                Dehydrate(path, report, log, kept);
            }
            else
            {
                DehydrateFile(path, e, report, log, kept);
            }
        }
    }

    private static void DehydrateFile(string path, LocalEntry e, Action<string> report, Action<string>? log, List<KeptFile> kept)
    {
        if (!e.IsPlaceholder)
        {
            // Shell metadata and the lock files of Office have no content of the vault. Its temporary files do.
            if (e.Size > 0 && (!Ignored(e) || IsTemporary(e.Name)) && !e.Name.StartsWith("~$", StringComparison.Ordinal))
            {
                report("kept a file that is not in the vault");
                kept.Add(new KeptFile(path, InVault: false));
            }

            return;
        }

        if (!e.InSync && !e.IsDehydrated)
        {
            report($"kept the local copy of {PlaceholderId(path)}: its changes are not in the vault");
            kept.Add(new KeptFile(path, InVault: false));
            return;
        }

        if (e.Size == 0)
        {
            return;
        }

        try
        {
            // A file marked as not downloaded can have a part of its content here: that of an interrupted download.
            if (e.IsDehydrated && CloudFilesApi.LocalContentSize(path) == 0)
            {
                return;
            }

            log?.Invoke($"dehydrate {path}");
            using var writable = MakeWritable(path);
            var removed = TryDehydrate(path);
            if (removed is null)
            {
                report($"kept the local copy of {PlaceholderId(path)}: it is open in an application");
                kept.Add(new KeptFile(path, InVault: true));
            }
            else if (removed is false)
            {
                report($"kept the local copy of {PlaceholderId(path)}: it was just changed");
                kept.Add(new KeptFile(path, InVault: false));
            }
        }
        catch (Exception ex)
        {
            report($"remove local copy of {PlaceholderId(path)}: {LogText.Describe(ex)}");
            kept.Add(new KeptFile(path, InVault: true));
        }
    }

    /// <summary>
    /// Removes the content of a file from the disk. A program that opens it at that moment (often an antivirus or the search
    /// indexer, for an instant) gets it first, so it is tried again for a short time.
    /// </summary>
    /// <returns>False if the file holds changes that were not uploaded, null if it is open in a program.</returns>
    private static bool? TryDehydrate(string path)
    {
        const int Attempts = 10;
        for (var attempt = 1; ; attempt++)
        {
            using (var h = CloudFilesApi.TryOpenExclusive(path))
            {
                // Open before the first attempt: an application has it, and can keep it for hours.
                if (h is null && attempt == 1)
                {
                    return null;
                }

                if (h is not null && CloudFilesApi.Dehydrate(h, path) is { } removed)
                {
                    return removed;
                }
            }

            if (attempt == Attempts)
            {
                return null;
            }

            Thread.Sleep(50);
        }
    }

    // ------------------------------------------------------------------ callbacks

    private static unsafe CF_CALLBACK_REGISTRATION[] CreateCallbackTable()
    {
        var table = GC.AllocateArray<CF_CALLBACK_REGISTRATION>(5, pinned: true);
        table[0] = new() { Type = CF_CALLBACK_TYPE.CF_CALLBACK_TYPE_FETCH_DATA, Callback = &OnFetchData };
        table[1] = new() { Type = CF_CALLBACK_TYPE.CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, Callback = &OnCancelFetchData };
        table[2] = new() { Type = CF_CALLBACK_TYPE.CF_CALLBACK_TYPE_NOTIFY_DELETE, Callback = &OnNotifyDelete };
        table[3] = new() { Type = CF_CALLBACK_TYPE.CF_CALLBACK_TYPE_NOTIFY_RENAME, Callback = &OnNotifyRename };
        table[4] = new() { Type = CF_CALLBACK_TYPE.CF_CALLBACK_TYPE_NONE, Callback = null };
        return table;
    }

    private readonly record struct Request(CF_CONNECTION_KEY Connection, long TransferKey, long RequestKey, PlaceholderIdentity? Identity, string Path, long FileSize);

    private static unsafe (VaultSyncProvider? Provider, Request Request) Read(CF_CALLBACK_INFO* info)
    {
        var provider = GCHandle.FromIntPtr((nint)info->CallbackContext).Target as VaultSyncProvider;
        var identity = info->FileIdentity is null
            ? null
            : PlaceholderIdentity.Parse(new ReadOnlySpan<byte>(info->FileIdentity, (int)info->FileIdentityLength));
        var path = info->NormalizedPath.ToString() ?? "";
        return (provider, new Request(info->ConnectionKey, info->TransferKey, info->RequestKey, identity, path, info->FileSize));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnFetchData(CF_CALLBACK_INFO* info, CF_CALLBACK_PARAMETERS* parameters)
    {
        var (provider, request) = Read(info);
        if (provider is null)
        {
            CloudFilesApi.TransferData(request.Connection, request.TransferKey, request.RequestKey, CloudFilesApi.StatusProviderNotRunning, null, parameters->FetchData.RequiredFileOffset, parameters->FetchData.RequiredLength);
            return;
        }

        var offset = parameters->FetchData.RequiredFileOffset;
        var length = parameters->FetchData.RequiredLength;
        provider.StartFetch(request, offset, length);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnCancelFetchData(CF_CALLBACK_INFO* info, CF_CALLBACK_PARAMETERS* parameters)
    {
        var (provider, request) = Read(info);
        if (provider is not null && provider._fetches.TryGetValue(request.TransferKey, out var cts))
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnNotifyDelete(CF_CALLBACK_INFO* info, CF_CALLBACK_PARAMETERS* parameters)
    {
        var (provider, request) = Read(info);
        provider?.Log($"NOTIFY_DELETE {request.Path} identity={request.Identity} own={provider.IsOwn(request.Path)}");
        if (provider is null || provider.IsOwn(request.Path))
        {
            CloudFilesApi.AckDelete(request.Connection, request.TransferKey, request.RequestKey, CloudFilesApi.StatusSuccess);
            return;
        }

        _ = Task.Run(() => provider.DeleteAsync(request));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnNotifyRename(CF_CALLBACK_INFO* info, CF_CALLBACK_PARAMETERS* parameters)
    {
        var (provider, request) = Read(info);
        provider?.Log($"NOTIFY_RENAME {request.Path} -> {parameters->Rename.TargetPath} identity={request.Identity} own={provider.IsOwn(request.Path)} flags={parameters->Rename.Flags}");
        if (provider is null || provider.IsOwn(request.Path))
        {
            CloudFilesApi.AckRename(request.Connection, request.TransferKey, request.RequestKey, CloudFilesApi.StatusSuccess);
            return;
        }

        var target = parameters->Rename.TargetPath.ToString() ?? "";
        var inScope = parameters->Rename.Flags.HasFlag(CF_CALLBACK_RENAME_FLAGS.CF_CALLBACK_RENAME_FLAG_TARGET_IN_SCOPE);
        var isDirectory = parameters->Rename.Flags.HasFlag(CF_CALLBACK_RENAME_FLAGS.CF_CALLBACK_RENAME_FLAG_IS_DIRECTORY);
        _ = Task.Run(() => provider.RenameAsync(request, target, inScope, isDirectory));
    }

    private void StartFetch(Request request, long offset, long length)
    {
        var download = new Task<Task>(() => FetchAsync(request, offset, length));
        var end = download.Unwrap();
        _downloads[end] = true;
        end.ContinueWith(t => _downloads.TryRemove(t, out _), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        download.Start(TaskScheduler.Default);
    }

    private async Task FetchAsync(Request request, long offset, long length)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        _fetches[request.TransferKey] = cts;
        long position = 0;
        try
        {
            if (request.Identity is not { } id)
            {
                throw new InvalidDataException("not a SealDrive placeholder");
            }

            // Spec 16 §5.3: each part goes to the platform as soon as it is decrypted (and so verified). It never touches
            // the disk elsewhere, and Windows, which gives up after 60 seconds without news, sees the download advance.
            using var reader = await _vault.OpenReadAsync(id.Node, id.Version.Length == 0 ? null : id.Version, cts.Token).ConfigureAwait(false);
            if (reader.Length != request.FileSize)
            {
                throw new InvalidDataException($"size {reader.Length} differs from the placeholder's {request.FileSize}");
            }

            // Parts must be multiples of 4 KB, except the last one.
            var buffer = GC.AllocateUninitializedArray<byte>(TransferChunk, pinned: true);
            while (position < reader.Length)
            {
                cts.Token.ThrowIfCancellationRequested();
                var read = await reader.ReadAsync(position, buffer, cts.Token).ConfigureAwait(false);
                if (read != Math.Min(buffer.Length, reader.Length - position))
                {
                    throw new InvalidDataException($"unexpected end of the file at {position + read}");
                }

                Transfer(request, buffer, position, read);
                position += read;
                PartTransferred?.Invoke(position);
            }
        }
        catch (Exception e)
        {
            Report($"download {request.Identity?.Node}: {LogText.Describe(e)}");
            var status = e is SealDriveException { Code: "Locked" } ? CloudFilesApi.StatusProviderNotRunning : CloudFilesApi.StatusUnsuccessful;
            Fail(request, status, offset, length);
        }
        finally
        {
            _fetches.TryRemove(request.TransferKey, out _);
        }
    }

    private static unsafe void Transfer(Request request, byte[] buffer, long offset, int length)
    {
        fixed (byte* p = buffer)
        {
            CloudFilesApi.Check(
                CloudFilesApi.TransferData(request.Connection, request.TransferKey, request.RequestKey, CloudFilesApi.StatusSuccess, p, offset, length),
                $"transfer {request.Path}");
        }
    }

    private static unsafe void Fail(Request request, NTSTATUS status, long offset, long length) =>
        CloudFilesApi.TransferData(request.Connection, request.TransferKey, request.RequestKey, status, null, offset, length);

    private async Task DeleteAsync(Request request)
    {
        var status = CloudFilesApi.StatusSuccess;
        try
        {
            // Deleting in File Explorer moves the item to the vault's recycle bin (spec 16 §5.3).
            if (request.Identity is { } id && id.Node != RootNode)
            {
                var path = FullPath(request.Path);
                if (await IsReplacedAsync(path, id).ConfigureAwait(false))
                {
                    Log($"{path}: replaced, nothing to delete in the vault");
                }
                else
                {
                    await _vault.TrashAsync([id.Node]).ConfigureAwait(false);
                    ForgetKnown(path);
                    if (_aside.TryGetValue(path, out var aside))
                    {
                        ForgetKnown(aside.Original);
                    }
                }

                _aside.TryRemove(path, out _);
            }
        }
        catch (SealDriveException e) when (e.Code == "NotFound")
        {
            // Already gone from the vault.
        }
        catch (Exception e)
        {
            Report($"delete {request.Identity?.Node}: {LogText.Describe(e)}");
            status = CloudFilesApi.StatusUnsuccessful;
        }

        CloudFilesApi.AckDelete(request.Connection, request.TransferKey, request.RequestKey, status);
    }

    /// <summary>
    /// Whether a file being deleted is the old one of an application that saved by renaming it away: the vault file is
    /// shown at another place, where the new one is.
    /// </summary>
    private async Task<bool> IsReplacedAsync(string path, PlaceholderIdentity id)
    {
        string shown;
        if (_aside.TryGetValue(path, out var aside))
        {
            shown = aside.Original;
        }
        else if (IsTemporary(Path.GetFileName(path)))
        {
            shown = await LocalPathAsync(id.Node).ConfigureAwait(false); // left by an earlier session
        }
        else
        {
            return false;
        }

        return !string.Equals(shown, path, StringComparison.OrdinalIgnoreCase) && File.Exists(shown);
    }

    /// <summary>A name that applications give to the old file while they save the new one.</summary>
    private static bool IsTemporary(string name) => IgnoredName(name, isDirectory: false) || name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);

    private async Task RenameAsync(Request request, string target, bool targetInScope, bool isDirectory)
    {
        var status = CloudFilesApi.StatusSuccess;
        var path = FullPath(request.Path);
        var wasAside = _aside.TryRemove(path, out var aside);
        try
        {
            if (request.Identity is { } id)
            {
                var full = FullPath(target);
                if (wasAside && string.Equals(aside.Original, full, StringComparison.OrdinalIgnoreCase))
                {
                    // Put back: the application gave up.
                    Log($"{path}: back to {full}");
                }
                else if (wasAside && File.Exists(aside.Original))
                {
                    // The vault file is the new one; the old one is a backup, wherever it goes.
                    if (targetInScope)
                    {
                        _aside[full] = aside with { Since = Environment.TickCount64 };
                    }
                }
                else if (!targetInScope)
                {
                    // Moved out of the vault's folder (including to the Windows recycle bin): removed from the vault.
                    await _vault.TrashAsync([id.Node]).ConfigureAwait(false);
                    ForgetKnown(wasAside ? aside.Original : path);
                }
                else if (!isDirectory && IsTemporary(Path.GetFileName(target)) && (wasAside || !IsTemporary(Path.GetFileName(path)))
                    && string.Equals(Path.GetDirectoryName(path), Path.GetDirectoryName(full), StringComparison.OrdinalIgnoreCase))
                {
                    // An application is saving: the vault changes only if this name stays (ResolveAsidesAsync).
                    var original = wasAside ? aside.Original : path;
                    Log($"{original}: renamed away, to {full}");
                    _known.TryAdd(original, id);
                    _aside[full] = new Aside(original, id, Environment.TickCount64);
                }
                else
                {
                    var source = wasAside ? aside.Original : path;
                    // Only moved: the vault name stays. The local one can differ from it (LocalNames).
                    var name = Path.GetFileName(target);
                    var newName = name == Path.GetFileName(source) ? null : name;
                    var parentPath = Path.GetDirectoryName(target) ?? "";
                    var parent = ParentNode(parentPath);
                    await _vault.MoveAsync(id.Node, parent, newName).ConfigureAwait(false);
                    MoveKnown(source, full);
                    _known.TryAdd(full, id);
                }
            }
        }
        catch (Exception e)
        {
            if (wasAside)
            {
                _aside[path] = aside;
            }

            Report($"rename {request.Identity?.Node}: {LogText.Describe(e)}");
            status = CloudFilesApi.StatusUnsuccessful;
        }

        CloudFilesApi.AckRename(request.Connection, request.TransferKey, request.RequestKey, status);
    }

    /// <summary>The vault folder of a local folder given by its normalized path (no drive letter).</summary>
    private string ParentNode(string normalizedDirectory)
    {
        if (string.Equals(Path.TrimEndingDirectorySeparator(normalizedDirectory), _rootNormalized, StringComparison.OrdinalIgnoreCase))
        {
            return RootNode;
        }

        var full = FullPath(normalizedDirectory);
        return CloudFilesApi.GetPlaceholderInfo(full)?.Identity?.Node
            ?? throw new InvalidOperationException($"{full} is not a folder of the vault yet");
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>Marks a change the provider itself makes, so the callbacks it triggers are not sent back to the vault.</summary>
    private OwnOperation Own(string fullPath)
    {
        var key = Normalize(fullPath);
        _ownOperations.AddOrUpdate(key, 1, (_, n) => n + 1);
        return new OwnOperation(this, key);
    }

    private bool IsOwn(string normalizedPath) => _ownOperations.ContainsKey(Path.TrimEndingDirectorySeparator(normalizedPath));

    private readonly struct OwnOperation(VaultSyncProvider provider, string key) : IDisposable
    {
        public void Dispose()
        {
            while (true)
            {
                if (!provider._ownOperations.TryGetValue(key, out var n))
                {
                    return;
                }

                if (n <= 1 ? provider._ownOperations.TryRemove(new KeyValuePair<string, int>(key, n)) : provider._ownOperations.TryUpdate(key, n - 1, n))
                {
                    return;
                }
            }
        }
    }

    /// <summary>The path without its drive, as the Cloud Files callbacks give it (<c>\Users\me\Vault\a.txt</c>).</summary>
    private static string Normalize(string fullPath)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(fullPath));
        var root = Path.GetPathRoot(full) ?? "";
        return full[(root.TrimEnd('\\').Length)..];
    }

    /// <summary>The path with its drive, from a <see cref="Normalize"/>d one.</summary>
    private string FullPath(string normalizedPath) => Path.GetPathRoot(_root)!.TrimEnd('\\') + normalizedPath;

    private static (DateTime Modified, long Size) Stamp(string path)
    {
        var info = new FileInfo(path);
        return (info.LastWriteTimeUtc, info.Length);
    }

    /// <summary>What is never uploaded: shell metadata, the lock and temporary files of Office, and links to other folders.</summary>
    private static bool Ignored(LocalEntry e) => IgnoredName(e.Name, e.IsDirectory) || (e.IsDirectory && e.IsLink);

    private static bool IgnoredName(string name, bool isDirectory) =>
        name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Thumbs.db", StringComparison.OrdinalIgnoreCase)
        || (!isDirectory && name.StartsWith("~$", StringComparison.Ordinal))
        || (!isDirectory && name.StartsWith('~') && name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));

    private static global::Windows.Win32.Storage.CloudFilters.CF_FS_METADATA Metadata(NodeInfo r) =>
        CloudFilesApi.Metadata(
            r.Kind == "folder",
            (long)r.Size,
            DateTimeOffset.FromUnixTimeMilliseconds((long)r.CreatedMs),
            r.Mtime is { } m ? DateTimeOffset.FromUnixTimeMilliseconds(m) : DateTimeOffset.FromUnixTimeMilliseconds((long)r.ModifiedMs));

    /// <summary>Earlier versions decrypted files there before handing them to Windows: a crash could leave some behind.</summary>
    private void EmptyScratch()
    {
        try
        {
            if (Directory.Exists(_scratch))
            {
                Directory.Delete(_scratch, recursive: true);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Report($"empty the scratch folder: {LogText.Describe(e)}");
        }
    }

    /// <summary>Tells the log about a problem. No names nor paths: see <see cref="LogId"/> and <see cref="LogText"/>.</summary>
    private void Report(string message)
    {
        try
        {
            Diagnostic?.Invoke(message);
        }
        catch (Exception)
        {
            // A log that can't be written must not stop the sync, nor leave a request of Windows without an answer.
        }
    }

    /// <summary>What the log calls a local item: the ID of the vault item it shows.</summary>
    private string LogId(string path) => _known.TryGetValue(path, out var id) ? id.Node : PlaceholderId(path);

    /// <inheritdoc cref="LogId"/>
    private static string PlaceholderId(string path)
    {
        try
        {
            return CloudFilesApi.GetPlaceholderInfo(path)?.Identity?.Node ?? "an item that is not in the vault";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return "an item that can't be read";
        }
    }

    private string? _savedKnown;

    /// <summary>Reads what <see cref="SaveKnown"/> wrote: one "node TAB version TAB path relative to the folder" per line.</summary>
    private void LoadKnown()
    {
        if (KnownItemsFile is null || !File.Exists(KnownItemsFile))
        {
            return;
        }

        try
        {
            foreach (var line in File.ReadLines(KnownItemsFile))
            {
                var parts = line.Split('\t');
                if (parts is [var node, var version, var relative] && node.Length > 0 && version.Length > 0 && !Path.IsPathRooted(relative))
                {
                    var path = Path.GetFullPath(Path.Combine(_root, relative));
                    if (path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) && File.Exists(path))
                    {
                        _known.TryAdd(path, new PlaceholderIdentity(node, version));
                    }
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Report($"read the known items: {LogText.Describe(e)}");
        }
    }

    /// <summary>
    /// Keeps <see cref="_known"/> for the next start. Only files: what replaced one is uploaded as its new version, from the
    /// version it showed (a version conflict if another device changed it meanwhile).
    /// </summary>
    private void SaveKnown()
    {
        if (KnownItemsFile is null)
        {
            return;
        }

        var text = string.Concat(_known
            .Where(k => k.Value.Version.Length > 0 && k.Key.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            .Select(k => $"{k.Value.Node}\t{k.Value.Version}\t{Path.GetRelativePath(_root, k.Key)}\n")
            .Order(StringComparer.Ordinal));
        if (text == _savedKnown)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(KnownItemsFile)!);
            var tmp = KnownItemsFile + ".tmp";
            File.WriteAllText(tmp, text);
            File.Move(tmp, KnownItemsFile, overwrite: true);
            _savedKnown = text;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Report($"write the known items: {LogText.Describe(e)}");
        }
    }

    /// <summary>Counts a failed upload, and tells the user when they keep failing (throttled per file).</summary>
    private void UploadFailed(string path, Exception e)
    {
        var failure = _failures.AddOrUpdate(path, _ => Failure.Next(null, e), (_, f) => Failure.Next(f, e));
        // It is tried again every few seconds: the stack once is enough.
        Report($"upload {LogId(path)}: {LogText.Describe(e, stack: failure.Count == 1)}");
        if (failure.MustNotify)
        {
            _failures[path] = failure with { NotifiedAt = DateTime.UtcNow };
            UploadFailing?.Invoke(new UploadProblem(path, e.Message, failure.Since));
        }
    }

    private void UploadSucceeded(string path) => _failures.TryRemove(path, out _);

    private void Log(string message) => Trace?.Invoke(message);
}
