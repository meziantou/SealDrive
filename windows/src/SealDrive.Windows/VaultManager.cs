using System.Collections.Concurrent;
using System.Security.Cryptography;
using SealDrive.Kit;
using SealDrive.Windows.CloudFiles;
using SealDrive.Windows.Hello;

namespace SealDrive.Windows;

/// <summary>An unlocked vault and its File Explorer folder.</summary>
public sealed class UnlockedVault(RegisteredVault info, Vault vault, VaultSyncProvider provider, SyncRootRegistration registration)
{
    public RegisteredVault Info { get; internal set; } = info;

    public Vault Vault { get; } = vault;

    public VaultSyncProvider Provider { get; } = provider;

    /// <summary>Whether the folder is in File Explorer's navigation pane (<see cref="SyncRootRegistration.Shell"/>).</summary>
    public SyncRootRegistration Registration { get; } = registration;
}

/// <summary>A vault that was just created.</summary>
/// <param name="VaultId">The new vault, added to this PC.</param>
/// <param name="Vault">The vault, unlocked; null if it could not be opened (it stays in the list, locked).</param>
/// <param name="RecoveryPhrase">The recovery phrase to show the user once, when asked for.</param>
/// <param name="Problem">What failed after the vault was created.</param>
public sealed record CreatedVault(string VaultId, UnlockedVault? Vault, string? RecoveryPhrase, string? Problem);

/// <summary>A vault's folder was not deleted: it holds files that are not in the vault. Nothing was removed.</summary>
public sealed class UnsavedFilesException(string folder, IReadOnlyList<string> files)
    : Exception(
        $"The folder was not deleted and the vault was not removed: {files.Count} file(s) in it are not in the vault yet. "
        + "Unlock the vault to upload them, or remove it without deleting the folder."
        + string.Concat(files.Take(10).Select(f => $"{Environment.NewLine}{Path.GetRelativePath(folder, f)}"))
        + (files.Count > 10 ? $"{Environment.NewLine}and {files.Count - 10} more" : ""))
{
    public IReadOnlyList<string> Files { get; } = files;
}

/// <summary>
/// A vault was not removed: saves made on this PC are not in its storage yet (the storage was unreachable, or objects are
/// missing), and its local state is their only copy. Nothing was removed.
/// </summary>
public sealed class SavesPendingException(int count)
    : Exception(
        $"The vault was not removed: {count} save(s) made on this PC are not in its storage yet, and removing the vault would lose them. "
        + "Unlock the vault while its storage is reachable so they finish, then remove it.")
{
    public int Count { get; } = count;
}

/// <summary>
/// A vault was not added: it lost its <c>sealdrive.json</c>. Its password or recovery phrase tells which vault it is.
/// </summary>
public sealed class UnidentifiedVaultException()
    : Exception("The file sealdrive.json of this vault is missing or damaged. Enter the password of the vault to open it and to write this file again.");

/// <summary>
/// The vaults of this PC: adding, creating, unlocking (into a File Explorer folder), locking and removing them. Used by
/// the app; holds no UI.
/// </summary>
public sealed class VaultManager(AppPaths paths, string deviceName) : IAsyncDisposable
{
    private readonly ConcurrentDictionary<string, UnlockedVault> _unlocked = new();
    // One unlock, lock or removal at a time for each vault.
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _gates = new();
    // The decrypted files that locking could not remove, by vault.
    private readonly ConcurrentDictionary<string, IReadOnlyList<KeptFile>> _kept = new();
    // How many times every vault was locked. A vault whose unlock started before the last time must not open after it.
    private int _locks;

    public VaultManager(AppPaths paths)
        : this(paths, Environment.MachineName)
    {
    }

    public AppPaths Paths { get; } = paths;

    public VaultRegistry Registry { get; } = new(paths);

    /// <summary>Register vault folders with the shell (navigation pane); tests use the filter registration only.</summary>
    public bool ShellRegistration { get; init; } = true;

    /// <summary>The icon of vault folders in File Explorer.</summary>
    public string? IconPath { get; init; }

    /// <summary>Raised when a vault is added, removed, unlocked or locked (argument: vault ID).</summary>
    public event Action<string>? Changed;

    /// <summary>
    /// Problems of the File Explorer integration that don't stop it (vault ID, message), for a log: without names or paths.
    /// </summary>
    public event Action<string, string>? Diagnostic;

    /// <summary>The upload of a local file keeps failing (vault ID, problem); raised at most every 30 minutes per file.</summary>
    public event Action<string, UploadProblem>? UploadFailing;

    /// <summary>Syncing a vault keeps failing (vault ID, problem); raised at most every 30 minutes per vault.</summary>
    public event Action<string, SyncProblem>? SyncFailing;

    /// <summary>
    /// Raised when a vault was locked (or found locked when the app starts) but decrypted files are still in its folder. They
    /// are in <see cref="KeptFiles"/>, until they are gone or the vault is unlocked.
    /// </summary>
    public event Action<string, IReadOnlyList<KeptFile>>? FilesKept;

    /// <summary>The decrypted files still in the folder of a locked vault: open in an application, or not uploaded.</summary>
    public IReadOnlyList<KeptFile> KeptFiles(string vaultId) => _kept.GetValueOrDefault(vaultId) ?? [];

    public UnlockedVault? Unlocked(string vaultId) => _unlocked.GetValueOrDefault(vaultId);

    public bool IsUnlocked(string vaultId) => _unlocked.ContainsKey(vaultId);

    /// <summary>
    /// Creates a vault in <paramref name="storage"/> and adds it, unlocked. Once the vault exists, this never throws:
    /// what fails then is in <see cref="CreatedVault.Problem"/>, next to the recovery phrase the user must still get.
    /// </summary>
    public async Task<CreatedVault> CreateAsync(Storage storage, string name, string password, bool recoveryKey, string? publicLabel, string? syncRoot = null, CancellationToken cancellationToken = default)
    {
        var locks = Volatile.Read(ref _locks);
        Registry.ThrowIfReadOnly(); // before there is a vault that can't be added to the list
        var root = ChooseSyncRoot(name, syncRoot, storage);
        var state = Paths.NewState();
        var (vault, phrase, problem) = await new Connection(storage, state, deviceName).CreateAsync(name, password, recoveryKey, publicLabel, cancellationToken: cancellationToken).ConfigureAwait(false);
        List<string> problems = problem is null ? [] : [$"The vault's name, settings or label could not be saved: {problem}"];
        UnlockedVault? unlocked = null;
        try
        {
            var info = new RegisteredVault
            {
                VaultId = vault.VaultId,
                Storage = storage,
                DisplayName = name,
                PublicLabel = publicLabel,
                StateDirectory = state,
                SyncRoot = root,
            };
            Registry.Save(info);

            using (await EnterAsync(vault.VaultId, CancellationToken.None).ConfigureAwait(false))
            {
                ThrowIfLockedSince(locks);
                unlocked = await OpenAsync(info, vault).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            vault.Lock();
            problems.Add($"The vault could not be opened on this PC: {e.Message}");
            Changed?.Invoke(vault.VaultId);
        }

        return new CreatedVault(vault.VaultId, unlocked, phrase, problems.Count == 0 ? null : string.Join(Environment.NewLine, problems));
    }

    /// <summary>
    /// Adds an existing vault (still locked). Reads its public label to show it before the first unlock. For a vault that
    /// was added already, this changes where it is stored (its folder was moved), from the next
    /// unlock on. <paramref name="credential"/>, a password or a recovery phrase, is only used for a vault that lost its
    /// <c>sealdrive.json</c>: without it, this throws <see cref="UnidentifiedVaultException"/>.
    /// </summary>
    public async Task<RegisteredVault> AddAsync(Storage storage, string? syncRoot = null, Credential? credential = null, CancellationToken cancellationToken = default)
    {
        var state = Paths.NewState();
        var connection = new Connection(storage, state, deviceName);
        var probe = await connection.ProbeAsync(cancellationToken).ConfigureAwait(false);
        var vaultId = probe.VaultId;
        if (vaultId is null)
        {
            if (credential is null)
            {
                throw new UnidentifiedVaultException();
            }

            vaultId = await connection.IdentifyAsync(credential, cancellationToken).ConfigureAwait(false);
        }

        if (Registry.Find(vaultId) is { } existing)
        {
            CheckOutsideStorage(existing.SyncRoot, storage);
            var updated = existing with { Storage = storage, PublicLabel = probe.Label };
            if (updated != existing)
            {
                Registry.Save(updated);
                Changed?.Invoke(updated.VaultId);
            }

            return updated;
        }

        // If the list of vaults was lost, this one may have been on this PC before: what it left is used again. Its folder can
        // have changes not uploaded yet, and its local state saves that are not in the storage.
        var root = ChooseSyncRoot(probe.Label ?? $"Vault {vaultId[..8]}", syncRoot, storage, vaultId);
        var info = new RegisteredVault
        {
            VaultId = vaultId,
            Storage = storage,
            PublicLabel = probe.Label,
            StateDirectory = Paths.FindState(vaultId) ?? state,
            SyncRoot = root,
            RememberedWithHello = File.Exists(Paths.Remembered(vaultId)),
        };
        Registry.Save(info);
        Changed?.Invoke(info.VaultId);
        return info;
    }

    /// <summary>Unlocks a vault and shows it in File Explorer. Optionally remembers it with Windows Hello.</summary>
    public Task<UnlockedVault> UnlockAsync(string vaultId, Credential credential, bool rememberWithHello = false, CancellationToken cancellationToken = default) =>
        UnlockAsync(vaultId, credential, rememberWithHello, Volatile.Read(ref _locks), cancellationToken);

    private async Task<UnlockedVault> UnlockAsync(string vaultId, Credential credential, bool rememberWithHello, int locks, CancellationToken cancellationToken)
    {
        using var gate = await EnterAsync(vaultId, cancellationToken).ConfigureAwait(false);
        // Unlocked meanwhile, from another window or page. Opened twice, one of the two would never be locked.
        if (_unlocked.TryGetValue(vaultId, out var already))
        {
            return already;
        }

        var info = Registry.Find(vaultId) ?? throw new SealDriveException("NotFound", $"vault {vaultId} is not added on this PC");
        var vault = await Connect(info).UnlockAsync(credential, cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfLockedSince(locks);
            if (rememberWithHello)
            {
                var bundle = await vault.ExportKeyBundleAsync().ConfigureAwait(false);
                try
                {
                    await WindowsHello.RememberAsync(Paths, vaultId, bundle).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bundle);
                }

                info = info with { RememberedWithHello = true };
                Registry.Save(info);
                ThrowIfLockedSince(locks); // while Windows Hello waited for the user
            }

            return await OpenAsync(info, vault).ConfigureAwait(false);
        }
        catch
        {
            vault.Lock();
            throw;
        }
    }

    /// <summary>Unlocks a vault remembered with Windows Hello (shows the Windows Hello prompt).</summary>
    public async Task<UnlockedVault> UnlockWithHelloAsync(string vaultId, CancellationToken cancellationToken = default)
    {
        var locks = Volatile.Read(ref _locks);
        var bundle = await WindowsHello.UnlockAsync(Paths, vaultId).ConfigureAwait(false);
        try
        {
            return await UnlockAsync(vaultId, new Credential.KeyBundle(bundle), rememberWithHello: false, locks, cancellationToken).ConfigureAwait(false);
        }
        catch (SealDriveException e) when (e.Code == "UnknownKeyEpoch")
        {
            // The master key was changed on another device: what Windows Hello protects is useless now.
            await ForgetHelloAsync(vaultId).ConfigureAwait(false);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bundle);
        }
    }

    /// <summary>Stops remembering a vault with Windows Hello.</summary>
    public async Task ForgetHelloAsync(string vaultId)
    {
        await WindowsHello.ForgetAsync(Paths, vaultId).ConfigureAwait(false);
        if (Registry.Find(vaultId) is { } info)
        {
            Registry.Save(info with { RememberedWithHello = false });
        }
    }

    /// <summary>
    /// Locks a vault: uploads pending local changes, removes the decrypted copies of files (if the vault is set to),
    /// disconnects its File Explorer folder and erases the keys from memory.
    /// </summary>
    public async Task LockAsync(string vaultId)
    {
        bool locked;
        using (await EnterAsync(vaultId).ConfigureAwait(false))
        {
            locked = await LockCoreAsync(vaultId).ConfigureAwait(false);
        }

        if (locked)
        {
            TellKept(vaultId);
        }
    }

    /// <returns>Whether the vault was unlocked.</returns>
    private async Task<bool> LockCoreAsync(string vaultId)
    {
        if (!_unlocked.TryRemove(vaultId, out var u))
        {
            return false;
        }

        try
        {
            SetKept(vaultId, await u.Provider.StopAsync(u.Info.RemoveLocalCopiesOnLock).ConfigureAwait(false));
        }
        finally
        {
            u.Vault.Lock();
            Changed?.Invoke(vaultId);
        }

        return true;
    }

    private void SetKept(string vaultId, IReadOnlyList<KeptFile> files)
    {
        if (files.Count == 0)
        {
            _kept.TryRemove(vaultId, out _);
        }
        else
        {
            _kept[vaultId] = files;
        }
    }

    private void TellKept(string vaultId)
    {
        if (_kept.TryGetValue(vaultId, out var files))
        {
            FilesKept?.Invoke(vaultId, files);
        }
    }

    /// <summary>
    /// Removes the decrypted files that locking a vault had to leave in its folder, now that applications may have closed
    /// them. To call from time to time.
    /// </summary>
    public async Task RemoveKeptFilesAsync()
    {
        foreach (var id in _kept.Keys)
        {
            using var gate = await EnterAsync(id).ConfigureAwait(false);
            if (_unlocked.ContainsKey(id) || !_kept.TryGetValue(id, out var files) || Registry.Find(id) is not { } info || !Directory.Exists(info.SyncRoot))
            {
                _kept.TryRemove(id, out _);
                continue;
            }

            try
            {
                var left = await Task.Run(() => VaultSyncProvider.RemoveLocalCopies(info.SyncRoot, files, m => Diagnostic?.Invoke(id, m))).ConfigureAwait(false);
                SetKept(id, left);
                if (left.Count != files.Count)
                {
                    Changed?.Invoke(id);
                }
            }
            catch (Exception e)
            {
                Diagnostic?.Invoke(id, $"remove local copies: {LogText.Describe(e)}");
            }
        }
    }

    private async Task<Entered> EnterAsync(string vaultId, CancellationToken cancellationToken = default)
    {
        var gate = _gates.GetOrAdd(vaultId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Entered(gate);
    }

    private readonly struct Entered(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    private void ThrowIfLockedSince(int locks)
    {
        if (Volatile.Read(ref _locks) != locks)
        {
            throw new SealDriveException("Locked", "The vaults were locked while this one was being opened. Unlock it again.");
        }
    }

    /// <summary>
    /// Locks every vault, and waits for those being unlocked or locked at this moment: once this returns, none is open and
    /// no lock is unfinished. A problem with one doesn't leave the others unlocked: it is thrown at the end.
    /// </summary>
    public async Task LockAllAsync()
    {
        Interlocked.Increment(ref _locks);
        List<Exception> errors = [];
        foreach (var id in _gates.Keys)
        {
            try
            {
                await LockAsync(id).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                errors.Add(e);
            }
        }

        if (errors.Count > 0)
        {
            throw new AggregateException("Some vaults could not be locked properly.", errors);
        }
    }

    /// <summary>
    /// Removes the decrypted copies in the folders of the vaults that are locked (if they are set to): the app or Windows
    /// may have stopped before it could. Called when the app starts.
    /// </summary>
    public async Task RemoveLeftoverCopiesAsync()
    {
        foreach (var info in Registry.Vaults.Where(v => v.RemoveLocalCopiesOnLock))
        {
            using (await EnterAsync(info.VaultId).ConfigureAwait(false))
            {
                if (_unlocked.ContainsKey(info.VaultId) || !Directory.Exists(info.SyncRoot))
                {
                    continue;
                }

                try
                {
                    SetKept(info.VaultId, await Task.Run(() => VaultSyncProvider.RemoveLocalCopies(info.SyncRoot, m => Diagnostic?.Invoke(info.VaultId, m))).ConfigureAwait(false));
                }
                catch (Exception e)
                {
                    Diagnostic?.Invoke(info.VaultId, $"remove local copies: {LogText.Describe(e)}");
                }
            }

            if (KeptFiles(info.VaultId).Count > 0)
            {
                Changed?.Invoke(info.VaultId);
                TellKept(info.VaultId);
            }
        }
    }

    /// <summary>
    /// Removes a vault from this PC (the vault itself is untouched): its File Explorer folder registration, local
    /// state and Windows Hello key. With <paramref name="deleteFolder"/>, also its local folder.
    /// </summary>
    /// <exception cref="UnsavedFilesException">The folder to delete holds files that are not in the vault.</exception>
    /// <exception cref="SavesPendingException">
    /// Saves of this PC are only in the local state, and <paramref name="discardPendingSaves"/> is false.
    /// </exception>
    public async Task RemoveAsync(string vaultId, bool deleteFolder, bool discardPendingSaves = false)
    {
        using var gate = await EnterAsync(vaultId).ConfigureAwait(false);
        await LockCoreAsync(vaultId).ConfigureAwait(false);
        if (!deleteFolder)
        {
            TellKept(vaultId);
        }

        var info = Registry.Find(vaultId);
        if (info is null)
        {
            return;
        }

        // Before anything is removed. Files may have been added while the vault was locked, and uploading the last changes
        // may just have failed: this folder has the only copy of them.
        if (deleteFolder && Directory.Exists(info.SyncRoot) && VaultSyncProvider.UnsavedFiles(info.SyncRoot) is { Count: > 0 } unsaved)
        {
            throw new UnsavedFilesException(info.SyncRoot, unsaved);
        }

        if (!discardPendingSaves && PendingSaves(info) is > 0 and var pending)
        {
            throw new SavesPendingException(pending);
        }

        SyncRoot.Unregister(info.SyncRoot, vaultId);
        if (deleteFolder && Directory.Exists(info.SyncRoot))
        {
            VaultSyncProvider.DeleteFolder(info.SyncRoot);
        }

        if (Directory.Exists(info.StateDirectory))
        {
            Directory.Delete(info.StateDirectory, recursive: true);
        }

        // Its folder doesn't exist if no vault was ever shown in File Explorer, and `File.Delete` refuses that.
        if (File.Exists(Paths.KnownItems(vaultId)))
        {
            File.Delete(Paths.KnownItems(vaultId));
        }

        if (info.RememberedWithHello)
        {
            await WindowsHello.ForgetAsync(Paths, vaultId).ConfigureAwait(false);
        }

        _kept.TryRemove(vaultId, out _);
        Registry.Remove(vaultId);
        Changed?.Invoke(vaultId);
    }

    /// <summary>
    /// The saves of this PC that the core keeps in the vault's local state until they are in the storage: its journal and
    /// recovery entries (<c>vault~ID~journal~TXN</c>, <c>vault~ID~recovery~TXN</c>).
    /// </summary>
    private static int PendingSaves(RegisteredVault info)
    {
        if (!Directory.Exists(info.StateDirectory))
        {
            return 0;
        }

        var journal = $"vault~{info.VaultId}~journal~";
        var recovery = $"vault~{info.VaultId}~recovery~";
        return Directory.EnumerateFiles(info.StateDirectory, $"vault~{info.VaultId}~*")
            .Select(f => Path.GetFileName(f))
            .Count(n => (n.StartsWith(journal, StringComparison.Ordinal) || n.StartsWith(recovery, StringComparison.Ordinal)) && !n.Contains(".tmp", StringComparison.Ordinal));
    }

    /// <summary>Changes a vault's options (folder location applies at the next unlock).</summary>
    public void Update(RegisteredVault info)
    {
        Registry.Save(info);
        if (_unlocked.TryGetValue(info.VaultId, out var u))
        {
            u.Info = info;
        }

        Changed?.Invoke(info.VaultId);
    }

    public async ValueTask DisposeAsync()
    {
        await LockAllAsync().ConfigureAwait(false);
    }

    private Connection Connect(RegisteredVault info) => new(info.Storage, info.StateDirectory, deviceName);

    private async Task<UnlockedVault> OpenAsync(RegisteredVault info, Vault vault)
    {
        var name = await vault.DisplayNameAsync().ConfigureAwait(false);
        if (name != info.DisplayName)
        {
            info = info with { DisplayName = name };
            Registry.Save(info);
        }

        CheckOutsideStorage(info.SyncRoot, info.Storage);
        var registration = SyncRoot.Register(info.SyncRoot, info.VaultId, name, ShellRegistration, IconPath);
        var provider = new VaultSyncProvider(vault, info.SyncRoot, Paths.Scratch(info.VaultId)) { KnownItemsFile = Paths.KnownItems(info.VaultId) };
        provider.Diagnostic += m => Diagnostic?.Invoke(info.VaultId, m);
        provider.UploadFailing += p => UploadFailing?.Invoke(info.VaultId, p);
        provider.SyncFailing += p => SyncFailing?.Invoke(info.VaultId, p);
        try
        {
            await provider.StartAsync().ConfigureAwait(false);
        }
        catch
        {
            SetKept(info.VaultId, await provider.StopAsync(info.RemoveLocalCopiesOnLock).ConfigureAwait(false));
            throw;
        }

        var unlocked = new UnlockedVault(info, vault, provider, registration);
        _unlocked[info.VaultId] = unlocked;
        _kept.TryRemove(info.VaultId, out _);
        Changed?.Invoke(info.VaultId);
        return unlocked;
    }

    /// <summary>
    /// The File Explorer folder of a vault being added: <paramref name="requested"/>, or a free one named after the vault.
    /// Two vaults never share a folder: the files of one would be uploaded into the other. That includes those that are no
    /// longer in a list that was lost: Windows still knows whose folder it is.
    /// </summary>
    private string ChooseSyncRoot(string name, string? requested, Storage storage, string? vaultId = null)
    {
        bool Used(string path) => Registry.Vaults.Any(v => IsInside(path, v.SyncRoot)) || (SyncRoot.RegisteredFor(path) is { } id && id != vaultId);
        string root;
        if (requested is not null)
        {
            root = requested;
            if (Used(root))
            {
                throw new InvalidOperationException($"Another vault, or another app, uses the folder {root}.");
            }
        }
        else if (vaultId is not null && Directory.Exists(Paths.SyncRoots)
            && Directory.EnumerateDirectories(Paths.SyncRoots).FirstOrDefault(d => SyncRoot.RegisteredFor(d) == vaultId && !Used(d)) is { } previous)
        {
            root = previous;
        }
        else
        {
            root = Paths.DefaultSyncRoot(name);
            for (var i = 2; Used(root); i++)
            {
                root = Paths.DefaultSyncRoot($"{name.Trim()} ({i})");
            }
        }

        CheckOutsideStorage(root, storage);
        return root;
    }

    /// <summary>The folder must not be inside the vault's own storage: the provider would upload the vault into itself.</summary>
    private static void CheckOutsideStorage(string syncRoot, Storage storage)
    {
        if (storage is FolderStorage f && IsInside(syncRoot, f.Path))
        {
            throw new InvalidOperationException($"The File Explorer folder {syncRoot} is inside the vault's storage folder.");
        }
    }

    /// <summary>Whether one of the folders is, or contains, the other.</summary>
    private static bool IsInside(string path, string folder)
    {
        var p = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)) + Path.DirectorySeparatorChar;
        var f = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)) + Path.DirectorySeparatorChar;
        return p.StartsWith(f, StringComparison.OrdinalIgnoreCase) || f.StartsWith(p, StringComparison.OrdinalIgnoreCase);
    }
}
