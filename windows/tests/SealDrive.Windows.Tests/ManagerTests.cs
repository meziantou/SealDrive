using System.Security.Cryptography;
using SealDrive.Kit;
using SealDrive.Windows.CloudFiles;
using SealDrive.Windows.Hello;

namespace SealDrive.Windows.Tests;

/// <summary>The app's vault management without UI: registry, unlock into File Explorer, lock, remove, secrets.</summary>
public sealed class ManagerTests : IAsyncLifetime
{
    private readonly List<string> _dirs = [];
    private VaultManager _manager = null!;
    private AppPaths _paths = null!;

    static ManagerTests()
    {
        Environment.SetEnvironmentVariable("SEALDRIVE_INSECURE_TEST_KDF", "1");
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask InitializeAsync()
    {
        _paths = new AppPaths(TempDir("app")) { SyncRoots = TempDir("explorer") };
        _manager = new VaultManager(_paths, "This PC") { ShellRegistration = false };
        var output = TestContext.Current.TestOutputHelper;
        _manager.Diagnostic += (id, m) => output?.WriteLine($"{id}: {m}");
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var v in _manager.Registry.Vaults)
        {
            try
            {
                await _manager.RemoveAsync(v.VaultId, deleteFolder: true);
            }
            catch (UnsavedFilesException)
            {
                await _manager.RemoveAsync(v.VaultId, deleteFolder: false);
            }
        }

        await _manager.DisposeAsync();
        foreach (var d in _dirs)
        {
            try
            {
                Directory.Delete(d, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    private string TempDir(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), $"cs {name} é-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        _dirs.Add(d);
        return d;
    }

    /// <summary>
    /// Waits until only <paramref name="expected"/> decrypted files are left in the folder of a locked vault. Locking tries
    /// for two seconds only, and an antivirus or the indexer can keep a new file open for longer: the app then tries again
    /// from time to time, as this does.
    /// </summary>
    private async Task RemoveKeptFilesAsync(string vaultId, params string[] expected)
    {
        for (var i = 0; i < 60 && _manager.KeptFiles(vaultId).Any(f => !expected.Contains(f.Path)); i++)
        {
            await Task.Delay(500, Ct);
            await _manager.RemoveKeptFilesAsync();
        }

        Assert.Equal(expected.Order(), _manager.KeptFiles(vaultId).Select(f => f.Path).Order());
    }

    [Fact]
    public async Task Create_lock_unlock_and_remove()
    {
        var storage = new FolderStorage(TempDir("vault"));
        var root = Path.Combine(TempDir("explorer"), "Family photos");
        var (id, unlocked, phrase, problem) = await _manager.CreateAsync(storage, "Family photos", "password-1", recoveryKey: true, publicLabel: "Photos", root, Ct);
        Assert.NotNull(phrase);
        Assert.Null(problem);
        Assert.NotNull(unlocked);
        Assert.True(_manager.IsUnlocked(id));
        Assert.Equal(SyncRootRegistration.FilterOnly, unlocked.Registration);

        // A file added in the folder is in the vault, and its decrypted copy is removed on lock.
        await File.WriteAllTextAsync(Path.Combine(root, "a.txt"), "hello", Ct);
        await Task.Delay(1200, Ct);
        await unlocked.Provider.SyncNowAsync();
        await _manager.LockAsync(id);
        Assert.False(_manager.IsUnlocked(id));
        await RemoveKeptFilesAsync(id);
        Assert.True(File.GetAttributes(Path.Combine(root, "a.txt")).HasFlag((FileAttributes)0x400000), "no decrypted copy left");

        // A second manager (the app restarted) finds the vault and unlocks it with the recovery phrase.
        await using var restarted = new VaultManager(_paths, "This PC") { ShellRegistration = false };
        var info = Assert.Single(restarted.Registry.Vaults);
        Assert.Equal("Family photos", info.Title);
        await restarted.UnlockAsync(id, new Credential.RecoveryKey(phrase!), cancellationToken: Ct);
        Assert.Equal("hello", await File.ReadAllTextAsync(Path.Combine(root, "a.txt"), Ct));
        await restarted.RemoveAsync(id, deleteFolder: true);

        Assert.Empty(new VaultRegistry(_paths).Vaults);
        Assert.False(Directory.Exists(root));
        Assert.False(Directory.Exists(info.StateDirectory));
    }

    [Fact]
    public async Task Locking_all_vaults_goes_on_after_a_problem()
    {
        foreach (var name in new[] { "One", "Two", "Three" })
        {
            await _manager.CreateAsync(new FolderStorage(TempDir("vault")), name, "password-1", recoveryKey: false, publicLabel: null, Path.Combine(TempDir("explorer"), name), Ct);
        }

        var failures = 0;
        void Fail(string id)
        {
            if (failures++ == 0)
            {
                throw new InvalidOperationException("unexpected");
            }
        }

        _manager.Changed += Fail;
        var e = await Assert.ThrowsAsync<AggregateException>(_manager.LockAllAsync);
        _manager.Changed -= Fail;
        Assert.Single(e.InnerExceptions);
        Assert.Equal(3, failures);
        Assert.DoesNotContain(_manager.Registry.Vaults, v => _manager.IsUnlocked(v.VaultId));
    }

    [Fact]
    public async Task Locking_all_vaults_waits_for_the_one_being_locked_or_unlocked()
    {
        var root = Path.Combine(TempDir("explorer"), "Slow");
        var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), "Slow", "password-1", recoveryKey: false, publicLabel: null, root, Ct);
        // Locking waits for this file to settle, then uploads it.
        await File.WriteAllTextAsync(Path.Combine(root, "last.txt"), "saved just before", Ct);
        var locking = _manager.LockAsync(created.VaultId);
        while (_manager.IsUnlocked(created.VaultId))
        {
            await Task.Delay(10, Ct);
        }

        await _manager.LockAllAsync();
        // The lock is finished: the decrypted copy is removed, or known to be left because something has the file open.
        bool Removed() => File.GetAttributes(Path.Combine(root, "last.txt")).HasFlag((FileAttributes)0x400000);
        Assert.True(Removed() || _manager.KeptFiles(created.VaultId).Count == 1, "a decrypted copy is left");
        await locking;
        await RemoveKeptFilesAsync(created.VaultId);
        Assert.True(Removed(), "a decrypted copy is left");

        // A vault being unlocked must not open after the others were locked.
        var unlocking = _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        await _manager.LockAllAsync();
        if (await Record.ExceptionAsync(() => unlocking) is { } e)
        {
            Assert.Equal("Locked", Assert.IsType<SealDriveException>(e).Code);
        }

        Assert.False(_manager.IsUnlocked(created.VaultId));
        await _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.True(_manager.IsUnlocked(created.VaultId));
    }

    [Fact]
    public async Task Copies_left_by_a_crash_are_removed_when_the_app_starts()
    {
        var root = Path.Combine(TempDir("explorer"), "Crash");
        var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), "Crash", "password-1", recoveryKey: false, publicLabel: null, root, Ct);
        var (secret, edited, readOnly) = (Path.Combine(root, "secret.txt"), Path.Combine(root, "edited.txt"), Path.Combine(root, "Sub", "read only.txt"));
        Directory.CreateDirectory(Path.Combine(root, "Sub"));
        foreach (var path in new[] { secret, edited, readOnly })
        {
            await File.WriteAllTextAsync(path, "secret", Ct);
        }

        File.SetAttributes(readOnly, FileAttributes.ReadOnly);
        await Task.Delay(1200, Ct);
        await created.Vault!.Provider.SyncNowAsync();
        await File.WriteAllTextAsync(edited, "not uploaded", Ct);
        // The app is killed: nothing is uploaded or removed.
        await created.Vault.Provider.DisconnectAsync();
        created.Vault.Vault.Lock();
        Assert.Equal("secret", await File.ReadAllTextAsync(secret, Ct));

        List<string> problems = [];
        await using var restarted = new VaultManager(_paths, "This PC") { ShellRegistration = false };
        restarted.Diagnostic += (_, m) => problems.Add(m);
        await restarted.RemoveLeftoverCopiesAsync();
        // For the log: it doesn't name the file (SEC-08).
        Assert.StartsWith("kept ", Assert.Single(problems), StringComparison.Ordinal);
        Assert.DoesNotContain("edited", problems[0], StringComparison.Ordinal);
        Assert.Equal([new KeptFile(edited, InVault: false)], restarted.KeptFiles(created.VaultId));
        await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllTextAsync(secret, Ct));
        await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllTextAsync(readOnly, Ct));
        Assert.Equal("not uploaded", await File.ReadAllTextAsync(edited, Ct));

        // All open again, and the edit is uploaded.
        await restarted.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.Equal("secret", await File.ReadAllTextAsync(secret, Ct));
        Assert.Equal("secret", await File.ReadAllTextAsync(readOnly, Ct));
        await restarted.RemoveAsync(created.VaultId, deleteFolder: true);
        Assert.False(Directory.Exists(root));
    }

    [Fact]
    public async Task An_added_vault_shows_its_public_label_until_unlocked()
    {
        var storage = new FolderStorage(TempDir("vault"));
        var (other, _, _) = await new Connection(storage, TempDir("state"), "Other PC").CreateAsync("Taxes", "password-1", recoveryKey: false, publicLabel: "Paperwork", cancellationToken: Ct);
        other.Lock();

        var added = await _manager.AddAsync(storage, Path.Combine(TempDir("explorer"), "Taxes"), cancellationToken: Ct);
        Assert.Equal("Paperwork (unverified)", added.Title);
        Assert.Equal(added, await _manager.AddAsync(storage, cancellationToken: Ct)); // adding it again changes nothing

        var wrong = await Assert.ThrowsAsync<SealDriveException>(() => _manager.UnlockAsync(added.VaultId, new Credential.Password("nope"), cancellationToken: Ct));
        Assert.Equal("WrongCredentials", wrong.Code);
        await _manager.UnlockAsync(added.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.Equal("Taxes", _manager.Registry.Find(added.VaultId)!.Title);
    }

    [Fact]
    public async Task Removing_a_vault_never_deletes_files_that_are_not_in_it()
    {
        var folder = TempDir("vault");
        var root = Path.Combine(TempDir("explorer"), "Work");
        var created = await _manager.CreateAsync(new FolderStorage(folder), "Work", "password-1", recoveryKey: false, publicLabel: null, root, Ct);
        Directory.CreateDirectory(Path.Combine(root, "Sub"));
        await File.WriteAllTextAsync(Path.Combine(root, "Sub", "stored.txt"), "stored", Ct);
        await Task.Delay(1200, Ct);
        await created.Vault!.Provider.SyncNowAsync();

        // The storage can't be reached: the final upload fails.
        Directory.Move(folder, folder + " offline");
        await File.WriteAllTextAsync(Path.Combine(root, "Sub", "offline.txt"), "only copy", Ct);
        var e = await Assert.ThrowsAsync<UnsavedFilesException>(() => _manager.RemoveAsync(created.VaultId, deleteFolder: true));
        Assert.Equal([Path.Combine(root, "Sub", "offline.txt")], e.Files);
        Assert.Equal("only copy", await File.ReadAllTextAsync(Path.Combine(root, "Sub", "offline.txt"), Ct));
        Assert.False(Directory.Exists(folder), "nothing is written where the storage was");
        Assert.False(_manager.IsUnlocked(created.VaultId));
        Assert.NotNull(_manager.Registry.Find(created.VaultId));

        // A file added while the vault is locked.
        Directory.Move(folder + " offline", folder);
        await File.WriteAllTextAsync(Path.Combine(root, "locked.txt"), "added while locked", Ct);
        e = await Assert.ThrowsAsync<UnsavedFilesException>(() => _manager.RemoveAsync(created.VaultId, deleteFolder: true));
        Assert.Equal(2, e.Files.Count);

        // Unlocking uploads them, then the folder can go.
        var unlocked = await _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        await Task.Delay(1200, Ct);
        await unlocked.Provider.SyncNowAsync();
        await _manager.RemoveAsync(created.VaultId, deleteFolder: true);
        Assert.False(Directory.Exists(root));
        var other = await new Connection(new FolderStorage(folder), TempDir("state"), "Other PC").UnlockAsync(new Credential.Password("password-1"), Ct);
        Assert.NotNull(await other.ResolvePathAsync("/Sub/offline.txt"));
        Assert.NotNull(await other.ResolvePathAsync("/locked.txt"));
        other.Lock();
    }

    /// <summary>The user is told which decrypted files stay when a vault locks, and they go once they can.</summary>
    [Fact]
    public async Task Files_that_locking_cannot_remove_are_reported_then_removed()
    {
        var folder = TempDir("vault");
        var root = Path.Combine(TempDir("explorer"), "Open files");
        var created = await _manager.CreateAsync(new FolderStorage(folder), "Open files", "password-1", recoveryKey: false, publicLabel: null, root, Ct);
        var (read, saved, free) = (Path.Combine(root, "read.txt"), Path.Combine(root, "saved.docx"), Path.Combine(root, "free.txt"));
        await File.WriteAllTextAsync(read, "read", Ct);
        await File.WriteAllTextAsync(free, "free", Ct);
        await Task.Delay(1200, Ct);
        await created.Vault!.Provider.SyncNowAsync();
        List<string> told = [];
        _manager.FilesKept += (id, files) => told.Add($"{id}: {files.Count}");

        // One file is only read, the other was just saved by an application that denies writing to others, like Word.
        await using (var reader = new FileStream(read, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        await using (var word = new FileStream(saved, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read))
        {
            await word.WriteAsync("draft"u8.ToArray(), Ct);
            await word.FlushAsync(Ct);
            await _manager.LockAsync(created.VaultId);
            Assert.False(_manager.IsUnlocked(created.VaultId));
            Assert.Equal([$"{created.VaultId}: {_manager.KeptFiles(created.VaultId).Count}"], told);
            await RemoveKeptFilesAsync(created.VaultId, read, saved);
            Assert.Equal([(read, true), (saved, true)], _manager.KeptFiles(created.VaultId).Select(f => (f.Path, f.InVault)).Order());
            Assert.Equal(0, CloudFilesApi.LocalContentSize(free));

            await _manager.RemoveKeptFilesAsync();
            Assert.Equal(2, _manager.KeptFiles(created.VaultId).Count);
        }

        var changed = 0;
        _manager.Changed += _ => changed++;
        await _manager.RemoveKeptFilesAsync();
        await RemoveKeptFilesAsync(created.VaultId);
        Assert.InRange(changed, 1, 2); // once for each time that some were removed
        Assert.Equal(0, CloudFilesApi.LocalContentSize(read));
        Assert.Equal(0, CloudFilesApi.LocalContentSize(saved));
        Assert.Single(told);

        // The storage can't be reached: a new file is the only copy, and stays.
        var unlocked = await _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.Equal("draft", await File.ReadAllTextAsync(saved, Ct));
        Assert.Equal(["free.txt", "read.txt", "saved.docx"], (await unlocked.Vault.ListAsync()).Select(n => n.Name).Order(StringComparer.Ordinal));
        Directory.Move(folder, folder + " offline");
        var fresh = Path.Combine(root, "new.txt");
        await File.WriteAllTextAsync(fresh, "only copy", Ct);
        await _manager.LockAsync(created.VaultId);
        Directory.Move(folder + " offline", folder);
        Assert.Equal([new KeptFile(fresh, InVault: false)], _manager.KeptFiles(created.VaultId));
        await _manager.RemoveKeptFilesAsync();
        Assert.Equal("only copy", await File.ReadAllTextAsync(fresh, Ct));
        Assert.Single(_manager.KeptFiles(created.VaultId));

        await _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.Empty(_manager.KeptFiles(created.VaultId));
        await _manager.LockAsync(created.VaultId);
        await RemoveKeptFilesAsync(created.VaultId);
        Assert.Equal(0, CloudFilesApi.LocalContentSize(fresh));
    }

    /// <summary>A junction to another cloud folder: its files look like those of the vault.</summary>
    [Fact]
    public async Task Links_to_other_folders_are_never_followed()
    {
        List<(string Id, string Root, UnlockedVault Vault)> vaults = [];
        foreach (var name in new[] { "Work", "Photos" })
        {
            var root = Path.Combine(TempDir("explorer"), name);
            var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), name, "password-1", recoveryKey: false, publicLabel: null, root, Ct);
            Directory.CreateDirectory(Path.Combine(root, "Sub"));
            await File.WriteAllTextAsync(Path.Combine(root, "Sub", "file.txt"), name, Ct);
            vaults.Add((created.VaultId, root, created.Vault!));
        }

        await Task.Delay(1200, Ct);
        foreach (var v in vaults)
        {
            await v.Vault.Provider.SyncNowAsync();
        }

        var (work, photos) = (vaults[0], vaults[1]);
        var target = Path.Combine(photos.Root, "Sub");
        foreach (var link in new[] { Path.Combine(work.Root, "photos link"), Path.Combine(work.Root, "Sub", "photos link") })
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { RedirectStandardOutput = true })!;
            await p.WaitForExitAsync(Ct);
            Assert.Equal(0, p.ExitCode);
        }

        await Task.Delay(1200, Ct);
        await work.Vault.Provider.SyncNowAsync();
        Assert.Equal(["Sub"], (await work.Vault.Vault.ListAsync()).Select(n => n.Name));

        // Locking removes the copies of this vault only.
        await _manager.LockAsync(work.Id);
        Assert.Equal(6, CloudFilesApi.LocalContentSize(Path.Combine(target, "file.txt")));

        await _manager.RemoveAsync(work.Id, deleteFolder: true);
        Assert.False(Directory.Exists(work.Root));
        Assert.Equal("Photos", await File.ReadAllTextAsync(Path.Combine(target, "file.txt"), Ct));
        await photos.Vault.Provider.SyncNowAsync();
        Assert.Empty(await photos.Vault.Vault.ListTrashAsync());
    }

    [Fact]
    public async Task Unlocking_twice_at_once_opens_the_vault_once()
    {
        var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), "Twice", "password-1", recoveryKey: false, publicLabel: null, cancellationToken: Ct);
        await _manager.LockAsync(created.VaultId);

        var opened = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct), Ct)));
        Assert.All(opened, u => Assert.Same(opened[0], u));

        await _manager.LockAsync(created.VaultId);
        Assert.False(_manager.IsUnlocked(created.VaultId));
        await Assert.ThrowsAnyAsync<Exception>(() => opened[0].Vault.ListAsync());
    }

    [Fact]
    public async Task A_vault_without_its_marker_is_added_with_its_password()
    {
        var folder = TempDir("vault");
        var storage = new FolderStorage(folder);
        var (other, _, _) = await new Connection(storage, TempDir("state"), "Other PC").CreateAsync("Taxes", "password-1", recoveryKey: false, publicLabel: "Paperwork", cancellationToken: Ct);
        other.Lock();
        var marker = Path.Combine(folder, "sealdrive.json");
        File.Delete(marker);

        await Assert.ThrowsAsync<UnidentifiedVaultException>(() => _manager.AddAsync(storage, cancellationToken: Ct));
        var wrong = await Assert.ThrowsAsync<SealDriveException>(() => _manager.AddAsync(storage, credential: new Credential.Password("nope"), cancellationToken: Ct));
        Assert.Equal("WrongCredentials", wrong.Code);
        Assert.Empty(_manager.Registry.Vaults);

        var added = await _manager.AddAsync(storage, credential: new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.Equal((other.VaultId, "Paperwork (unverified)"), (added.VaultId, added.Title));
        await _manager.UnlockAsync(added.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.True(File.Exists(marker));
        // Its password isn't needed any more to know which vault it is.
        Assert.Equal(added.VaultId, (await _manager.AddAsync(storage, cancellationToken: Ct)).VaultId);
    }

    [Fact]
    public async Task Adding_a_vault_again_updates_where_it_is_stored()
    {
        var folder = TempDir("vault");
        var created = await _manager.CreateAsync(new FolderStorage(folder), "Moved", "password-1", recoveryKey: false, publicLabel: null, cancellationToken: Ct);
        await _manager.LockAsync(created.VaultId);
        var moved = Path.Combine(TempDir("new place"), "Vault");
        Directory.Move(folder, moved);

        var again = await _manager.AddAsync(new FolderStorage(moved), cancellationToken: Ct);
        Assert.Equal(created.VaultId, again.VaultId);
        Assert.Equal(created.Vault!.Info.SyncRoot, again.SyncRoot);
        Assert.Equal(new FolderStorage(moved), Assert.Single(new VaultRegistry(_paths).Vaults).Storage);
        await _manager.UnlockAsync(created.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
        Assert.True(_manager.IsUnlocked(created.VaultId));
    }

    /// <summary>The list of vaults is lost: added again, each vault finds what it left on this PC, and never the folder of another.</summary>
    [Fact]
    public async Task Vaults_missing_from_the_list_are_added_again_with_their_folder()
    {
        List<(FolderStorage Storage, RegisteredVault Info)> vaults = [];
        foreach (var text in new[] { "first", "second" })
        {
            var storage = new FolderStorage(TempDir("vault"));
            var created = await _manager.CreateAsync(storage, "Personal", "password-1", recoveryKey: false, publicLabel: "Personal", cancellationToken: Ct);
            await _manager.LockAsync(created.VaultId);
            var info = _manager.Registry.Find(created.VaultId)!;
            await File.WriteAllTextAsync(Path.Combine(info.SyncRoot, $"{text}.txt"), text, Ct); // not uploaded
            vaults.Add((storage, info));
        }

        await File.WriteAllTextAsync(_paths.Registry, "damaged", Ct);
        await using var restarted = new VaultManager(_paths, "This PC") { ShellRegistration = false };
        Assert.Empty(restarted.Registry.Vaults);
        Assert.NotNull(restarted.Registry.Problem);
        foreach (var (storage, info) in Enumerable.Reverse(vaults))
        {
            var added = await restarted.AddAsync(storage, cancellationToken: Ct);
            Assert.Equal((info.VaultId, info.SyncRoot, info.StateDirectory), (added.VaultId, added.SyncRoot, added.StateDirectory));
            var unlocked = await restarted.UnlockAsync(added.VaultId, new Credential.Password("password-1"), cancellationToken: Ct);
            await Task.Delay(1200, Ct);
            await unlocked.Provider.SyncNowAsync();
        }

        foreach (var ((_, info), text) in vaults.Zip(["first", "second"]))
        {
            Assert.Equal([$"{text}.txt"], (await restarted.Unlocked(info.VaultId)!.Vault.ListAsync()).Select(n => n.Name));
        }
    }

    [Fact]
    public async Task A_file_that_fails_does_not_stop_an_import_or_an_export()
    {
        var folder = TempDir("vault");
        var (vault, _, _) = await new Connection(new FolderStorage(folder), TempDir("state"), "This PC").CreateAsync("Transfers", "password-1", cancellationToken: Ct);
        var source = Path.Combine(TempDir("source"), "Docs");
        Directory.CreateDirectory(Path.Combine(source, "Sub"));
        foreach (var f in new[] { "1.txt", "2.txt", @"Sub\3.txt" })
        {
            await File.WriteAllTextAsync(Path.Combine(source, f), f, Ct);
        }

        TransferResult result;
        await using (new FileStream(Path.Combine(source, "1.txt"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            result = await Transfers.ImportAsync(vault, [source], "");
        }

        Assert.Equal(2, result.Files);
        Assert.Equal(@"Docs\1.txt", Assert.Single(result.Failures).Name);
        var e = Assert.Throws<IncompleteTransferException>(result.ThrowIfIncomplete);
        Assert.Contains(@"Docs\1.txt", e.Message, StringComparison.Ordinal);

        // One damaged pack: the files of the others are saved.
        string[] Packs() => Directory.GetFiles(Path.Combine(folder, "packs"), "*", SearchOption.AllDirectories);
        var before = Packs();
        await File.WriteAllBytesAsync(Path.Combine(source, "damaged.bin"), RandomNumberGenerator.GetBytes(5000), Ct);
        Assert.Empty((await Transfers.ImportAsync(vault, [Path.Combine(source, "damaged.bin")], await vault.ResolvePathAsync("/Docs"))).Failures);
        foreach (var p in Packs().Except(before))
        {
            await File.WriteAllBytesAsync(p, new byte[new FileInfo(p).Length], Ct);
        }

        vault.Lock();
        vault = await new Connection(new FolderStorage(folder), TempDir("state"), "Other PC").UnlockAsync(new Credential.Password("password-1"), Ct);
        var target = TempDir("target");
        result = await Transfers.ExportAsync(vault, await vault.ListAsync(), target);
        Assert.Equal(2, result.Files);
        Assert.Equal("Docs/damaged.bin", Assert.Single(result.Failures).Name);
        Assert.Equal("2.txt", await File.ReadAllTextAsync(Path.Combine(target, "Docs", "2.txt"), Ct));
        Assert.Equal(@"Sub\3.txt", await File.ReadAllTextAsync(Path.Combine(target, "Docs", "Sub", "3.txt"), Ct));
        var check = await vault.VerifyAsync(full: true);
        Assert.False(check.Ok);

        // The storage is gone: stops at once instead of reporting every file.
        Directory.Move(folder, folder + " offline");
        await Assert.ThrowsAsync<SealDriveException>(() => Transfers.ImportAsync(vault, [source], ""));
        vault.Lock();
        Directory.Move(folder + " offline", folder);
    }

    [Fact]
    public async Task The_explorer_folder_cannot_be_inside_the_vault_storage()
    {
        var folder = TempDir("vault");
        var storage = new FolderStorage(folder);
        await Assert.ThrowsAsync<InvalidOperationException>(() => _manager.CreateAsync(storage, "Loop", "password-1", recoveryKey: false, publicLabel: null, Path.Combine(folder, "view"), Ct));
        Assert.Empty(Directory.EnumerateFileSystemEntries(folder)); // refused before anything is created
    }

    [Fact]
    public async Task Vaults_with_the_same_name_have_their_own_folder()
    {
        async Task<string> CreateAsync(string name, string? root = null)
        {
            var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), name, "password-1", recoveryKey: false, publicLabel: null, root, Ct);
            Assert.Null(created.Problem);
            return created.Vault!.Info.SyncRoot;
        }

        var first = await CreateAsync("Personal");
        Assert.Equal(Path.Combine(_paths.SyncRoots, "Personal"), first);
        Assert.Equal(first + " (2)", await CreateAsync("Personal"));
        Assert.Equal(first + " (3)", await CreateAsync("personal"), ignoreCase: true);

        // An explicit folder already used, or inside one, is refused.
        await Assert.ThrowsAsync<InvalidOperationException>(() => CreateAsync("Other", first.ToUpperInvariant()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => CreateAsync("Other", Path.Combine(first, "Sub")));

        // Same for an existing vault being added.
        var storage = new FolderStorage(TempDir("vault"));
        (await new Connection(storage, TempDir("state"), "Other PC").CreateAsync("Personal", "password-1", recoveryKey: false, publicLabel: "Personal", cancellationToken: Ct)).Vault.Lock();
        Assert.Equal(first + " (4)", (await _manager.AddAsync(storage, cancellationToken: Ct)).SyncRoot);
    }

    [Fact]
    public async Task A_problem_after_the_creation_does_not_lose_the_recovery_phrase()
    {
        var file = Path.Combine(TempDir("explorer"), "file");
        await File.WriteAllTextAsync(file, "", Ct);

        // The folder can't be created below a file.
        var created = await _manager.CreateAsync(new FolderStorage(TempDir("vault")), "Broken", "password-1", recoveryKey: true, publicLabel: null, Path.Combine(file, "Broken"), Ct);

        Assert.NotNull(created.RecoveryPhrase);
        Assert.NotNull(created.Problem);
        Assert.Null(created.Vault);
        Assert.False(_manager.IsUnlocked(created.VaultId));
        Assert.Equal("Broken", Assert.Single(_manager.Registry.Vaults).Title); // in the list, to try again
        await _manager.RemoveAsync(created.VaultId, deleteFolder: true);
        Assert.Empty(_manager.Registry.Vaults);
    }

    [Fact]
    public void A_vault_on_a_server_of_an_older_version_does_not_prevent_opening_the_others()
    {
        var registry = new VaultRegistry(_paths);
        foreach (var id in new[] { "0123456789abcdef0123456789abcdef", "f123456789abcdef0123456789abcdef" })
        {
            registry.Save(new RegisteredVault { VaultId = id, Storage = new FolderStorage("folder-" + id), StateDirectory = "s", SyncRoot = "r", PublicLabel = "Shared" });
        }

        var older = File.ReadAllText(_paths.Registry)
            .Replace("\"path\": \"folder-f123456789abcdef0123456789abcdef\"", "\"url\": \"https://example.test/\", \"token\": \"\"", StringComparison.Ordinal);
        var last = older.LastIndexOf("\"folder\"", StringComparison.Ordinal);
        older = older[..last] + "\"server\"" + older[(last + "\"folder\"".Length)..];
        File.WriteAllText(_paths.Registry, older);

        var loaded = Assert.Single(new VaultRegistry(_paths).Vaults);
        Assert.Equal(new FolderStorage("folder-0123456789abcdef0123456789abcdef"), loaded.Storage);
        Assert.Equal("Shared (unverified)", loaded.Title);
        Assert.Equal(older, File.ReadAllText(_paths.Registry + ".old"));
    }

    [Fact]
    public void Remembered_key_needs_the_same_signature_vault_and_user()
    {
        var vault = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var signature = RandomNumberGenerator.GetBytes(256);
        var bundle = RandomNumberGenerator.GetBytes(120);
        byte[] file;
        try
        {
            file = RememberedKey.Protect(signature, vault, bundle);
        }
        catch (CryptographicException e)
        {
            Assert.Skip($"DPAPI is not available in this logon session: {e.Message}");
            return;
        }

        Assert.Equal(bundle, RememberedKey.Unprotect(signature, vault, file));
        var otherSignature = (byte[])signature.Clone();
        otherSignature[0] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => RememberedKey.Unprotect(otherSignature, vault, file));
        Assert.ThrowsAny<CryptographicException>(() => RememberedKey.Unprotect(signature, Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), file));
        var tampered = (byte[])file.Clone();
        tampered[^1] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => RememberedKey.Unprotect(signature, vault, tampered));
    }
}
