using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SealDrive.Kit;

namespace SealDrive.Kit.Tests;

/// <summary>The .NET wrapper over the Rust core, end to end on a folder vault (same cases as the Swift tests).</summary>
public sealed class KitTests : IDisposable
{
    private readonly List<string> _dirs = [];

    static KitTests()
    {
        // Fast, insecure KDF parameters: tests only (the core refuses weak parameters otherwise).
        Environment.SetEnvironmentVariable("SEALDRIVE_INSECURE_TEST_KDF", "1");
        if (!OperatingSystem.IsWindows())
        {
            _ = SetNativeVariable("SEALDRIVE_INSECURE_TEST_KDF\0"u8.ToArray(), "1\0"u8.ToArray(), 1); // elsewhere, .NET only changes its own copy, which the core doesn't see
        }
    }

    [DllImport("libc", EntryPoint = "setenv")]
    private static extern int SetNativeVariable(byte[] name, byte[] value, int overwrite);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        foreach (var d in _dirs)
        {
            try
            {
                Directory.Delete(d, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    private string TempDir(string name = "cs")
    {
        // A space and a non-ASCII character: paths cross the C ABI as UTF-8.
        var d = Path.Combine(Path.GetTempPath(), $"{name} é-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        _dirs.Add(d);
        return d;
    }

    private Connection Device(string vault, string name) => new(new FolderStorage(vault), TempDir("state"), name);

    private string File(byte[] bytes)
    {
        var p = Path.Combine(TempDir("src"), "f.bin");
        System.IO.File.WriteAllBytes(p, bytes);
        return p;
    }

    private string File(string text) => File(System.Text.Encoding.UTF8.GetBytes(text));

    [Fact]
    public async Task Create_import_export_and_unlock()
    {
        var root = TempDir("vault");
        var (vault, phrase, _) = await Device(root, "PC A").CreateAsync("Docs", "password-1", recoveryKey: true, publicLabel: "Docs label", cancellationToken: Ct);
        Assert.Equal(24, phrase!.Split(' ').Length);
        Assert.Equal("Docs", await vault.DisplayNameAsync());
        var content = RandomNumberGenerator.GetBytes(3_000_000);
        var folder = await vault.CreateFolderAsync("", "Reports");
        var id = await vault.ImportFileAsync(File(content), folder, "big.bin", cancellationToken: Ct);
        var output = Path.Combine(TempDir("out"), "big.bin");
        Assert.Equal(3_000_000UL, await vault.ExportFileAsync(id, output, cancellationToken: Ct));
        Assert.Equal(content, await System.IO.File.ReadAllBytesAsync(output, Ct));
        Assert.Equal(id, await vault.ResolvePathAsync("/Reports/big.bin"));
        Assert.Equal("/Reports/big.bin", await vault.PathOfAsync(id));

        // Locked: the handle refuses every call.
        vault.Lock();
        Assert.True(vault.IsLocked);
        var locked = await Assert.ThrowsAsync<SealDriveException>(() => vault.ListAsync());
        Assert.Equal("Locked", locked.Code);

        // Public info without a key, wrong password, recovery key.
        var other = Device(root, "PC B");
        var info = await other.ProbeAsync(Ct);
        Assert.Equal("Docs label", info.Label);
        Assert.Equal(vault.VaultId, info.VaultId);
        var wrong = await Assert.ThrowsAsync<SealDriveException>(() => other.UnlockAsync(new Credential.Password("wrong"), Ct));
        Assert.Equal("WrongCredentials", wrong.Code);
        using var v2 = await other.UnlockAsync(new Credential.RecoveryKey(phrase), Ct);
        Assert.Equal(["big.bin"], (await v2.ListAsync(folder)).Select(n => n.Name));
    }

    [Fact]
    public async Task Key_bundle_unlock_for_Windows_Hello()
    {
        var root = TempDir("vault");
        var (vault, _, _) = await Device(root, "PC").CreateAsync("V", "password-1", recoveryKey: false, cancellationToken: Ct);
        var bundle = await vault.ExportKeyBundleAsync();
        vault.Lock();
        using var again = await Device(root, "PC").UnlockAsync(new Credential.KeyBundle(bundle), Ct);
        Assert.Equal("V", await again.DisplayNameAsync());
        var bad = Enumerable.Repeat((byte)7, bundle.Length).ToArray();
        await Assert.ThrowsAsync<SealDriveException>(() => Device(root, "PC").UnlockAsync(new Credential.KeyBundle(bad), Ct));
    }

    [Fact]
    public async Task Export_never_leaves_a_partial_file()
    {
        var root = TempDir("vault");
        using var vault = (await Device(root, "PC").CreateAsync("V", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var dir = TempDir("out");
        var dest = Path.Combine(dir, "keep.txt");
        await System.IO.File.WriteAllTextAsync(dest, "previous", Ct);
        await Assert.ThrowsAsync<SealDriveException>(() => vault.ExportFileAsync(string.Concat(Enumerable.Repeat("ab", 16)), dest, cancellationToken: Ct));
        Assert.Equal("previous", await System.IO.File.ReadAllTextAsync(dest, Ct));
        Assert.Equal(["keep.txt"], Directory.GetFiles(dir).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Exporting_over_an_existing_file_replaces_it()
    {
        // On Windows a rename onto an existing file needs MOVEFILE_REPLACE_EXISTING (std::fs::rename uses it).
        var root = TempDir("vault");
        using var vault = (await Device(root, "PC").CreateAsync("V", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var id = await vault.ImportFileAsync(File("new content"), "", "a.txt", cancellationToken: Ct);
        var dest = Path.Combine(TempDir("out"), "a.txt");
        await System.IO.File.WriteAllTextAsync(dest, "old content that is longer", Ct);
        await vault.ExportFileAsync(id, dest, cancellationToken: Ct);
        Assert.Equal("new content", await System.IO.File.ReadAllTextAsync(dest, Ct));
    }

    [Fact]
    public async Task Three_devices_writing_at_the_same_time_converge()
    {
        var root = TempDir("vault");
        var (a, _, _) = await Device(root, "PC A").CreateAsync("Shared", "password-1", recoveryKey: false, cancellationToken: Ct);
        var b = await Device(root, "PC B").UnlockAsync(new Credential.Password("password-1"), Ct);
        var c = await Device(root, "PC C").UnlockAsync(new Credential.Password("password-1"), Ct);
        Vault[] all = [a, b, c];
        try
        {
            // 15 files each, all at once, plus a folder created by every device with the same name.
            await Task.WhenAll(all.Select((v, i) => Task.Run(async () =>
            {
                for (var j = 0; j < 15; j++)
                {
                    await v.ImportFileAsync(File(RandomNumberGenerator.GetBytes(10_000 + j)), "", $"d{i}-{j}.bin", cancellationToken: Ct);
                }

                await v.CreateFolderAsync("", "Common");
            }, Ct)));
            var listings = new List<string[]>();
            foreach (var v in all)
            {
                await v.SyncAsync(Ct);
                listings.Add([.. (await v.ListAsync()).Select(n => n.Name).Order(StringComparer.Ordinal)]);
            }

            Assert.Equal(listings[0], listings[1]);
            Assert.Equal(listings[1], listings[2]);
            Assert.Equal(45, listings[0].Count(n => n.EndsWith(".bin", StringComparison.Ordinal)));
            // Folders created concurrently with the same name are all kept; at most one keeps the plain name.
            Assert.Equal(3, listings[0].Count(n => n.StartsWith("Common", StringComparison.Ordinal)));
            Assert.Single(listings[0], n => n == "Common");
            var verification = await a.VerifyAsync(full: true);
            Assert.True(verification.Ok);
            Assert.True(verification.Full);
            Assert.Equal(0, verification.RecoveryPending);
        }
        finally
        {
            foreach (var v in all)
            {
                v.Dispose();
            }
        }
    }

    [Fact]
    public async Task Concurrent_edits_become_a_resolvable_conflict()
    {
        var root = TempDir("vault");
        using var a = (await Device(root, "PC A").CreateAsync("C", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        using var b = await Device(root, "PC B").UnlockAsync(new Credential.Password("password-1"), Ct);
        await a.ImportFileAsync(File("v1"), "", "notes.txt", cancellationToken: Ct);
        await b.SyncAsync(Ct);
        // Both edit without seeing each other's change.
        await a.ImportFileAsync(File("from A"), "", "notes.txt", OnConflict.NewVersion, Ct);
        await b.ImportFileAsync(File("from B"), "", "notes.txt", OnConflict.NewVersion, Ct);
        await a.SyncAsync(Ct);
        await b.SyncAsync(Ct);
        var node = await a.ResolvePathAsync("/notes.txt");
        Assert.True((await a.StatAsync(node)).HasVersionConflict);
        Assert.True((await b.StatAsync(node)).HasVersionConflict);
        var versions = await a.VersionsAsync(node);
        Assert.Equal(3, versions.Count);
        await a.ResolveConflictAsync(node, versions.First(v => v.Conflict).Id);
        await b.SyncAsync(Ct);
        Assert.False((await b.StatAsync(node)).HasVersionConflict);
        var output = Path.Combine(TempDir("out"), "n.txt");
        await b.ExportFileAsync(node, output, cancellationToken: Ct);
        var text = await System.IO.File.ReadAllTextAsync(output, Ct);
        Assert.True(text is "from A" or "from B", text);
    }

    [Fact]
    public async Task Explorer_save_from_a_stale_version_becomes_a_conflict()
    {
        // What the Cloud Files provider does: Explorer edited version v1 while another device added v2 and the
        // change synced. The other device also renamed the file and created a new one under the old name: the save
        // must still reach the original node.
        var root = TempDir("vault");
        using var a = (await Device(root, "Explorer").CreateAsync("F", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        using var b = await Device(root, "Other PC").UnlockAsync(new Credential.Password("password-1"), Ct);
        var node = await a.ImportFileAsync(File("v1"), "", "report.txt", cancellationToken: Ct);
        var v1 = (await a.StatAsync(node)).Version;
        await b.SyncAsync(Ct);
        await b.ImportFileAsync(File("from B"), "", "report.txt", OnConflict.NewVersion, Ct);
        await b.RenameAsync(node, "renamed.txt");
        var other = await b.ImportFileAsync(File("unrelated"), "", "report.txt", cancellationToken: Ct);
        await a.SyncAsync(Ct);
        await a.ImportVersionAsync(File("from Explorer"), node, v1, Ct);
        await b.SyncAsync(Ct);
        Assert.True((await b.StatAsync(node)).HasVersionConflict);
        Assert.Single(await b.VersionsAsync(other));
    }

    [Fact]
    public async Task Repeated_Explorer_saves_keep_the_uploaded_revision_as_the_base()
    {
        var root = TempDir("vault");
        using var a = (await Device(root, "Explorer").CreateAsync("F", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        using var b = await Device(root, "Other PC").UnlockAsync(new Credential.Password("password-1"), Ct);
        var initial = await a.ImportFileWithIdsAsync(File("initial"), "", "notes", cancellationToken: Ct);
        Assert.NotNull(initial);
        var node = initial.Node;
        Assert.Equal((await a.StatAsync(node)).Version, initial.Version);
        Assert.Null(await a.ImportFileWithIdsAsync(File("ignored"), "", "notes", OnConflict.Skip, Ct));
        var saved = await a.ImportVersionWithIdsAsync(File("first save"), node, initial.Version, Ct);
        Assert.Equal(node, saved.Node);
        Assert.Equal((await a.StatAsync(node)).Version, saved.Version);
        await b.SyncAsync(Ct);
        await b.ImportVersionAsync(File("from B"), node, saved.Version, Ct);
        await a.SyncAsync(Ct);

        await a.ImportVersionWithIdsAsync(File("second save"), saved.Node, saved.Version, Ct);
        await a.SetSettingAsync("versions.max_count", 1UL);
        await a.MaintenanceAsync(Ct);
        var conflict = Assert.Single(await a.VersionsAsync(node), v => v.Conflict);
        var output = Path.Combine(TempDir("out"), "other");
        await a.ExportFileAsync(node, output, conflict.Id, Ct);
        Assert.Equal("from B", await System.IO.File.ReadAllTextAsync(output, Ct));
    }

    [Fact]
    public async Task Locking_does_not_wait_for_a_running_import()
    {
        var root = TempDir("vault");
        var (v, _, _) = await Device(root, "PC").CreateAsync("L", "password-1", recoveryKey: false, cancellationToken: Ct);
        var big = File(RandomNumberGenerator.GetBytes(64 * 1024 * 1024));
        var import = v.ImportFileAsync(big, "", "big.bin", cancellationToken: Ct);
        await Task.Delay(100, Ct);
        var sw = Stopwatch.StartNew();
        v.Lock();
        Assert.True(sw.ElapsedMilliseconds < 50, $"locking took {sw.ElapsedMilliseconds} ms");
        Assert.True(v.IsLocked);
        // The running import finishes on its handle (freed only afterwards); new calls are refused.
        Assert.NotEmpty(await import);
        var e = await Assert.ThrowsAsync<SealDriveException>(() => v.ListAsync());
        Assert.Equal("Locked", e.Code);
    }

    [Fact]
    public async Task Recycle_bin_restore_and_empty()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC").CreateAsync("T", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var f = await v.CreateFolderAsync("", "Folder");
        var x = await v.ImportFileAsync(File("x"), f, "x.txt", cancellationToken: Ct);
        await v.TrashAsync([f]);
        Assert.Empty(await v.ListAsync());
        Assert.Equal(["Folder"], (await v.ListTrashAsync()).Select(t => t.Name));
        await v.RestoreAsync(f);
        Assert.Equal([x], (await v.ListAsync(f)).Select(n => n.Id));
        await v.TrashAsync([x]);
        Assert.Equal(1, await v.EmptyTrashAsync());
        Assert.Empty(await v.ListTrashAsync());
        Assert.Empty(await v.ListAsync(f));
    }

    [Fact]
    public async Task Settings_slots_devices_and_stats()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC").CreateAsync("S", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        await v.SetSettingAsync("gc.grace_days", 7UL);
        Assert.Equal(7UL, (await v.SettingsAsync())["gc.grace_days"].GetUInt64());
        Assert.False((await v.SettingsAsync())["writes.verify"].GetBoolean());
        await v.SetSettingAsync("writes.verify", true);
        Assert.True((await v.SettingsAsync())["writes.verify"].GetBoolean());
        var slot = await v.AddPasswordSlotAsync("second-password", "Laptop");
        Assert.Contains(await v.KeySlotsAsync(), s => s.Id == slot && s.Label == "Laptop");
        var phrase = await v.AddRecoverySlotAsync();
        Assert.Equal(24, phrase.Split(' ').Length);
        Assert.Single(await v.DevicesAsync(), d => d.ThisDevice && d.Name == "PC");
        await v.ImportFileAsync(File("hello"), "", "h.txt", cancellationToken: Ct);
        Assert.Equal(1UL, (await v.StatsAsync()).Files);
        Assert.Single(await v.SearchAsync("h.t"));
        using var other = await Device(root, "PC 2").UnlockAsync(new Credential.Password("second-password"), Ct);
        Assert.Equal("S", await other.DisplayNameAsync());
    }

    [Fact]
    public async Task Rotating_the_master_key_revokes_old_unlock_methods()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC").CreateAsync("K", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var second = await v.AddPasswordSlotAsync("second-password");
        var bundle = await v.ExportKeyBundleAsync();
        await v.ImportFileAsync(File("kept"), "", "k.txt", cancellationToken: Ct);

        var r = await v.RotateMasterKeyAsync("password-3", recoveryKey: true, removeSlot: second);
        Assert.Null(r.Problem);
        Assert.Equal(2, r.Slots.Count);
        Assert.Equal(24, r.RecoveryKey!.Split(' ').Length);
        await v.MigrateAsync(Ct);

        await Assert.ThrowsAsync<SealDriveException>(() => Device(root, "PC 2").UnlockAsync(new Credential.Password("second-password"), Ct));
        await Assert.ThrowsAsync<SealDriveException>(() => Device(root, "PC 2").UnlockAsync(new Credential.Password("password-1"), Ct));
        await Assert.ThrowsAsync<SealDriveException>(() => Device(root, "PC").UnlockAsync(new Credential.KeyBundle(bundle), Ct));
        using var other = await Device(root, "PC 2").UnlockAsync(new Credential.Password("password-3"), Ct);
        Assert.Single(await other.ListAsync(), n => n.Name == "k.txt");
        using var recovered = await Device(root, "PC 3").UnlockAsync(new Credential.RecoveryKey(r.RecoveryKey), Ct);
    }

    [Fact]
    public async Task Errors_carry_stable_codes()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC").CreateAsync("E", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        await v.CreateFolderAsync("", "Docs");
        Assert.Equal("NameConflict", (await Assert.ThrowsAsync<SealDriveException>(() => v.CreateFolderAsync("", "docs"))).Code);
        Assert.Equal("NotFound", (await Assert.ThrowsAsync<SealDriveException>(() => v.ResolvePathAsync("/missing"))).Code);
        Assert.Equal("InvalidArgument", (await Assert.ThrowsAsync<SealDriveException>(() => v.CallAsync("no_such_method", cancellationToken: Ct))).Code);
        var missing = new Connection(new FolderStorage(Path.Combine(root, "nothing-here")), TempDir("state"), "PC");
        await Assert.ThrowsAsync<SealDriveException>(() => missing.ProbeAsync(Ct));
        Assert.False(string.IsNullOrEmpty(Connection.CoreVersion));
    }

    [Fact]
    public async Task A_rolled_back_storage_is_reported_until_accepted()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC").CreateAsync("R", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var backup = TempDir("backup");
        CopyTree(root, backup);
        await v.CreateFolderAsync("", "After");
        await v.CheckpointAsync();
        Assert.False((await v.SyncAsync(Ct)).RollbackSuspected);

        Directory.Delete(root, recursive: true);
        CopyTree(backup, root);
        var report = await v.SyncAsync(Ct);
        Assert.True(report.RollbackSuspected);
        Assert.False(report.NeedsReunlock);
        Assert.Equal("RollbackSuspected", (await Assert.ThrowsAsync<SealDriveException>(() => v.MaintenanceAsync(Ct))).Code);
        var check = await v.VerifyAsync(full: false);
        Assert.False(check.Full);
        Assert.True(check.RollbackSuspected);
        Assert.False(check.NeedsReunlock);

        await v.AcceptRollbackAsync();
        Assert.False((await v.SyncAsync(Ct)).RollbackSuspected);
        await v.MaintenanceAsync(Ct);
    }

    [Fact]
    public async Task A_vault_changed_by_a_newer_version_is_read_only()
    {
        var root = TempDir("vault");
        using var v = (await Device(root, "PC A").CreateAsync("N", "password-1", recoveryKey: false, cancellationToken: Ct)).Vault;
        var id = await v.ImportFileAsync(File("kept"), "", "a.txt", cancellationToken: Ct);
        using var other = await Device(root, "PC B").UnlockAsync(new Credential.Password("password-1"), Ct);
        string[] Logs() => Directory.GetFiles(Path.Combine(root, "logs"), "*", SearchOption.AllDirectories);
        var before = Logs();
        await other.CreateFolderAsync("", "From a newer version");
        var log = Assert.Single(Logs().Except(before));
        var content = await System.IO.File.ReadAllBytesAsync(log, Ct);
        content[4] = 2; // the version of the format
        await System.IO.File.WriteAllBytesAsync(log, content, Ct);

        Assert.True((await v.SyncAsync(Ct)).NeedsUpdate);
        var check = await v.VerifyAsync(full: false);
        Assert.True(check.NeedsUpdate);
        Assert.False(check.Ok);
        Assert.Equal("UpdateRequired", (await Assert.ThrowsAsync<SealDriveException>(() => v.CreateFolderAsync("", "x"))).Code);
        Assert.Equal("UpdateRequired", (await Assert.ThrowsAsync<SealDriveException>(() => v.MaintenanceAsync(Ct))).Code);
        var output = Path.Combine(TempDir("out"), "a.txt");
        await v.ExportFileAsync(id, output, cancellationToken: Ct);
        Assert.Equal("kept", await System.IO.File.ReadAllTextAsync(output, Ct));
        Assert.True(System.IO.File.Exists(log));
    }

    [Fact]
    public async Task A_vault_without_its_marker_is_identified_by_an_unlock_method()
    {
        var root = TempDir("vault");
        var (vault, phrase, _) = await Device(root, "PC A").CreateAsync("M", "password-1", recoveryKey: true, publicLabel: "Paperwork", cancellationToken: Ct);
        vault.Lock();
        var marker = Path.Combine(root, "sealdrive.json");
        System.IO.File.Delete(marker);

        var other = Device(root, "PC B");
        var info = await other.ProbeAsync(Ct);
        Assert.Null(info.VaultId);
        Assert.Equal("Paperwork", info.Label);
        Assert.Equal(2, info.Slots.Count);
        Assert.Equal("WrongCredentials", (await Assert.ThrowsAsync<SealDriveException>(() => other.IdentifyAsync(new Credential.Password("wrong"), Ct))).Code);
        Assert.Equal(vault.VaultId, await other.IdentifyAsync(new Credential.Password("password-1"), Ct));
        Assert.Equal(vault.VaultId, await other.IdentifyAsync(new Credential.RecoveryKey(phrase!), Ct));
        await Assert.ThrowsAsync<ArgumentException>(() => other.IdentifyAsync(new Credential.KeyBundle([1]), Ct));
        Assert.False(System.IO.File.Exists(marker));

        using var again = await other.UnlockAsync(new Credential.Password("password-1"), Ct);
        Assert.False((await again.SyncAsync(Ct)).MarkerMissing);
        Assert.False((await again.VerifyAsync(full: false)).MarkerMissing);
        Assert.Equal(vault.VaultId, (await other.ProbeAsync(Ct)).VaultId);

        // Lost while the vault is open: a check writes it again.
        System.IO.File.Delete(marker);
        Assert.True((await again.VerifyAsync(full: false)).Ok);
        Assert.True(System.IO.File.Exists(marker));
    }

    [Fact]
    public void New_secrets_are_checked()
    {
        Assert.False(PasswordStrength.Of("").Ok);
        var weak = PasswordStrength.Of("password1234");
        Assert.False(weak.Ok);
        Assert.NotNull(weak.Hint);
        var strong = PasswordStrength.Of("correct horse battery staple é");
        Assert.True(strong.Ok);
        Assert.InRange(strong.Score, 3, 4);

        var phrase = string.Join(' ', Enumerable.Range(1, 24).Select(i => $"word{i}"));
        for (var i = 0; i < 20; i++)
        {
            var check = new RecoveryPhraseCheck(phrase);
            Assert.Equal(3, check.Positions.Distinct().Count());
            Assert.True(check.Accepts([.. check.Positions.Select(p => $" Word{p} ")]));
            Assert.False(check.Accepts(["", "", ""]));
            Assert.False(check.Accepts([]));
            Assert.False(check.Accepts([.. check.Positions.Reverse().Select(p => $"word{p}")]));
        }
    }

    [Fact]
    public async Task Lost_unlock_methods_are_reported()
    {
        var root = TempDir("vault");
        var (vault, _, _) = await Device(root, "PC").CreateAsync("M", "password-1", recoveryKey: true, cancellationToken: Ct);
        using var v = vault;
        Assert.Null((await v.VerifyAsync(full: false)).UnlockMethodsMessage);
        var recovery = (await v.KeySlotsAsync()).Single(s => s.Kind == "recovery");
        System.IO.File.Delete(Path.Combine(root, "keys", $"{recovery.Id}.key"));
        var report = await v.VerifyAsync(full: false);
        Assert.False(report.Ok);
        Assert.Equal([$"recovery key ({recovery.Id})"], report.MissingUnlockMethods);
        Assert.Contains("recovery key", report.UnlockMethodsMessage);
        await v.ConfirmDateAsync();
    }

    private static void CopyTree(string from, string to)
    {
        foreach (var f in Directory.GetFiles(from, "*", SearchOption.AllDirectories))
        {
            var dest = Path.Combine(to, Path.GetRelativePath(from, f));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            System.IO.File.Copy(f, dest);
        }
    }
}
