using System.Diagnostics;
using System.Security.Cryptography;
using SealDrive.Kit;
using SealDrive.Windows.CloudFiles;

namespace SealDrive.Windows.Tests;

/// <summary>
/// The File Explorer integration end to end on a real Cloud Files sync root: a folder vault, the provider on one
/// device, and a second device writing to the same vault as another computer would.
/// </summary>
public sealed class SyncProviderTests : IAsyncLifetime
{
    private readonly List<string> _dirs = [];
    private readonly List<string> _diagnostics = [];
    private string _vaultDir = "";
    private string _root = "";
    private string _scratch = "";
    private Vault _local = null!;
    private Vault _remote = null!;
    private VaultSyncProvider _provider = null!;

    static SyncProviderTests()
    {
        Environment.SetEnvironmentVariable("SEALDRIVE_INSECURE_TEST_KDF", "1");
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _vaultDir = TempDir("vault");
        (_remote, _, _) = await new Connection(new FolderStorage(_vaultDir), TempDir("state"), "Other PC").CreateAsync("Docs", "password-1", cancellationToken: Ct);
        _local = await new Connection(new FolderStorage(_vaultDir), TempDir("state"), "This PC").UnlockAsync(new Credential.Password("password-1"), Ct);
        _root = Path.Combine(TempDir("root"), "Docs");
        SyncRoot.Register(_root, _local.VaultId, "Docs", shell: false);
        _provider = new VaultSyncProvider(_local, _root, _scratch = TempDir("scratch")) { PollInterval = TimeSpan.FromHours(1) };
        _provider.Trace += m =>
        {
            lock (_diagnostics)
            {
                _diagnostics.Add("  trace: " + m);
            }
        };
        _provider.Diagnostic += m =>
        {
            lock (_diagnostics)
            {
                _diagnostics.Add(m);
            }
        };
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        lock (_diagnostics)
        {
            TestContext.Current.TestOutputHelper?.WriteLine("Provider log:" + Environment.NewLine + string.Join(Environment.NewLine, _diagnostics));
        }
        SyncRoot.Unregister(_root, _local.VaultId);
        _local.Lock();
        _remote.Lock();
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
        // A space and a non-ASCII character, like real user paths.
        var d = Path.Combine(Path.GetTempPath(), $"cs {name} é-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        _dirs.Add(d);
        return d;
    }

    private string Source(byte[] content)
    {
        var p = Path.Combine(TempDir("src"), "f.bin");
        File.WriteAllBytes(p, content);
        return p;
    }

    private async Task<string> RemoteWriteAsync(string parent, string name, byte[] content)
    {
        var id = await _remote.ImportFileAsync(Source(content), parent, name, OnConflict.NewVersion, Ct);
        await _remote.SyncAsync(Ct);
        return id;
    }

    private async Task<byte[]> RemoteReadAsync(string path)
    {
        await _remote.SyncAsync(Ct);
        var id = await _remote.ResolvePathAsync(path);
        var output = Path.Combine(TempDir("out"), "f.bin");
        await _remote.ExportFileAsync(id, output, cancellationToken: Ct);
        return await File.ReadAllBytesAsync(output, Ct);
    }

    /// <summary>
    /// Runs .NET file calls in another process, as File Explorer or an application would: Windows does not notify a
    /// sync provider of the changes its own process makes, so the test process cannot play the user.
    /// </summary>
    private static async Task UserAsync(string script)
    {
        var psi = new ProcessStartInfo("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes("$ErrorActionPreference = 'Stop'; " + script))])
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        using var p = Process.Start(psi)!;
        var error = await p.StandardError.ReadToEndAsync(Ct);
        await p.WaitForExitAsync(Ct);
        Assert.True(p.ExitCode == 0, $"{script}: {error}");
    }

    private static string Q(string path) => "'" + path.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static Task UserDeleteFileAsync(string path) => UserAsync($"[IO.File]::Delete({Q(path)})");

    private static Task UserDeleteFolderAsync(string path) => UserAsync($"[IO.Directory]::Delete({Q(path)}, $true)");

    private static Task UserMoveFileAsync(string from, string to) => UserAsync($"[IO.File]::Move({Q(from)}, {Q(to)})");

    private static Task UserMoveFolderAsync(string from, string to) => UserAsync($"[IO.Directory]::Move({Q(from)}, {Q(to)})");

    private static Task UserWriteAsync(string path, string text) => UserAsync($"[IO.File]::WriteAllText({Q(path)}, {Q(text)})");

    private static LocalEntry Entry(string path) =>
        CloudFilesApi.List(Path.GetDirectoryName(path)!).Single(e => e.Name == Path.GetFileName(path));

    private string Diagnostics()
    {
        lock (_diagnostics)
        {
            return string.Join(Environment.NewLine, _diagnostics.Where(d => !d.StartsWith("  trace: ", StringComparison.Ordinal)));
        }
    }

    /// <summary>Waits until a local change made in this test is past the provider's settle time, then runs a cycle.</summary>
    private async Task SyncAfterLocalChangeAsync()
    {
        await Task.Delay(TimeSpan.FromSeconds(1.2), Ct);
        await _provider.SyncNowAsync();
    }

    [Fact]
    public async Task Vault_files_appear_as_placeholders_and_download_when_opened()
    {
        var content = RandomNumberGenerator.GetBytes(3_500_000);
        var folder = await _remote.CreateFolderAsync("", "Reports");
        await RemoteWriteAsync(folder, "big.bin", content);
        await RemoteWriteAsync("", "note.txt", "hello"u8.ToArray());

        await _provider.StartAsync();

        var big = Path.Combine(_root, "Reports", "big.bin");
        var entry = Entry(big);
        Assert.True(entry.IsPlaceholder);
        Assert.True(entry.IsDehydrated, "nothing is downloaded until a file is opened");
        Assert.Equal(content.Length, entry.Size);
        Assert.Equal(content, await File.ReadAllBytesAsync(big, Ct));
        Assert.False(Entry(big).IsDehydrated);
        Assert.Equal("hello", await File.ReadAllTextAsync(Path.Combine(_root, "note.txt"), Ct));
        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task Polling_finds_a_file_created_before_the_watcher_started()
    {
        await using var provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromMilliseconds(250) };
        var scanned = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = true;
        provider.CycleCompleted += () =>
        {
            if (first)
            {
                first = false;
                var path = Path.Combine(_root, "missed.txt");
                File.WriteAllText(path, "created during startup");
                File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(-1));
            }
            else
            {
                scanned.TrySetResult();
            }
        };
        await provider.StartAsync();
        await scanned.Task.WaitAsync(TimeSpan.FromSeconds(15), Ct);
        Assert.Equal("created during startup"u8.ToArray(), await RemoteReadAsync("/missed.txt"));
    }

    [Fact]
    public async Task An_idle_vault_is_not_scanned()
    {
        await RemoteWriteAsync("", "a.txt", "a"u8.ToArray());
        await using var provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromMilliseconds(200) };
        var (scans, cycles) = (0, 0);
        provider.Trace += m => Interlocked.Add(ref scans, m.StartsWith("upload scan", StringComparison.Ordinal) ? 1 : 0);
        provider.CycleCompleted += () => Interlocked.Increment(ref cycles);
        await provider.StartAsync();
        await Task.Delay(TimeSpan.FromSeconds(4), Ct); // the events of the first cycle itself
        var (scansBefore, cyclesBefore) = (Volatile.Read(ref scans), Volatile.Read(ref cycles));
        await Task.Delay(TimeSpan.FromSeconds(2), Ct);
        Assert.True(Volatile.Read(ref cycles) >= cyclesBefore + 3, "it still syncs with other devices");
        Assert.Equal(scansBefore, Volatile.Read(ref scans));

        // Changes on both sides are still found, without asking for a cycle.
        await RemoteWriteAsync("", "theirs.txt", "theirs"u8.ToArray());
        await WaitAsync(() => File.Exists(Path.Combine(_root, "theirs.txt")));
        await UserWriteAsync(Path.Combine(_root, "mine.txt"), "mine");
        await WaitAsync(() => Entry(Path.Combine(_root, "mine.txt")) is { IsPlaceholder: true, InSync: true });
        Assert.Equal("mine"u8.ToArray(), await RemoteReadAsync("/mine.txt"));
    }

    [Fact]
    public async Task A_change_that_was_not_reported_is_found_by_the_full_scan()
    {
        await using var provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromMilliseconds(200), FullScanInterval = TimeSpan.FromSeconds(1) };
        var scans = 0;
        await RemoteWriteAsync("", "a.txt", "a"u8.ToArray());
        provider.Trace += m => Interlocked.Add(ref scans, m.StartsWith("upload scan", StringComparison.Ordinal) ? 1 : 0);
        await provider.StartAsync();
        await Task.Delay(TimeSpan.FromSeconds(4), Ct);
        var before = Volatile.Read(ref scans);
        await WaitAsync(() => Volatile.Read(ref scans) >= before + 2);
    }

    /// <summary>The loop goes on after any error, and the user can see that syncing fails.</summary>
    [Fact]
    public async Task Syncing_goes_on_after_an_unexpected_error()
    {
        await using var provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromMilliseconds(200) };
        await provider.StartAsync();
        var failures = 0;
        provider.CycleCompleted += () =>
        {
            if (Interlocked.Increment(ref failures) <= 3)
            {
                throw new InvalidOperationException("unexpected");
            }
        };
        await WaitAsync(() => Volatile.Read(ref failures) > 3);
        await UserWriteAsync(Path.Combine(_root, "after.txt"), "after");
        await WaitAsync(() => Entry(Path.Combine(_root, "after.txt")) is { IsPlaceholder: true, InSync: true });
        Assert.Null(provider.SyncProblem);

        // The storage can't be reached, then it can again.
        Directory.Move(_vaultDir, _vaultDir + " offline");
        await WaitAsync(() => provider.SyncProblem is not null);
        Assert.IsType<SealDriveException>(provider.SyncProblem!.Error);
        Directory.Move(_vaultDir + " offline", _vaultDir);
        await WaitAsync(() => provider.SyncProblem is null);
    }

    [Fact]
    public async Task Problems_are_logged_without_the_names_of_the_files()
    {
        var id = await RemoteWriteAsync("", "divorce.docx", "secret"u8.ToArray());
        await _provider.StartAsync();
        Directory.Move(_vaultDir, _vaultDir + " offline");
        await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllBytesAsync(Path.Combine(_root, "divorce.docx"), Ct));
        await File.WriteAllTextAsync(Path.Combine(_root, "lawyer.txt"), "new", Ct);
        await Task.Delay(TimeSpan.FromSeconds(1.2), Ct);
        await Assert.ThrowsAnyAsync<Exception>(_provider.SyncNowAsync);
        Directory.Move(_vaultDir + " offline", _vaultDir);

        Assert.Contains($"download {id}: ", Diagnostics(), StringComparison.Ordinal);
        Assert.Contains("upload an item that is not in the vault: ", Diagnostics(), StringComparison.Ordinal);
        Assert.DoesNotContain("divorce", Diagnostics(), StringComparison.Ordinal);
        Assert.DoesNotContain("lawyer", Diagnostics(), StringComparison.Ordinal);
        Assert.DoesNotContain(_root, Diagnostics(), StringComparison.Ordinal);
    }

    /// <summary>Placeholders are created in batches: one that can't be created doesn't stop the others.</summary>
    [Fact]
    public async Task Many_files_are_shown_even_if_one_of_them_cannot_be()
    {
        var folder = await _remote.CreateFolderAsync("", "Many");
        for (var i = 0; i < 600; i++)
        {
            await _remote.CreateFolderAsync(folder, $"folder {i}");
        }

        await RemoteWriteAsync(await _remote.ResolvePathAsync("/Many/folder 599"), "in.txt", "in"u8.ToArray());
        await _provider.StartAsync();
        Assert.Equal(600, Names(Path.Combine(_root, "Many")).Length);
        Assert.Equal("in", await File.ReadAllTextAsync(Path.Combine(_root, "Many", "folder 599", "in.txt"), Ct));

        NewPlaceholder New(string name) => new(name, new PlaceholderIdentity(folder, ""), CloudFilesApi.Metadata(true, 0, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), IsDirectory: true);
        var results = CloudFilesApi.CreatePlaceholders(Path.Combine(_root, "Many"), [New("x"), New("folder 1"), New("y")]);
        Assert.Equal([true, false, true], results.Select(r => r.Succeeded));
        results = CloudFilesApi.CreatePlaceholders(Path.Combine(_root, "missing"), [New("x"), New("y")]);
        Assert.Equal([false, false], results.Select(r => r.Succeeded));
    }

    /// <summary>A file that changed since it was checked must not be marked as uploaded.</summary>
    [Fact]
    public async Task A_file_changed_meanwhile_is_not_marked_in_sync()
    {
        await RemoteWriteAsync("", "a.txt", "v1"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "a.txt");
        using var h = CloudFilesApi.OpenToMark(path);
        // Not from the listing of the folder, which can be late while the file is open.
        (bool InSync, bool IsDehydrated) State() => (CloudFilesApi.GetPlaceholderInfo(h)!.Value.InSync, CloudFilesApi.IsDehydrated(File.GetAttributes(h)));

        // Another date or size, although its content is still not here.
        Assert.False(CloudFilesApi.SetInSyncWithoutContent(h, () => false, path));
        Assert.Equal((false, true), State());
        Assert.True(CloudFilesApi.SetInSyncWithoutContent(h, () => true, path));
        Assert.Equal((true, true), State());

        // Written to, with the same size: that brings its content here.
        await UserAsync($"$f = [IO.File]::Open({Q(path)}, 'Open', 'Write', 'ReadWrite'); $f.WriteByte(88); $f.Close()");
        Assert.False(CloudFilesApi.SetInSyncWithoutContent(h, () => true, path));
        Assert.Equal((false, false), State());
    }

    private static async Task WaitAsync(Func<bool> condition)
    {
        for (var i = 0; !condition(); i++)
        {
            Assert.True(i < 300, "nothing happened in 30 seconds");
            await Task.Delay(100, Ct);
        }
    }

    [Fact]
    public async Task New_local_files_and_folders_are_uploaded()
    {
        await _provider.StartAsync();
        var folder = Directory.CreateDirectory(Path.Combine(_root, "New folder", "Sub")).FullName;
        var content = RandomNumberGenerator.GetBytes(200_000);
        await File.WriteAllBytesAsync(Path.Combine(folder, "a.bin"), content, Ct);
        await File.WriteAllTextAsync(Path.Combine(_root, "top.txt"), "top", Ct);

        await SyncAfterLocalChangeAsync();

        Assert.Equal(content, await RemoteReadAsync("/New folder/Sub/a.bin"));
        Assert.Equal("top"u8.ToArray(), await RemoteReadAsync("/top.txt"));
        var entry = Entry(Path.Combine(folder, "a.bin"));
        Assert.True(entry.IsPlaceholder && entry.InSync, Diagnostics());
    }

    [Fact]
    public async Task Local_edits_become_new_versions()
    {
        await RemoteWriteAsync("", "doc.txt", "v1"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "doc.txt");
        Assert.Equal("v1", await File.ReadAllTextAsync(path, Ct));

        // Overwriting (truncate and write) replaces the placeholder with a plain file, as most applications' saves do.
        await UserWriteAsync(path, "version two");
        await SyncAfterLocalChangeAsync();

        Assert.Equal("version two"u8.ToArray(), await RemoteReadAsync("/doc.txt"));
        Assert.Equal(2, (await _remote.VersionsAsync(await _remote.ResolvePathAsync("/doc.txt"))).Count);
        Assert.Single(await _remote.ListAsync());
        Assert.True(Entry(path).InSync, Diagnostics());
    }

    [Fact]
    public async Task Deleting_moves_to_the_vault_recycle_bin()
    {
        await RemoteWriteAsync("", "old.txt", "old"u8.ToArray());
        var folder = await _remote.CreateFolderAsync("", "Old folder");
        await RemoteWriteAsync(folder, "inner.txt", "inner"u8.ToArray());
        await _provider.StartAsync();

        await UserDeleteFileAsync(Path.Combine(_root, "old.txt"));
        await UserAsync($"cmd.exe /c rd /s /q {Q(Path.Combine(_root, "Old folder")).Replace('\'', '"')}");

        await _remote.SyncAsync(Ct);
        var trash = await _remote.ListTrashAsync();
        Assert.Contains(trash, t => t.Name == "old.txt");
        Assert.Contains(trash, t => t.Name == "Old folder");
        Assert.Empty(await _remote.ListAsync());
    }

    [Fact]
    public async Task Renames_and_moves_are_applied_to_the_vault()
    {
        var id = await RemoteWriteAsync("", "a.txt", "a"u8.ToArray());
        await _remote.CreateFolderAsync("", "Target");
        await _provider.StartAsync();

        await UserMoveFileAsync(Path.Combine(_root, "a.txt"), Path.Combine(_root, "renamed.txt"));
        await UserMoveFileAsync(Path.Combine(_root, "renamed.txt"), Path.Combine(_root, "Target", "moved.txt"));
        await UserMoveFolderAsync(Path.Combine(_root, "Target"), Path.Combine(_root, "Target 2"));

        await _remote.SyncAsync(Ct);
        Assert.Equal(id, await _remote.ResolvePathAsync("/Target 2/moved.txt"));
        Assert.Equal("a"u8.ToArray(), await RemoteReadAsync("/Target 2/moved.txt"));
    }

    [Fact]
    public async Task Changes_from_another_device_update_the_folder()
    {
        var keep = await RemoteWriteAsync("", "keep.txt", "v1"u8.ToArray());
        var rename = await RemoteWriteAsync("", "rename-me.txt", "r"u8.ToArray());
        var delete = await RemoteWriteAsync("", "delete-me.txt", "d"u8.ToArray());
        await _provider.StartAsync();
        var keepPath = Path.Combine(_root, "keep.txt");
        Assert.Equal("v1", await File.ReadAllTextAsync(keepPath, Ct)); // downloaded

        await _remote.ImportVersionAsync(Source("version 2"u8.ToArray()), keep, null, Ct);
        await _remote.RenameAsync(rename, "renamed.txt");
        await _remote.TrashAsync([delete]);
        await RemoteWriteAsync("", "new.txt", "new"u8.ToArray());
        await _provider.SyncNowAsync();

        Assert.True(Entry(keepPath).IsDehydrated, "the outdated local copy is removed");
        Assert.Equal("version 2", await File.ReadAllTextAsync(keepPath, Ct));
        Assert.False(File.Exists(Path.Combine(_root, "rename-me.txt")));
        Assert.Equal("r", await File.ReadAllTextAsync(Path.Combine(_root, "renamed.txt"), Ct));
        Assert.False(File.Exists(Path.Combine(_root, "delete-me.txt")));
        Assert.Equal("new", await File.ReadAllTextAsync(Path.Combine(_root, "new.txt"), Ct));
        await _remote.SyncAsync(Ct);
        // Only the file deleted on the other device: the provider's own changes (renaming, removing a placeholder)
        // are not sent back to the vault.
        Assert.Equal(["delete-me.txt"], (await _remote.ListTrashAsync()).Select(t => t.Name).ToArray());
    }

    [Fact]
    public async Task Same_name_created_on_two_devices_keeps_both()
    {
        await _provider.StartAsync();
        await File.WriteAllTextAsync(Path.Combine(_root, "report.txt"), "local", Ct);
        await RemoteWriteAsync("", "report.txt", "remote"u8.ToArray());

        await SyncAfterLocalChangeAsync();
        await _provider.SyncNowAsync();

        // Created on both devices before they synced: the vault keeps both and shows one under a conflict name. If a cycle in
        // the background got the other one before this one was old enough to be uploaded, this one is "report (1).txt".
        var names = (await _local.ListAsync()).Select(n => n.Name).Order().ToArray();
        Assert.Equal(2, names.Length);
        Assert.Contains("report.txt", names);
        Assert.Contains(names, n => n == "report (1).txt" || n.StartsWith("report (conflict ", StringComparison.Ordinal));
        var local = Directory.GetFiles(_root).Select(Path.GetFileName).Order().ToArray();
        Assert.Equal(names, local);
        var texts = await Task.WhenAll(local.Select(n => File.ReadAllTextAsync(Path.Combine(_root, n!), Ct)));
        Assert.Equal(["local", "remote"], texts.Order().ToArray());
    }

    [Fact]
    public async Task Concurrent_edit_on_two_devices_becomes_a_version_conflict()
    {
        var id = await RemoteWriteAsync("", "shared.txt", "base"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "shared.txt");
        Assert.Equal("base", await File.ReadAllTextAsync(path, Ct));

        // Both devices edit the same version before seeing each other's edit. (The other order, where this PC has
        // already received the remote edit when the file is overwritten, is a plain new version: nothing to resolve.)
        var baseVersion = (await _remote.StatAsync(id)).Version;
        await UserWriteAsync(path, "local edit");
        await _remote.ImportVersionAsync(Source("remote edit"u8.ToArray()), id, baseVersion, Ct);
        await SyncAfterLocalChangeAsync();

        await _remote.SyncAsync(Ct);
        var node = await _remote.StatAsync(id);
        Assert.True(node.Flags.HasFlag(NodeConditions.VersionConflict), "neither edit silently replaces the other");
        Assert.Equal(3, (await _remote.VersionsAsync(id)).Count);
    }

    [Fact]
    public async Task Stopping_removes_local_copies_and_keeps_placeholders()
    {
        await RemoteWriteAsync("", "secret.txt", "secret"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "secret.txt");
        Assert.Equal("secret", await File.ReadAllTextAsync(path, Ct));
        Assert.False(Entry(path).IsDehydrated);

        await _provider.StopAsync(removeLocalCopies: true);

        // Disconnected, directory listings no longer report placeholder states: ask the file itself.
        const FileAttributes recallOnDataAccess = (FileAttributes)0x400000;
        Assert.True(File.GetAttributes(path).HasFlag(recallOnDataAccess), "the decrypted content is gone from the disk");
        Assert.Equal(6, new FileInfo(path).Length);
        Assert.NotNull(CloudFilesApi.GetPlaceholderInfo(path)?.Identity);
        // No provider: opening it fails instead of returning plaintext.
        Assert.ThrowsAny<IOException>(() => File.ReadAllBytes(path));
    }

    [Fact]
    public async Task Names_from_another_device_cannot_leave_the_folder()
    {
        const string escaping = @"..\escaped.txt";
        var opened = await RemoteWriteAsync("", "opened.txt", "opened"u8.ToArray());
        await RemoteWriteAsync("", "never-opened.txt", "other"u8.ToArray());
        var folder = await _remote.CreateFolderAsync("", "Sub");
        var nested = await RemoteWriteAsync(folder, "nested.txt", "nested"u8.ToArray());
        await _provider.StartAsync();
        Assert.Equal("opened", await File.ReadAllTextAsync(Path.Combine(_root, "opened.txt"), Ct));

        await _remote.RenameAsync(opened, escaping);
        await _remote.RenameAsync(nested, escaping);
        await _remote.RenameAsync(await _remote.ResolvePathAsync("/never-opened.txt"), @"..\escaped2.txt");
        await RemoteWriteAsync("", @"..\escaped3.txt", "new"u8.ToArray());
        await _provider.SyncNowAsync();
        await _provider.SyncNowAsync();

        Assert.Equal([_root], Directory.GetFileSystemEntries(Path.GetDirectoryName(_root)!));
        Assert.Equal([".._escaped.txt", ".._escaped2.txt", ".._escaped3.txt", "Sub"], Names(_root));
        Assert.Equal([".._escaped.txt"], Names(Path.Combine(_root, "Sub")));
        Assert.Equal("opened", await File.ReadAllTextAsync(Path.Combine(_root, ".._escaped.txt"), Ct));
        Assert.Equal(Path.Combine(_root, "Sub", ".._escaped.txt"), await _provider.LocalPathAsync(nested));
        // The name shown here is not sent back to the vault.
        await _remote.SyncAsync(Ct);
        Assert.Equal(escaping, (await _remote.StatAsync(opened)).Name);
    }

    [Fact]
    public async Task Names_windows_cannot_create_are_shown_differently_and_keep_their_vault_name()
    {
        var question = await RemoteWriteAsync("", "a?b.txt", "question"u8.ToArray());
        await RemoteWriteAsync("", "a:b.txt", "colon"u8.ToArray());
        await RemoteWriteAsync("", "a_b.txt", "plain"u8.ToArray());
        await RemoteWriteAsync("", "CON", "device"u8.ToArray());
        await RemoteWriteAsync("", "desktop.ini", "ignored"u8.ToArray());
        var target = await _remote.CreateFolderAsync("", "Target");
        await _remote.SyncAsync(Ct);
        await _provider.StartAsync();
        await _provider.SyncNowAsync();

        Assert.Equal(["Target", "_CON", "a_b (1).txt", "a_b (2).txt", "a_b.txt"], Names(_root));
        Assert.Equal("plain", await File.ReadAllTextAsync(Path.Combine(_root, "a_b.txt"), Ct));
        var path = await _provider.LocalPathAsync(question);
        Assert.Equal("question", await File.ReadAllTextAsync(path, Ct));

        // Edited, then moved by the user: the vault item keeps its name.
        await UserWriteAsync(path, "edited");
        await SyncAfterLocalChangeAsync();
        await UserMoveFileAsync(path, Path.Combine(_root, "Target", Path.GetFileName(path)));
        await _remote.SyncAsync(Ct);
        var node = await _remote.StatAsync(question);
        Assert.Equal(("a?b.txt", target), (node.Name, node.Parent));
        Assert.Equal("edited"u8.ToArray(), await RemoteReadAsync("/Target/a?b.txt"));

        await _provider.StopAsync(removeLocalCopies: true);
        AssertNoLocalCopies(_root);
    }

    [Fact]
    public async Task A_file_kept_open_is_uploaded_once()
    {
        _provider.BusyTime = TimeSpan.Zero;
        await _provider.StartAsync();
        var path = Path.Combine(_root, "report.docx");
        await File.WriteAllTextAsync(path, "draft", Ct);
        string node;

        // Like Word: others can read the file, but not write to it (nor mark it as uploaded).
        await using (var word = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
        {
            await SyncThreeTimesAsync();
            await _remote.SyncAsync(Ct);
            node = Assert.Single(await _remote.ListAsync()).Id;
            Assert.Single(await _remote.VersionsAsync(node));
            Assert.Equal(["report.docx"], Names(_root));

            await SaveAsync(word, "draft 2");
            await SyncThreeTimesAsync();
            Assert.Equal("draft 2"u8.ToArray(), await RemoteReadAsync("/report.docx"));
            Assert.Equal(2, (await _remote.VersionsAsync(node)).Count);
        }

        await SyncAfterLocalChangeAsync();
        Assert.True(Entry(path) is { IsPlaceholder: true, InSync: true });

        // The same once the file is a placeholder.
        await using (var word = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
        {
            await SaveAsync(word, "draft 3");
            await SyncThreeTimesAsync();
            await SaveAsync(word, "draft 4");
            await SyncThreeTimesAsync();
            Assert.Equal("draft 4"u8.ToArray(), await RemoteReadAsync("/report.docx"));
        }

        await SyncThreeTimesAsync();
        await _remote.SyncAsync(Ct);
        Assert.Equal(node, Assert.Single(await _remote.ListAsync()).Id);
        var versions = await _remote.VersionsAsync(node);
        Assert.Equal(4, versions.Count);
        Assert.DoesNotContain(versions, v => v.Conflict);
        Assert.True(Entry(path) is { IsPlaceholder: true, InSync: true });

        async Task SaveAsync(FileStream f, string text)
        {
            f.Position = 0;
            f.SetLength(0);
            await f.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text), Ct);
            f.Flush(flushToDisk: true);
        }

        async Task SyncThreeTimesAsync()
        {
            await SyncAfterLocalChangeAsync();
            await _provider.SyncNowAsync();
            await _provider.SyncNowAsync();
        }
    }

    /// <summary>The date and size can stay the same: the content tells that the vault doesn't have the last change.</summary>
    [Fact]
    public async Task A_change_that_keeps_the_date_and_size_of_a_file_kept_open_is_uploaded()
    {
        _provider.BusyTime = TimeSpan.Zero;
        await _provider.StartAsync();
        var path = Path.Combine(_root, "report.docx");
        await File.WriteAllTextAsync(path, "draft", Ct);
        await using (var word = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
        {
            await SyncAfterLocalChangeAsync();
            await _provider.SyncNowAsync();
            Assert.Equal("draft"u8.ToArray(), await RemoteReadAsync("/report.docx"));

            var date = File.GetLastWriteTimeUtc(word.SafeFileHandle);
            await word.WriteAsync("final"u8.ToArray(), Ct);
            word.Flush(flushToDisk: true);
            File.SetLastWriteTimeUtc(word.SafeFileHandle, date);
        }

        await SyncAfterLocalChangeAsync();
        await _provider.SyncNowAsync();
        Assert.Equal("final"u8.ToArray(), await RemoteReadAsync("/report.docx"));
        Assert.True(Entry(path) is { IsPlaceholder: true, InSync: true }, Diagnostics());
    }

    [Fact]
    public async Task A_new_file_does_not_replace_the_one_that_was_there_before_its_folder_was_renamed()
    {
        foreach (var name in new[] { "Renamed", "Moved", "Deleted", "Renamed elsewhere", "Deleted elsewhere" })
        {
            var folder = await _remote.CreateFolderAsync("", name);
            await RemoteWriteAsync(folder, "x.txt", "old"u8.ToArray());
        }

        await _remote.CreateFolderAsync("", "Target");
        await _remote.SyncAsync(Ct);
        await _provider.StartAsync();
        await UserMoveFolderAsync(Path.Combine(_root, "Renamed"), Path.Combine(_root, "Renamed 2"));
        await UserMoveFolderAsync(Path.Combine(_root, "Moved"), Path.Combine(_root, "Target", "Moved"));
        await UserDeleteFileAsync(Path.Combine(_root, "Deleted", "x.txt"));
        await UserDeleteFolderAsync(Path.Combine(_root, "Deleted"));
        await _remote.SyncAsync(Ct);
        await _remote.RenameAsync(await _remote.ResolvePathAsync("/Renamed elsewhere"), "Renamed elsewhere 2");
        var deleted = await _remote.ResolvePathAsync("/Deleted elsewhere/x.txt");
        await _remote.TrashAsync([await _remote.ResolvePathAsync("/Deleted elsewhere")]);
        await _remote.SyncAsync(Ct);
        await SyncAfterLocalChangeAsync();

        string[] again = ["Renamed", "Moved", "Deleted", "Renamed elsewhere", "Deleted elsewhere"];
        foreach (var name in again)
        {
            Directory.CreateDirectory(Path.Combine(_root, name));
            await File.WriteAllTextAsync(Path.Combine(_root, name, "x.txt"), "new", Ct);
        }

        await SyncAfterLocalChangeAsync();
        await _provider.SyncNowAsync();

        foreach (var name in again)
        {
            Assert.Equal("new"u8.ToArray(), await RemoteReadAsync($"/{name}/x.txt"));
            Assert.Equal(["x.txt"], Names(Path.Combine(_root, name)));
        }

        foreach (var name in new[] { "Renamed 2", "Target/Moved", "Renamed elsewhere 2" })
        {
            Assert.Equal("old"u8.ToArray(), await RemoteReadAsync($"/{name}/x.txt"));
            Assert.Single(await _remote.VersionsAsync(await _remote.ResolvePathAsync($"/{name}/x.txt")));
        }

        Assert.Single(await _remote.VersionsAsync(deleted));
    }

    [Fact]
    public async Task Files_saved_just_before_stopping_are_uploaded_and_removed()
    {
        await RemoteWriteAsync("", "edited.txt", "old"u8.ToArray());
        await _provider.StartAsync();
        await UserWriteAsync(Path.Combine(_root, "edited.txt"), "edited");
        await File.WriteAllTextAsync(Path.Combine(_root, "new.txt"), "new", Ct);

        await _provider.StopAsync(removeLocalCopies: true);

        AssertNoLocalCopies(_root);
        Assert.Equal("edited"u8.ToArray(), await RemoteReadAsync("/edited.txt"));
        Assert.Equal("new"u8.ToArray(), await RemoteReadAsync("/new.txt"));
    }

    [Fact]
    public async Task Files_dated_in_the_future_are_uploaded()
    {
        await _provider.StartAsync();
        var photo = Path.Combine(_root, "photo.jpg");
        await File.WriteAllTextAsync(photo, "from a camera with a wrong clock", Ct);
        File.SetLastWriteTimeUtc(photo, DateTime.UtcNow.AddYears(4));
        await _provider.SyncNowAsync();
        await SyncAfterLocalChangeAsync();
        Assert.Equal("from a camera with a wrong clock"u8.ToArray(), await RemoteReadAsync("/photo.jpg"));

        // Also when the vault is locked right after the copy.
        var last = Path.Combine(_root, "last.jpg");
        await File.WriteAllTextAsync(last, "last", Ct);
        File.SetLastWriteTimeUtc(last, DateTime.UtcNow.AddYears(4));
        await _provider.StopAsync(removeLocalCopies: true);
        AssertNoLocalCopies(_root);
        Assert.Equal("last"u8.ToArray(), await RemoteReadAsync("/last.jpg"));
    }

    [Fact]
    public async Task Changes_to_items_deleted_on_another_device_are_uploaded_as_new_items()
    {
        var report = await RemoteWriteAsync("", "report.txt", "old"u8.ToArray());
        var folder = await _remote.CreateFolderAsync("", "Project");
        await RemoteWriteAsync(folder, "deleted.txt", "deleted"u8.ToArray());
        var sub = await _remote.CreateFolderAsync(folder, "Sub");
        await RemoteWriteAsync(sub, "edited.txt", "old"u8.ToArray());
        var unchanged = await _remote.CreateFolderAsync("", "Unchanged");
        await RemoteWriteAsync(unchanged, "a.txt", "a"u8.ToArray());
        await _remote.SyncAsync(Ct);
        await _provider.StartAsync();

        // This PC knows of the deletions, but its folder doesn't show them yet.
        await _remote.TrashAsync([report, folder, unchanged]);
        await _remote.SyncAsync(Ct);
        await _local.SyncAsync(Ct);
        // All at once: the first change starts a cycle, which removes the folders without changes.
        await UserAsync(string.Join("; ", new[]
        {
            (Path: Path.Combine(_root, "report.txt"), Text: "edited here"),
            (Path: Path.Combine(_root, "Project", "Sub", "edited.txt"), Text: "edited too"),
            (Path: Path.Combine(_root, "Project", "new.txt"), Text: "new here"),
        }.Select(f => $"[IO.File]::WriteAllText({Q(f.Path)}, {Q(f.Text)})")));
        await SyncAfterLocalChangeAsync();
        await SyncAfterLocalChangeAsync();

        Assert.Equal("edited here"u8.ToArray(), await RemoteReadAsync("/report.txt"));
        Assert.Equal("new here"u8.ToArray(), await RemoteReadAsync("/Project/new.txt"));
        Assert.Equal("edited too"u8.ToArray(), await RemoteReadAsync("/Project/Sub/edited.txt"));
        // Only what changed here comes back.
        Assert.Equal(["Project", "report.txt"], Names(_root));
        Assert.Equal(["Sub", "new.txt"], Names(Path.Combine(_root, "Project")));
        Assert.Equal(["Project", "report.txt"], (await _remote.ListAsync()).Select(n => n.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(3, (await _remote.ListTrashAsync()).Count);

        // A later edit is a new version of the new file.
        await UserWriteAsync(Path.Combine(_root, "report.txt"), "edited again");
        await SyncAfterLocalChangeAsync();
        Assert.Equal("edited again"u8.ToArray(), await RemoteReadAsync("/report.txt"));
        Assert.Equal(["Project", "report.txt"], Names(_root));
        Assert.Equal("", Diagnostics());

        await _provider.StopAsync(removeLocalCopies: true);
        AssertNoLocalCopies(_root);
    }

    [Fact]
    public async Task A_file_kept_open_and_deleted_on_another_device_is_uploaded_once()
    {
        _provider.BusyTime = TimeSpan.Zero;
        var id = await RemoteWriteAsync("", "report.docx", "draft"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "report.docx");
        Assert.Equal("draft", await File.ReadAllTextAsync(path, Ct));

        // Like Word: the file can't be marked as uploaded while it is open.
        await using (var word = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
        {
            await _remote.TrashAsync([id]);
            await _remote.SyncAsync(Ct);
            await _local.SyncAsync(Ct);
            foreach (var text in new[] { "draft 2", "draft 3" })
            {
                word.SetLength(0);
                await word.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text), Ct);
                word.Flush(flushToDisk: true);
                await SyncAfterLocalChangeAsync();
                await _provider.SyncNowAsync();
                Assert.Equal(System.Text.Encoding.UTF8.GetBytes(text), await RemoteReadAsync("/report.docx"));
                Assert.Equal(["report.docx"], Names(_root));
            }
        }

        await SyncAfterLocalChangeAsync();
        await _remote.SyncAsync(Ct);
        var node = Assert.Single(await _remote.ListAsync());
        Assert.NotEqual(id, node.Id);
        Assert.Equal(2, (await _remote.VersionsAsync(node.Id)).Count);
        Assert.True(Entry(path) is { IsPlaceholder: true, InSync: true });
        Assert.Equal("draft 3", await File.ReadAllTextAsync(path, Ct));
    }

    [Fact]
    public async Task A_new_folder_named_like_a_file_of_another_device_keeps_both()
    {
        await _provider.StartAsync();
        await RemoteWriteAsync("", "notes", "a file"u8.ToArray());
        await _local.SyncAsync(Ct);
        Directory.CreateDirectory(Path.Combine(_root, "notes"));
        await File.WriteAllTextAsync(Path.Combine(_root, "notes", "doc.txt"), "a document", Ct);
        await SyncAfterLocalChangeAsync();
        await _provider.SyncNowAsync();

        Assert.Equal("a file"u8.ToArray(), await RemoteReadAsync("/notes"));
        Assert.Equal("a document"u8.ToArray(), await RemoteReadAsync("/notes (1)/doc.txt"));
        Assert.Equal(["notes", "notes (1)"], Names(_root));
        Assert.Equal("a file", await File.ReadAllTextAsync(Path.Combine(_root, "notes"), Ct));
        Assert.Equal("a document", await File.ReadAllTextAsync(Path.Combine(_root, "notes (1)", "doc.txt"), Ct));
    }

    [Fact]
    public async Task Decrypted_files_left_by_a_crash_are_deleted()
    {
        await File.WriteAllTextAsync(Path.Combine(_scratch, "fetch-1"), "secret", Ct);
        await _provider.StartAsync();
        Assert.False(File.Exists(Path.Combine(_scratch, "fetch-1")));
    }

    [Fact]
    public async Task Stopping_removes_local_copies_even_when_the_last_sync_fails()
    {
        await RemoteWriteAsync("", "secret.txt", "secret"u8.ToArray());
        await _provider.StartAsync();
        Assert.Equal("secret", await File.ReadAllTextAsync(Path.Combine(_root, "secret.txt"), Ct));
        _provider.CycleCompleted += () => throw new InvalidOperationException("unexpected");

        await _provider.StopAsync(removeLocalCopies: true);

        AssertNoLocalCopies(_root);
        Assert.Contains("final sync: System.InvalidOperationException", Diagnostics(), StringComparison.Ordinal);
    }

    /// <summary>A download is interrupted: by locking the vault, or because the app is killed.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Interrupted_downloads_leave_nothing_on_the_disk(bool killed)
    {
        const int part = 1 << 20;
        var content = RandomNumberGenerator.GetBytes((5 * part) + 123);
        await RemoteWriteAsync("", "big.bin", content);
        await _provider.StartAsync();
        var path = Path.Combine(_root, "big.bin");
        var (reached, release) = (new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously), new TaskCompletionSource());
        _provider.PartTransferred = position =>
        {
            if (position == 3 * part)
            {
                reached.SetResult();
                release.Task.Wait(Ct);
            }
        };
        var reading = UserAsync($"$null = [IO.File]::ReadAllBytes({Q(path)})");
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        var stopping = killed ? _provider.DisconnectAsync() : _provider.StopAsync(removeLocalCopies: true);
        await Task.Delay(300, Ct);
        release.SetResult();
        await stopping;
        await Assert.ThrowsAnyAsync<Exception>(() => reading);
        TestContext.Current.TestOutputHelper?.WriteLine($"on the disk after the interruption: {CloudFilesApi.LocalContentSize(path)}");
        if (killed)
        {
            // Windows really keeps the parts it got: without this, the rest of the test would prove nothing.
            Assert.Equal(3 * part, CloudFilesApi.LocalContentSize(path));
            VaultSyncProvider.RemoveLocalCopies(_root, m => Assert.Fail(m));
        }

        Assert.Equal(0, CloudFilesApi.LocalContentSize(path));

        await RestartAsync();
        Assert.Equal(content, await File.ReadAllBytesAsync(path, Ct));
    }

    private static string[] Names(string directory) => [.. CloudFilesApi.List(directory).Select(e => e.Name).Order(StringComparer.Ordinal)];

    private static void AssertNoLocalCopies(string directory)
    {
        const FileAttributes recallOnDataAccess = (FileAttributes)0x400000;
        var files = Directory.GetFiles(directory, "*", SearchOption.AllDirectories);
        Assert.NotEmpty(files);
        Assert.All(files, f => Assert.True(File.GetAttributes(f).HasFlag(recallOnDataAccess), $"{f} is still decrypted on the disk"));
    }

    private static string Attrib(string change, string path) => $"cmd.exe /c attrib {change} {Q(path).Replace('\'', '"')}; ";

    private async Task<(string Names, int Versions, int Trash)> VaultStateAsync(string file)
    {
        await _remote.SyncAsync(Ct);
        var names = string.Join(", ", (await _remote.ListAsync()).Select(n => n.Name).Order(StringComparer.Ordinal));
        var versions = (await _remote.VersionsAsync(await _remote.ResolvePathAsync(file))).Count;
        return (names, versions, (await _remote.ListTrashAsync()).Count);
    }

    /// <summary>Locks and unlocks the vault's folder, as the user would.</summary>
    private async Task RestartAsync()
    {
        await _provider.StopAsync(removeLocalCopies: true);
        var again = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromHours(1) };
        again.Diagnostic += m =>
        {
            lock (_diagnostics)
            {
                _diagnostics.Add(m);
            }
        };
        _provider = again;
        await _provider.StartAsync();
        await SyncAfterLocalChangeAsync();
    }

    [Fact]
    public async Task Read_only_files_are_uploaded_once_updated_and_removed()
    {
        await RemoteWriteAsync("", "up.txt", "v1"u8.ToArray());
        await RemoteWriteAsync("", "del.txt", "v1"u8.ToArray());
        var folder = await _remote.CreateFolderAsync("", "Folder");
        await RemoteWriteAsync(folder, "in.txt", "v1"u8.ToArray());
        await _provider.StartAsync();
        var (created, up, del, inside) = (Path.Combine(_root, "ro.txt"), Path.Combine(_root, "up.txt"), Path.Combine(_root, "del.txt"), Path.Combine(_root, "Folder", "in.txt"));
        await UserAsync($"[IO.File]::WriteAllText({Q(created)}, 'read only'); " + string.Concat(new[] { created, up, del, inside }.Select(p => $"[IO.File]::ReadAllText({Q(p)}) | Out-Null; [IO.File]::SetAttributes({Q(p)}, 'ReadOnly'); ")));
        await SyncAfterLocalChangeAsync();
        await SyncAfterLocalChangeAsync();
        Assert.True(Entry(created) is { IsPlaceholder: true, InSync: true }, Diagnostics());

        await RemoteWriteAsync("", "up.txt", "version 2"u8.ToArray());
        await _remote.TrashAsync([await _remote.ResolvePathAsync("/del.txt"), folder]);
        await _provider.SyncNowAsync();
        Assert.Equal("version 2", await File.ReadAllTextAsync(up, Ct));
        Assert.False(File.Exists(del));
        Assert.False(Directory.Exists(Path.Combine(_root, "Folder")));
        Assert.True(File.GetAttributes(up).HasFlag(FileAttributes.ReadOnly));

        await RestartAsync();
        Assert.True(Entry(created).IsDehydrated, Diagnostics());
        Assert.True(Entry(up).IsDehydrated, Diagnostics());
        Assert.True(File.GetAttributes(created).HasFlag(FileAttributes.ReadOnly));
        await RestartAsync();
        Assert.Equal(("ro.txt, up.txt", 1, 2), await VaultStateAsync("/ro.txt"));
        Assert.Equal("read only", await File.ReadAllTextAsync(created, Ct));
        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task A_file_replaced_while_the_app_was_not_running_becomes_a_new_version()
    {
        await RemoteWriteAsync("", "doc.txt", "v1"u8.ToArray());
        var known = Path.Combine(TempDir("known"), "known.txt");
        await _provider.DisposeAsync();
        _provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromHours(1), KnownItemsFile = known };
        await _provider.StartAsync();
        var path = Path.Combine(_root, "doc.txt");
        Assert.Equal("v1", await File.ReadAllTextAsync(path, Ct));

        await _provider.DisconnectAsync(); // the app crashed
        var saved = Path.Combine(Path.GetDirectoryName(_root)!, "saved.tmp");
        await UserAsync($"[IO.File]::WriteAllText({Q(saved)}, 'edited'); [IO.File]::Delete({Q(path)}); [IO.File]::Move({Q(saved)}, {Q(path)})");
        _provider = new VaultSyncProvider(_local, _root, _scratch) { PollInterval = TimeSpan.FromHours(1), KnownItemsFile = known };
        await _provider.StartAsync();
        await SyncAfterLocalChangeAsync();

        Assert.Equal(("doc.txt", 2, 0), await VaultStateAsync("/doc.txt"));
        Assert.Equal("edited"u8.ToArray(), await RemoteReadAsync("/doc.txt"));
        Assert.True(Entry(path) is { IsPlaceholder: true, InSync: true }, Diagnostics());
    }

    [Theory]
    [InlineData("~WRL0002.tmp")] // Word
    [InlineData("5B1C8D3B.tmp")] // Excel
    [InlineData(null)] // ReplaceFile
    public async Task An_application_that_renames_the_old_file_away_saves_a_new_version(string? temporary)
    {
        await RemoteWriteAsync("", "doc.docx", "v1"u8.ToArray());
        await _provider.StartAsync();
        string F(string name) => Q(Path.Combine(_root, name));
        await UserAsync($"[IO.File]::ReadAllText({F("doc.docx")}) | Out-Null; [IO.File]::WriteAllText({F("~WRD0001.tmp")}, 'version 2'); " + (temporary is null
            ? $"[IO.File]::Replace({F("~WRD0001.tmp")}, {F("doc.docx")}, [NullString]::Value)"
            : $"[IO.File]::Move({F("doc.docx")}, {F(temporary)}); [IO.File]::Move({F("~WRD0001.tmp")}, {F("doc.docx")}); [IO.File]::Delete({F(temporary)})"));
        await SyncAfterLocalChangeAsync();
        Assert.Equal(("doc.docx", 2, 0), await VaultStateAsync("/doc.docx"));
        Assert.Equal("version 2"u8.ToArray(), await RemoteReadAsync("/doc.docx"));
        Assert.Equal(["doc.docx"], Directory.GetFileSystemEntries(_root).Select(Path.GetFileName));

        // An edit made meanwhile on another device is a conflict, and not lost.
        await RemoteWriteAsync("", "doc.docx", "other"u8.ToArray());
        await UserAsync($"[IO.File]::WriteAllText({F("~WRD0003.tmp")}, 'version 3'); [IO.File]::Replace({F("~WRD0003.tmp")}, {F("doc.docx")}, [NullString]::Value)");
        await SyncAfterLocalChangeAsync();
        Assert.Equal(("doc.docx", 4, 0), await VaultStateAsync("/doc.docx"));
        Assert.True((await _remote.ListAsync()).Single().Flags.HasFlag(NodeConditions.VersionConflict));
        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task A_temporary_name_that_stays_is_a_rename_or_a_backup()
    {
        foreach (var name in (string[])["a.txt", "b.txt", "c.txt", "d.txt"])
        {
            await RemoteWriteAsync("", name, "old "u8.ToArray());
        }

        await _provider.StartAsync();
        string F(string name) => Q(Path.Combine(_root, name));
        // a: only renamed. b: the old file is kept next to the new one. c: put back. d: renamed away, then deleted.
        await UserAsync($"[IO.File]::Move({F("a.txt")}, {F("a.tmp")}); "
            + $"[IO.File]::Move({F("b.txt")}, {F("b.tmp")}); [IO.File]::WriteAllText({F("b.txt")}, 'new'); "
            + $"[IO.File]::Move({F("c.txt")}, {F("c.tmp")}); [IO.File]::Move({F("c.tmp")}, {F("c.txt")}); "
            + $"[IO.File]::Move({F("d.txt")}, {F("d.tmp")}); [IO.File]::Delete({F("d.tmp")})");
        // Nothing takes the place of a file that an application may be saving.
        await _provider.SyncNowAsync();
        Assert.False(File.Exists(Path.Combine(_root, "a.txt")));
        await Task.Delay(TimeSpan.FromSeconds(5.2), Ct);
        await _provider.SyncNowAsync();
        await _provider.SyncNowAsync();

        Assert.Equal(("a.tmp, b.tmp, b.txt, c.txt", 2, 1), await VaultStateAsync("/b.txt"));
        Assert.Equal("new"u8.ToArray(), await RemoteReadAsync("/b.txt"));
        Assert.Equal("old "u8.ToArray(), await RemoteReadAsync("/b.tmp"));
        Assert.Equal(["a.tmp", "b.tmp", "b.txt", "c.txt"], Directory.GetFileSystemEntries(_root).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Equal("d.txt", (await _remote.ListTrashAsync()).Single().Name);
        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task A_temporary_file_left_by_an_earlier_session_is_deleted_alone()
    {
        await RemoteWriteAsync("", "doc.docx", "v1"u8.ToArray());
        await _provider.StartAsync();
        var (doc, left) = (Path.Combine(_root, "doc.docx"), Path.Combine(_root, "~WRL0002.tmp"));
        await UserAsync($"[IO.File]::Move({Q(doc)}, {Q(left)}); [IO.File]::WriteAllText({Q(doc)}, 'version 2')");
        await SyncAfterLocalChangeAsync();
        await RestartAsync();
        Assert.True(File.Exists(left));
        await UserDeleteFileAsync(left);
        await _provider.SyncNowAsync();
        Assert.Equal(("doc.docx", 2, 0), await VaultStateAsync("/doc.docx"));
        Assert.Equal("version 2", await File.ReadAllTextAsync(doc, Ct));
    }

    [Fact]
    public async Task Files_not_downloaded_get_new_versions_after_a_rename_or_an_attribute_change()
    {
        string[] names = ["renamed.txt", "readonly.txt", "hidden.txt", "both.txt"];
        foreach (var name in names)
        {
            await RemoteWriteAsync("", name, "v1"u8.ToArray());
        }

        await _provider.StartAsync();
        string P(string name) => Path.Combine(_root, name);
        await UserAsync(Attrib("+R", P("readonly.txt")) + Attrib("+H", P("hidden.txt")) + $"[IO.File]::Move({Q(P("renamed.txt"))}, {Q(P("other.txt"))})");
        await SyncAfterLocalChangeAsync();
        names[0] = "other.txt";
        foreach (var name in names)
        {
            Assert.True(Entry(P(name)) is { InSync: true, IsDehydrated: true }, $"{name}: {Entry(P(name))} {Diagnostics()}");
        }

        await UserAsync(Attrib("+H", P("both.txt"))); // no sync between this and the new version
        await _remote.SyncAsync(Ct);
        foreach (var name in names)
        {
            await RemoteWriteAsync("", name, "version 2"u8.ToArray());
        }

        // Renamed on the other device, with a new version at the same time.
        var both = await _remote.ResolvePathAsync("/both.txt");
        await _remote.MoveAsync(both, "", "both 2.txt");
        await _provider.SyncNowAsync();
        await _provider.SyncNowAsync();
        names[3] = "both 2.txt";
        foreach (var name in names)
        {
            Assert.Equal("version 2", await File.ReadAllTextAsync(P(name), Ct));
            Assert.Equal(2, (await VaultStateAsync("/" + name)).Versions);
        }

        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task A_file_replaced_before_it_was_downloaded_is_not_taken_for_a_file_without_content()
    {
        await RemoteWriteAsync("", "a.txt", "version 1"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "a.txt");
        Assert.True(Entry(path).IsDehydrated);
        await UserWriteAsync(path, "mine");
        await RemoteWriteAsync("", "a.txt", "theirs"u8.ToArray());
        await SyncAfterLocalChangeAsync();
        await SyncAfterLocalChangeAsync();
        Assert.Equal(("a.txt", 3, 0), await VaultStateAsync("/a.txt"));
        Assert.True((await _remote.ListAsync()).Single().Flags.HasFlag(NodeConditions.VersionConflict));
    }

    [Fact]
    public async Task A_file_renamed_and_changed_on_another_device_stays_one_file()
    {
        var id = await RemoteWriteAsync("", "a.txt", "v1"u8.ToArray());
        await _provider.StartAsync();
        Assert.Equal("v1", await File.ReadAllTextAsync(Path.Combine(_root, "a.txt"), Ct));
        await RemoteWriteAsync("", "a.txt", "version 2"u8.ToArray());
        await _remote.MoveAsync(id, "", "b.txt");
        await _provider.SyncNowAsync();
        await SyncAfterLocalChangeAsync();
        Assert.Equal("version 2", await File.ReadAllTextAsync(Path.Combine(_root, "b.txt"), Ct));
        Assert.Equal(("b.txt", 2, 0), await VaultStateAsync("/b.txt"));
        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task Copies_kept_on_this_device_are_removed_too()
    {
        await RemoteWriteAsync("", "pin.txt", "pinned"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "pin.txt");
        await UserAsync(Attrib("+P", path) + $"[IO.File]::ReadAllText({Q(path)}) | Out-Null");
        await _provider.StopAsync(removeLocalCopies: true);
        Assert.Empty(Diagnostics());
        await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllTextAsync(path, Ct));
    }

    /// <summary>Windows closes the file of an exclusive handle when another program (an antivirus, the indexer) opens it.</summary>
    [Fact]
    public async Task A_file_opened_by_another_program_while_its_copy_is_removed_is_left_to_it()
    {
        await RemoteWriteAsync("", "a.txt", "content"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "a.txt");
        Assert.Equal("content", await File.ReadAllTextAsync(path, Ct));

        using (var h = CloudFilesApi.TryOpenExclusive(path))
        {
            Assert.NotNull(h);
            await using var other = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Assert.Null(CloudFilesApi.Dehydrate(h, path));
            Assert.False(CloudFilesApi.SetInSyncIfDehydrated(h, path));
        }

        Assert.Equal(7, CloudFilesApi.LocalContentSize(path));
        using (var h = CloudFilesApi.TryOpenExclusive(path))
        {
            Assert.NotNull(h);
            Assert.True(CloudFilesApi.Dehydrate(h, path));
        }

        Assert.Equal(0, CloudFilesApi.LocalContentSize(path));
    }

    /// <summary>Same as above, at any moment of the removal.</summary>
    [Fact]
    public async Task Removing_a_copy_never_fails_when_another_program_keeps_opening_the_file()
    {
        await RemoteWriteAsync("", "a.txt", "content"u8.ToArray());
        await _provider.StartAsync();
        var path = Path.Combine(_root, "a.txt");
        Assert.Equal("content", await File.ReadAllTextAsync(path, Ct));

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var other = Task.Run(
            () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    try
                    {
                        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    }
                    catch (IOException)
                    {
                    }
                }
            },
            Ct);
        try
        {
            for (var i = 0; i < 500; i++)
            {
                using var h = CloudFilesApi.TryOpenExclusive(path);
                if (h is not null)
                {
                    Assert.NotEqual(false, CloudFilesApi.Dehydrate(h, path));
                }
            }
        }
        finally
        {
            await stop.CancelAsync();
            await other;
        }

        Assert.Empty(Diagnostics());
    }

    [Fact]
    public async Task Paths_longer_than_260_characters_work()
    {
        static string Deep(string root, string name) => Enumerable.Range(0, 8).Aggregate(root, (d, i) => Path.Combine(d, $"{name} {i} " + new string('x', 30)));
        var parent = "";
        foreach (var name in Deep("", "theirs").Split('\\'))
        {
            parent = await _remote.CreateFolderAsync(parent, name);
        }

        await RemoteWriteAsync(parent, "deep.txt", "deep"u8.ToArray());
        await _provider.StartAsync();
        var theirs = Path.Combine(Deep(_root, "theirs"), "deep.txt");
        Assert.True(theirs.Length > 300);
        Assert.Equal("deep", await File.ReadAllTextAsync(theirs, Ct));

        var mine = Path.Combine(Directory.CreateDirectory(Deep(_root, "mine")).FullName, "new.txt");
        await File.WriteAllTextAsync(mine, "new", Ct);
        Assert.Equal([mine], VaultSyncProvider.UnsavedFiles(_root));
        await SyncAfterLocalChangeAsync();
        Assert.Equal("new"u8.ToArray(), await RemoteReadAsync("/" + Path.Combine(Deep("", "mine"), "new.txt").Replace('\\', '/')));
        await RemoteWriteAsync(parent, "deep.txt", "deep 2"u8.ToArray());
        await _provider.SyncNowAsync();
        Assert.Equal("deep 2", await File.ReadAllTextAsync(theirs, Ct));

        await _provider.StopAsync(removeLocalCopies: true);
        Assert.Empty(Diagnostics());
        await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllTextAsync(theirs, Ct));
        VaultSyncProvider.DeleteFolder(_root);
        Assert.False(Directory.Exists(_root));
        Directory.CreateDirectory(_root);
    }
}
