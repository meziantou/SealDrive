using SealDrive.Kit;

namespace SealDrive.Windows.Tests;

/// <summary>The list of vaults when it can't be read: the app starts, says so, and nothing is lost.</summary>
public sealed class VaultRegistryTests : IDisposable
{
    private const string Id = "0123456789abcdef0123456789abcdef";
    private readonly AppPaths _paths = new(Path.Combine(Path.GetTempPath(), $"cs registry é-{Guid.NewGuid():N}"));

    public VaultRegistryTests() => Directory.CreateDirectory(_paths.Root);

    public void Dispose() => Directory.Delete(_paths.Root, recursive: true);

    private static RegisteredVault Entry() => new() { VaultId = Id, Storage = new FolderStorage("folder"), StateDirectory = "s", SyncRoot = "r" };

    private string[] SetAside() => Directory.GetFiles(_paths.Root, "vaults (unreadable *).json");

    [Theory]
    [InlineData("")]
    [InlineData("\0\0\0\0")]
    [InlineData("[{\"vault_id\": \"0123")]
    [InlineData("{}")]
    [InlineData("[null]")]
    [InlineData("[{}]")]
    [InlineData("[{\"storage\": \"folder\"}]")]
    [InlineData("[{\"storage\": {\"kind\": 3}}]")]
    [InlineData("[{\"storage\": {\"path\": \"x\"}, \"vault_id\": \"0123456789abcdef\", \"state_directory\": \"s\", \"sync_root\": \"r\"}]")]
    [InlineData("[{\"storage\": {\"kind\": \"folder\", \"path\": \"x\"}, \"vault_id\": null, \"state_directory\": \"s\", \"sync_root\": \"r\"}]")]
    public void A_damaged_list_is_set_aside(string damaged)
    {
        for (var i = 1; i <= 2; i++)
        {
            File.WriteAllText(_paths.Registry, damaged);
            var registry = new VaultRegistry(_paths);
            Assert.Empty(registry.Vaults);
            Assert.Equal(i, SetAside().Length); // the earlier one is still there
            Assert.All(SetAside(), f => Assert.Equal(damaged, File.ReadAllText(f)));
            Assert.Contains(SetAside(), f => registry.Problem!.Contains(f, StringComparison.Ordinal));
            Assert.NotNull(registry.Error);

            // Vaults can be added again, and the next start finds them.
            registry.Save(Entry());
            var next = new VaultRegistry(_paths);
            Assert.Equal(Entry(), Assert.Single(next.Vaults));
            Assert.Null(next.Problem);
        }
    }

    [Fact]
    public void A_list_that_cannot_be_opened_is_not_replaced()
    {
        // A folder at its place: opening it is refused, as for a file that another program locks.
        Directory.CreateDirectory(_paths.Registry);
        var registry = new VaultRegistry(_paths);
        Assert.Empty(registry.Vaults);
        Assert.NotNull(registry.Problem);
        Assert.Equal(registry.Problem, Assert.Throws<IOException>(() => registry.Save(Entry())).Message);
        Assert.Throws<IOException>(() => registry.Remove(Id));
        Assert.Empty(registry.Vaults);
        Assert.Empty(SetAside());
        Assert.True(Directory.Exists(_paths.Registry));
    }

    [Fact]
    public void No_list_is_not_a_problem()
    {
        Assert.Null(new VaultRegistry(_paths).Problem);
        Assert.Null(new VaultRegistry(new AppPaths(Path.Combine(_paths.Root, "missing"))).Problem);
    }

    [Fact]
    public void The_local_state_of_a_vault_is_found_without_the_list()
    {
        Assert.Null(_paths.FindState(Id));
        var (other, older, newer) = (_paths.NewState(), _paths.NewState(), _paths.NewState());
        foreach (var (state, id, date) in new[] { (other, "f" + Id[1..], 3), (older, Id, 1), (newer, Id, 2) })
        {
            Directory.CreateDirectory(state);
            var file = Path.Combine(state, $"vault~{id}~meta");
            File.WriteAllText(file, "{}");
            File.SetLastWriteTimeUtc(file, new DateTime(2026, 1, date, 0, 0, 0, DateTimeKind.Utc));
        }

        Directory.CreateDirectory(_paths.NewState());
        Assert.Equal(newer, _paths.FindState(Id));
    }
}
