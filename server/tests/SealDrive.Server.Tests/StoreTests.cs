using Meziantou.Framework;
using Microsoft.Extensions.Logging.Abstractions;

namespace SealDrive.Server.Tests;

public sealed class StoreTests
{
    private static readonly VaultId Vault = VaultId.TryParse(TestServer.VaultIdValue, out var id) ? id : null!;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ListingGoesOnWhileObjectsAreDeleted()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "vault";
        TestServer.WriteObject(vault, Store.Marker, TestServer.CreateMarker());
        var store = new Store(TestServer.CreateConfig(vault), NullLogger<Store>.Instance);
        var logs = vault / "logs";
        Directory.CreateDirectory(logs);
        await File.WriteAllTextAsync(logs / "kept.log", "x", CancellationToken);

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
        var writer = Task.Run(
            () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    for (var i = 0; i < 200; i++)
                        File.WriteAllText(logs / $"{i}.log", "x");

                    for (var i = 0; i < 200; i++)
                        File.Delete(logs / $"{i}.log");
                }
            },
            CancellationToken);
        for (var i = 0; i < 300; i++)
        {
            Assert.Contains("logs/kept.log", store.List(Vault, "logs/", cursor: null, 1000).Items.Select(item => item.Name));
        }

        await stop.CancelAsync();
        await writer;
    }

    [Fact]
    public async Task PagesFollowNameOrder()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "vault";
        TestServer.WriteObject(vault, Store.Marker, TestServer.CreateMarker());
        var store = new Store(TestServer.CreateConfig(vault), NullLogger<Store>.Instance);
        // `-` and `.` sort before `/`: `logs/a-b` comes before `logs/a/x`.
        string[] names = ["logs/a-b", "logs/a/x", "logs/a/y", "logs/a.c", "logs/b", "packs/aa/1", "packs/ab/2", "z"];
        foreach (var name in names)
        {
            var path = vault / name;
            Directory.CreateDirectory(path.Parent);
            await File.WriteAllTextAsync(path, "x", CancellationToken);
        }

        // Neither listed nor followed.
        await File.WriteAllTextAsync(vault / "Desktop.ini", "x", CancellationToken);
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(vault / "link", temporaryDirectory.FullPath);
            File.CreateSymbolicLink(vault / "logs" / "link", vault / "z");
        }

        var listed = new List<string>();
        string? cursor = null;
        do
        {
            var page = store.List(Vault, "", cursor, 2);
            listed.AddRange(page.Items.Select(item => item.Name));
            cursor = page.NextCursor;
        }
        while (cursor is not null);
        Assert.Equal(names.Order(StringComparer.Ordinal), listed);

        var last = store.List(Vault, "logs/a", "logs/a-b", 10);
        Assert.Equal(["logs/a.c", "logs/a/x", "logs/a/y"], last.Items.Select(item => item.Name));
        Assert.Null(last.NextCursor);
    }
}
