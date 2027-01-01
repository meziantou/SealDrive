using Meziantou.Framework;

namespace SealDrive.Server.Tests;

/// <summary>Where the vaults are found (spec 11 §2).</summary>
public sealed class ConfiguredFolderTests
{
    private const string Id = TestServer.VaultIdValue;
    private const string VaultPath = "/api/v1/vaults/" + Id;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    /// <summary>A configured folder is a vault, or contains vaults.</summary>
    [Fact]
    public async Task VaultsOfConfiguredFoldersAreServed()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var other = new string('f', 32);
        var single = temporaryDirectory.FullPath / "single";
        var parent = temporaryDirectory.FullPath / "parent";
        TestServer.WriteVault(single);
        TestServer.WriteVault(parent / "family", other);
        TestServer.WriteVault(parent / "too" / "deep", new string('e', 32));
        TestServer.WriteVault(parent / "copy");
        TestServer.WriteObject(parent / "copy", "logs/one", "older");
        Directory.CreateDirectory(parent / "not a vault");
        if (!OperatingSystem.IsWindows())
        {
            TestServer.WriteVault(temporaryDirectory.FullPath / "elsewhere", new string('d', 32));
            Directory.CreateSymbolicLink(parent / "link", temporaryDirectory.FullPath / "elsewhere");
        }

        await using var server = await TestServer.StartAsync(single, parent);
        Assert.Equal([(Id, "single"), (other, "family")], await server.ListVaultsAsync());
        Assert.Equal("content", await server.GetTextAsync(TestServer.ObjectPath("logs/one")));

        // A vault added while the server runs is found without listing first.
        var added = new string('a', 32);
        TestServer.WriteVault(parent / "new", added);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(TestServer.ObjectPath("logs/one", added)));
    }

    /// <summary>An unplugged drive must not look like a vault whose objects were deleted.</summary>
    [Fact]
    public async Task AConfiguredFolderCanBeMissingForAWhile()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var drive = temporaryDirectory.FullPath / "drive";
        var unplugged = temporaryDirectory.FullPath / "unplugged";
        TestServer.WriteVault(unplugged);
        await using var server = await TestServer.StartAsync(drive);
        var path = TestServer.ObjectPath("logs/one");
        Assert.Empty(await server.ListVaultsAsync());
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(path));

        Directory.Move(unplugged, drive);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(path));
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(path + "-missing"));

        Directory.Move(drive, unplugged);
        // Gone, an empty mount point, then another vault at the same place.
        foreach (var prepare in (Action[])[() => { }, () => Directory.CreateDirectory(drive), () => TestServer.WriteVault(drive, new string('b', 32))])
        {
            prepare();
            Assert.DoesNotContain(Id, (await server.ListVaultsAsync()).Select(vault => vault.Id));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(VaultPath + "/objects"));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(path));
        }

        Directory.Delete(drive, recursive: true);
        Directory.Move(unplugged, drive);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(path));
    }

    /// <summary>The name of a folder doesn't tell which vault it has: an app that opens the vault writes its marker again.</summary>
    [Fact]
    public async Task AVaultWithoutItsMarkerIsUnavailable()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var folder = temporaryDirectory.FullPath / "family";
        TestServer.WriteVault(folder);
        await using var server = await TestServer.StartAsync(folder);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));

        // Lost, then cut short by a power failure.
        File.Delete(folder / Store.Marker);
        foreach (var prepare in (Action[])[() => { }, () => TestServer.WriteObject(folder, Store.Marker, TestServer.CreateMarker()[..20])])
        {
            prepare();
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(VaultPath + "/objects?prefix=keys/"));
            Assert.Empty(await server.ListVaultsAsync());
        }

        await File.WriteAllTextAsync(folder / Store.Marker, TestServer.CreateMarker(), CancellationToken);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));
    }
}
