using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Meziantou.Framework;
using Microsoft.Extensions.Logging.Abstractions;

namespace SealDrive.Server.Tests;

/// <summary>Only regular files of the configured folders are read, and small ones are read whole (spec 11 §2).</summary>
public sealed partial class RegularFileTests
{
    private const string Id = TestServer.VaultIdValue;

    private static readonly VaultId Vault = VaultId.TryParse(Id, out var id) ? id : null!;

    public static bool IsWindows => OperatingSystem.IsWindows();

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [LibraryImport("libc", EntryPoint = "mkfifo", StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int CreatePipe(string path, int mode);

    private static void WritePipe(FullPath path) => Assert.Equal(0, CreatePipe(path, 0b110_100_100));

    private static async Task<string[]> ListAsync(TestServer server)
        => [.. (await server.GetJsonAsync($"/api/v1/vaults/{Id}/objects")).GetProperty("items").EnumerateArray().Select(item => item.GetProperty("name").GetString()!)];

    [Fact(Skip = "Creating a symbolic link needs a privilege", SkipWhen = nameof(IsWindows))]
    public async Task LinksBelowAConfiguredFolderAreNotFollowed()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var root = temporaryDirectory.FullPath;
        TestServer.WriteObject(root / "outside", "logs/two", "outside");
        TestServer.WriteObject(root / "outside", "label.json", """{"label":"outside","updated":1}""");
        TestServer.WriteVault(root / "real" / "family");
        // The configuration names this one.
        Directory.CreateSymbolicLink(root / "configured", root / "real");
        var vault = root / "configured" / "family";
        Directory.CreateSymbolicLink(vault / "link", root / "outside");
        Directory.CreateSymbolicLink(vault / "logs" / "link", root / "outside" / "logs");
        File.CreateSymbolicLink(vault / "logs" / "two", root / "outside" / "logs" / "two");
        File.CreateSymbolicLink(vault / "logs" / "same", vault / "logs" / "one");
        File.CreateSymbolicLink(vault / "logs" / "nowhere", root / "missing");
        Directory.CreateDirectory(vault / "labels");
        File.CreateSymbolicLink(vault / "labels" / "link.json", root / "outside" / "label.json");

        await using var server = await TestServer.StartAsync(root / "configured");
        Assert.Equal([(Id, "family")], await server.ListVaultsAsync());
        Assert.Equal("content", await server.GetTextAsync(TestServer.ObjectPath("logs/one")));
        foreach (var name in (string[])["link/logs/two", "link/label.json", "link", "logs/link/two", "logs/two", "logs/same", "logs/nowhere", "labels/link.json"])
            Assert.Equal((name, HttpStatusCode.NotFound), (name, await server.GetStatusAsync(TestServer.ObjectPath(name))));

        Assert.Equal(["logs/one"], await ListAsync(server));

        // The folder of a known vault, then its marker, become links.
        Directory.Move(root / "real" / "family", root / "moved");
        Directory.CreateSymbolicLink(vault, root / "moved");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(TestServer.ObjectPath("logs/one")));
        Directory.Delete(vault);
        Directory.Move(root / "moved", root / "real" / "family");
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));
        File.Move(vault / Store.Marker, root / "marker");
        File.CreateSymbolicLink(vault / Store.Marker, root / "marker");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync(TestServer.ObjectPath(Store.Marker)));
        Assert.Empty(await server.ListVaultsAsync());
    }

    /// <summary>A junction is a link that needs no privilege.</summary>
    [Fact(Skip = "Only Windows has junctions", SkipUnless = nameof(IsWindows))]
    public async Task JunctionsBelowAConfiguredFolderAreNotFollowed()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var root = temporaryDirectory.FullPath;
        TestServer.WriteObject(root / "outside", "logs/two", "outside");
        TestServer.WriteVault(root / "real");
        await CreateJunctionAsync(root / "real" / "link", root / "outside");
        await CreateJunctionAsync(root / "configured", root / "real");
        await using var server = await TestServer.StartAsync(root / "configured");
        Assert.Equal("content", await server.GetTextAsync(TestServer.ObjectPath("logs/one")));
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(TestServer.ObjectPath("link/logs/two")));
        Assert.Equal(["logs/one"], await ListAsync(server));
        // Otherwise, deleting the temporary folder could follow them.
        Directory.Delete(root / "real" / "link");
        Directory.Delete(root / "configured");

        static async Task CreateJunctionAsync(FullPath link, FullPath target)
        {
            using var process = Process.Start(new ProcessStartInfo(FullPath.FromPath(Environment.SystemDirectory) / "cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { UseShellExecute = false, RedirectStandardOutput = true })!;
            await process.WaitForExitAsync(CancellationToken);
            Assert.Equal(0, process.ExitCode);
        }
    }

    /// <summary>A configured folder that is a link to a vault.</summary>
    [Fact(Skip = "Creating a symbolic link needs a privilege", SkipWhen = nameof(IsWindows))]
    public async Task AConfiguredVaultCanBeALink()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        TestServer.WriteVault(temporaryDirectory.FullPath / "vault");
        Directory.CreateSymbolicLink(temporaryDirectory.FullPath / "link", temporaryDirectory.FullPath / "vault");
        await using var server = await TestServer.StartAsync(temporaryDirectory.FullPath / "link");
        Assert.Equal("content", await server.GetTextAsync(TestServer.ObjectPath("logs/one")));
        Assert.Equal(["logs/one"], await ListAsync(server));
    }

    /// <summary>Nothing ever writes to these pipes: a server that waits for it doesn't answer any more, nor stop.</summary>
    [Fact(Skip = "They are not in folders on Windows", SkipWhen = nameof(IsWindows), Timeout = 60_000)]
    public async Task PipesAndSocketsAreNotObjects()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "family";
        TestServer.WriteVault(vault);
        TestServer.WriteObject(vault, "logs/empty", "");
        WritePipe(vault / "logs" / "pipe");
        Directory.CreateDirectory(vault / "labels");
        WritePipe(vault / "labels" / "pipe.json");
        Directory.CreateDirectory(temporaryDirectory.FullPath / "other");
        WritePipe(temporaryDirectory.FullPath / "other" / Store.Marker);

        await using var server = await TestServer.StartAsync(temporaryDirectory.FullPath);
        // Fewer than the connections that can wait to be accepted (128 on macOS).
        var requests = Enumerable.Range(0, 50).Select(_ => server.GetStatusAsync(TestServer.ObjectPath("logs/pipe")));
        Assert.All(await Task.WhenAll(requests).WaitAsync(TestContext.Current.CancellationToken), status => Assert.Equal(HttpStatusCode.NotFound, status));
        Assert.Equal([(Id, "family")], await server.ListVaultsAsync());
        Assert.Equal(["logs/empty", "logs/one"], await ListAsync(server));
        Assert.Equal("", await server.GetTextAsync(TestServer.ObjectPath("logs/empty")));

        // The address of a socket is short: relative to the folder, it could be too long.
        var address = FullPath.FromPath($"/tmp/sealdrive-{Guid.NewGuid():N}");
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(address));
        try
        {
            Assert.Throws<FileNotFoundException>(() => RegularFile.Open(address.Parent, address.Name));
        }
        finally
        {
            File.Delete(address);
        }

        await server.StopAsync();
    }

    [Fact(Skip = "They are not in folders on Windows", SkipWhen = nameof(IsWindows))]
    public void DevicesAreNotObjects()
    {
        var devices = FullPath.FromPath("/dev");
        foreach (var name in (string[])["null", "zero"])
            Assert.Throws<FileNotFoundException>(() => RegularFile.Open(devices, name));
    }

    [Fact]
    public async Task OnlySmallMarkersAndLabelsAreRead()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "family";
        TestServer.WriteVault(vault);
        TestServer.WriteObject(vault, "labels/a.json", Pad("""{"label":"small","updated":1}""", Store.MaxJsonSize));
        TestServer.WriteObject(vault, "labels/b.json", Pad("""{"label":"large","updated":2}""", Store.MaxJsonSize + 1));
        TestServer.WriteObject(vault, Store.Marker, Pad(TestServer.CreateMarker(), Store.MaxJsonSize));
        var store = new Store(TestServer.CreateConfig(vault), NullLogger<Store>.Instance);
        Assert.Equal([(Vault, "small")], store.GetVaults());

        await File.AppendAllTextAsync(vault / Store.Marker, " ", CancellationToken);
        Assert.Empty(store.GetVaults());
        var error = Assert.Throws<StoreException>(() => store.List(Vault, "", cursor: null, 10));
        Assert.Equal(StoreError.Unavailable, error.Error);

        static string Pad(string json, int length) => json.PadRight(length);
    }
}
