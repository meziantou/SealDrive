using Meziantou.Framework;
using Microsoft.Extensions.Configuration;

namespace SealDrive.Server.Tests;

public sealed class ServerConfigTests
{
    private static ServerConfig Load(string json)
        => ServerConfig.Load(new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build());

    [Fact]
    public async Task ReadsEveryValue()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        await File.WriteAllTextAsync(temporaryDirectory.FullPath / "index.html", "", TestContext.Current.CancellationToken);
        var web = System.Text.Json.JsonSerializer.Serialize(temporaryDirectory.FullPath.Value);
        var config = Load($$"""{ "SealDrive": { "Listen": "[::1]:9000", "HostNames": ["vault.example.com", "fd00::1"], "Folders": ["/one", "/two"], "WebDir": {{web}} } }""");
        Assert.Equal(new IPEndPoint(IPAddress.IPv6Loopback, 9000), config.Listen);
        Assert.Equal(["localhost", "127.0.0.1", "[::1]", "vault.example.com", "[fd00::1]"], config.HostNames);
        Assert.Equal([FullPath.FromPath("/one"), FullPath.FromPath("/two")], config.Folders);
        Assert.Equal(temporaryDirectory.FullPath, config.WebDirectory);
    }

    /// <summary>The server has no login: other computers reach it only once someone has chosen so.</summary>
    [Fact]
    public void OnlyThisComputerIsServedByDefault()
    {
        var config = Load("""{ "SealDrive": { "Folders": ["/one"] } }""");
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 8080), config.Listen);
        Assert.Equal(["localhost", "127.0.0.1", "[::1]"], config.HostNames);
    }

    [Theory]
    [InlineData("""{ }""")]
    [InlineData("""{ "Folders": [] }""")]
    [InlineData("""{ "Folders": [""] }""")]
    [InlineData("""{ "Folders": ["/one"], "Unknown": 1 }""")]
    [InlineData("""{ "Folders": ["/one"], "Listen": "8080" }""")]
    [InlineData("""{ "Folders": ["/one"], "Listen": "127.0.0.1" }""")]
    [InlineData("""{ "Folders": ["/one"], "WebDir": "/does/not/exist" }""")]
    // These would accept any name.
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["*"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["*.example.com"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["0.0.0.0"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["::"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["[::]"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": [""] }""")]
    // Not a name: no request would ever match.
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["https://vault.example.com"] }""")]
    [InlineData("""{ "Folders": ["/one"], "HostNames": ["vault.example.com:8080"] }""")]
    public void InvalidValuesAreRejected(string section)
        => Assert.Throws<ConfigurationException>(() => Load($$"""{ "SealDrive": {{section}} }"""));

    [Theory]
    [InlineData("""
        "ASPNETCORE_HTTP_PORTS": "8081",
        """, "0.0.0.0:8081")]
    [InlineData("""
        "ASPNETCORE_HTTP_PORTS": "8081", "SealDrive:Listen": "127.0.0.1:9000",
        """, "127.0.0.1:9000")]
    public void ThePortOfTheContainerImageIsTheDefault(string settings, string expected)
        => Assert.Equal(expected, Load($$"""{ {{settings}} "SealDrive:Folders:0": "/vaults" }""").Listen.ToString());
}
