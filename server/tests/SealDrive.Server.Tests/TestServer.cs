using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Meziantou.Framework;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SealDrive.Server.Tests;

/// <summary>A real server on a random port.</summary>
internal sealed class TestServer : IAsyncDisposable
{
    public const string VaultIdValue = "0123456789abcdef0123456789abcdef";

    private static readonly IConfiguration NoLogs = new ConfigurationBuilder().AddInMemoryCollection([new("Logging:LogLevel:Default", "None")]).Build();

    private readonly WebApplication _app;
    private readonly HttpClient _client;
    private readonly Uri _address;

    private TestServer(WebApplication app, Uri address)
    {
        _app = app;
        _client = new HttpClient();
        _address = address;
    }

    public static ServerConfig CreateConfig(params FullPath[] folders) => new() { Listen = new IPEndPoint(IPAddress.Loopback, 0), Folders = [.. folders] };

    public static Task<TestServer> StartAsync(params FullPath[] folders) => StartAsync(CreateConfig(folders));

    public static async Task<TestServer> StartAsync(ServerConfig config)
    {
        var app = ServerHost.Create(config, NoLogs);
        await app.StartAsync(TestContext.Current.CancellationToken);
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return new TestServer(app, new Uri(address));
    }

    public Task StopAsync() => _app.StopAsync(TestContext.Current.CancellationToken);

    /// <summary>Sends <paramref name="path"/> as is: <see cref="Uri"/> would resolve <c>..</c> and decode some characters.</summary>
    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, HttpContent? content = null, Action<HttpRequestHeaders>? headers = null, HttpCompletionOption completion = HttpCompletionOption.ResponseContentRead)
    {
        var uri = new Uri(_address.GetLeftPart(UriPartial.Authority) + path, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using var request = new HttpRequestMessage(method, uri) { Content = content };
        headers?.Invoke(request.Headers);
        return await _client.SendAsync(request, completion, TestContext.Current.CancellationToken);
    }

    public Task<HttpResponseMessage> GetAsync(string path, string? range = null)
        => SendAsync(HttpMethod.Get, path, headers: headers =>
        {
            if (range is not null)
                headers.TryAddWithoutValidation("Range", range);
        });

    public async Task<HttpStatusCode> GetStatusAsync(string path)
    {
        using var response = await GetAsync(path);
        return response.StatusCode;
    }

    public async Task<string> GetTextAsync(string path)
    {
        using var response = await GetAsync(path);
        return await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
    }

    public async Task<JsonElement> GetJsonAsync(string path)
    {
        using var response = await GetAsync(path);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
    }

    /// <summary>The IDs and labels of the vaults.</summary>
    public async Task<IReadOnlyList<(string? Id, string? Label)>> ListVaultsAsync()
        => [.. (await GetJsonAsync("/api/v1/vaults")).EnumerateArray().Select(vault => (vault.GetProperty("vault_id").GetString(), vault.GetProperty("label").GetString()))];

    public static string CreateMarker(string id = VaultIdValue) => $$"""{"format":"sealdrive-vault","layout":1,"vault_id":"{{id}}"}""";

    public static string ObjectPath(string name, string id = VaultIdValue) => $"/api/v1/vaults/{id}/objects/{name}";

    /// <summary>Writes a vault with one object, as an app would.</summary>
    public static void WriteVault(FullPath directory, string id = VaultIdValue)
    {
        WriteObject(directory, Store.Marker, CreateMarker(id));
        WriteObject(directory, "logs/one", "content");
    }

    public static void WriteObject(FullPath directory, string name, string content)
    {
        var path = directory / name;
        Directory.CreateDirectory(path.Parent);
        File.WriteAllText(path, content);
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }
}
