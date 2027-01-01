using Meziantou.Framework;

namespace SealDrive.Server.Tests;

public sealed class ApiTests
{
    private const string Id = TestServer.VaultIdValue;
    private const string VaultPath = "/api/v1/vaults/" + Id;

    private static CancellationToken CancellationToken => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ObjectsAreRead()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath;
        TestServer.WriteVault(vault);
        TestServer.WriteObject(vault, "packs/ab/abcdef", "0123456789");
        await using var server = await TestServer.StartAsync(vault);

        var path = TestServer.ObjectPath("packs/ab/abcdef");
        var response = await server.GetAsync(path);
        Assert.Equal("private, max-age=31536000, immutable", GetHeader(response, "Cache-Control", raw: true));
        Assert.Equal("\"packs/ab/abcdef\"", GetHeader(response, "ETag"));
        Assert.Equal("0123456789", await response.Content.ReadAsStringAsync(CancellationToken));

        response = await server.GetAsync(path, range: "bytes=2-5");
        Assert.Equal(HttpStatusCode.PartialContent, response.StatusCode);
        Assert.Equal("bytes 2-5/10", GetHeader(response, "Content-Range"));
        Assert.Equal("2345", await response.Content.ReadAsStringAsync(CancellationToken));

        response = await server.GetAsync(path, range: "bytes=50-60");
        Assert.Equal(HttpStatusCode.RequestedRangeNotSatisfiable, response.StatusCode);
        Assert.Equal("bytes */10", GetHeader(response, "Content-Range"));

        // An invalid range is ignored (RFC 9110 §14.2).
        foreach (var ignored in (string[])["bytes=5-2", "bytes=x-3", "items=0-1", "bytes=0-1,3-4"])
        {
            response = await server.GetAsync(path, ignored);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("0123456789", await response.Content.ReadAsStringAsync(CancellationToken));
        }

        // Neither a folder nor something inside a file is an object.
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(TestServer.ObjectPath("packs/ab")));
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(TestServer.ObjectPath("logs/one/two")));
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync(TestServer.ObjectPath("logs/none")));
        response = await server.SendAsync(HttpMethod.Head, path);
        Assert.Equal("10", GetHeader(response, "Content-Length"));

        // Listing with prefix and paging.
        for (var i = 0; i < 7; i++)
        {
            TestServer.WriteObject(vault, $"logs/l{i}", "x");
        }

        var names = new List<string?>();
        string? cursor = null;
        do
        {
            var page = await server.GetJsonAsync($"{VaultPath}/objects?prefix=logs%2Fl&limit=3" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
            names.AddRange(page.GetProperty("items").EnumerateArray().Select(item => item.GetProperty("name").GetString()));
            cursor = page.GetProperty("next_cursor").GetString();
        }
        while (cursor is not null);
        Assert.Equal(Enumerable.Range(0, 7).Select(i => $"logs/l{i}"), names);
        Assert.Equal(HttpStatusCode.BadRequest, await server.GetStatusAsync($"{VaultPath}/objects?limit=-1"));
        Assert.Equal(HttpStatusCode.BadRequest, await server.GetStatusAsync($"{VaultPath}/objects?prefix=../"));

        // Labels show up in the vault list: the last one.
        Assert.Equal([(Id, vault.Name)], await server.ListVaultsAsync());
        TestServer.WriteObject(vault, "labels/aa.json", """{"label":"Photos","updated":5}""");
        TestServer.WriteObject(vault, "labels/bb.json", """{"label":"Old","updated":4}""");
        TestServer.WriteObject(vault, "labels/cc.json", "damaged");
        Assert.Equal([(Id, "Photos")], await server.ListVaultsAsync());
    }

    /// <summary>There is no login: whatever is asked for, the vault stays as it is.</summary>
    [Fact]
    public async Task NoRequestChangesAVault()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "vault";
        TestServer.WriteVault(vault);
        // As mounted in the container: the server can't count on writing there.
        SetReadOnly(vault, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            await using var server = await TestServer.StartAsync(vault);
            Assert.Equal("content", await server.GetTextAsync(TestServer.ObjectPath("logs/one")));
            Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync("/health"));
        }
        finally
        {
            SetReadOnly(vault, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        await using var other = await TestServer.StartAsync(vault);
        foreach (var path in (string[])[VaultPath, "/api/v1/vaults/" + new string('f', 32), VaultPath + "/objects", VaultPath + "/objects:delete", TestServer.ObjectPath("logs/one"), TestServer.ObjectPath("logs/two"), TestServer.ObjectPath(Store.Marker)])
        {
            foreach (var method in (HttpMethod[])[HttpMethod.Put, HttpMethod.Post, HttpMethod.Patch, HttpMethod.Delete, HttpMethod.Options])
            {
                var response = await other.SendAsync(method, path, new StringContent(TestServer.CreateMarker()), headers => headers.TryAddWithoutValidation("If-None-Match", "*"));
                Assert.True(response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed, $"{method} {path}: {response.StatusCode}");
            }
        }

        Assert.Equal([vault / "logs" / "one", vault / Store.Marker], Directory.GetFiles(temporaryDirectory.FullPath, "*", SearchOption.AllDirectories).Select(FullPath.FromPath).Order());
        Assert.Equal("content", await File.ReadAllTextAsync(vault / "logs" / "one", CancellationToken));

        static void SetReadOnly(FullPath vault, UnixFileMode mode)
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(vault, mode);
                File.SetUnixFileMode(vault / "logs", mode);
            }
        }
    }

    [Theory]
    [InlineData("../secret.txt")]
    [InlineData("..%2fsecret.txt")]
    [InlineData("%2e%2e/secret.txt")]
    [InlineData("%2e%2e%2f%2e%2e%2f%2e%2e%2fsecret.txt")]
    [InlineData("logs/../../secret.txt")]
    [InlineData("..\\secret.txt")]
    [InlineData("tmp/x")]
    [InlineData("Logs/A")]
    [InlineData("a/b/c/d/e")]
    [InlineData(".hidden")]
    [InlineData("logs/x%00y")]
    [InlineData("logs//x")]
    [InlineData("logs/")]
    public async Task PathTraversalAndInvalidNamesAreRejected(string name)
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var vault = temporaryDirectory.FullPath / "vault";
        TestServer.WriteVault(vault);
        foreach (var secret in (FullPath[])[temporaryDirectory.FullPath / "secret.txt", vault / ".hidden", vault / "tmp" / "x"])
        {
            Directory.CreateDirectory(secret.Parent);
            await File.WriteAllTextAsync(secret, "server secret", CancellationToken);
        }

        await using var server = await TestServer.StartAsync(vault);
        var response = await server.GetAsync(TestServer.ObjectPath(name));
        Assert.True(response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NotFound, response.StatusCode.ToString());
        Assert.DoesNotContain("server secret", await response.Content.ReadAsStringAsync(CancellationToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("../../etc")]
    [InlineData("ZZZ")]
    [InlineData("0123")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF")]
    public async Task InvalidVaultIdsAreRejected(string id)
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        await using var server = await TestServer.StartAsync(temporaryDirectory.FullPath);
        Assert.True(await server.GetStatusAsync($"/api/v1/vaults/{id}/objects") is HttpStatusCode.BadRequest or HttpStatusCode.NotFound);
    }

    /// <summary>A web site can make its own name lead to this server, and its pages then read the answers.</summary>
    [Fact]
    public async Task OnlyTheConfiguredHostNamesAreAnswered()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        TestServer.WriteVault(temporaryDirectory.FullPath);
        var config = ServerConfig.Create(new() { Listen = "127.0.0.1:0", Folders = [temporaryDirectory.FullPath], HostNames = ["vault.example.com", "100.64.0.1", "fd00::1"] });
        await using var server = await TestServer.StartAsync(config);
        foreach (var (host, expected) in ((string, HttpStatusCode)[])
        [
            ("localhost:8080", HttpStatusCode.OK),
            ("127.0.0.1", HttpStatusCode.OK),
            ("[::1]:8080", HttpStatusCode.OK),
            ("vault.example.com", HttpStatusCode.OK),
            ("VAULT.example.com:443", HttpStatusCode.OK),
            ("100.64.0.1:8080", HttpStatusCode.OK),
            ("[fd00::1]:8080", HttpStatusCode.OK),
            ("evil.example", HttpStatusCode.BadRequest),
            ("evil.vault.example.com", HttpStatusCode.BadRequest),
            ("vault.example.com.evil.example", HttpStatusCode.BadRequest),
            ("100.64.0.2", HttpStatusCode.BadRequest),
        ])
        {
            foreach (var path in (string[])["/api/v1/vaults", TestServer.ObjectPath("logs/one"), "/health"])
            {
                // What a client says about another name changes nothing.
                var response = await server.SendAsync(HttpMethod.Get, path, headers: headers =>
                {
                    headers.Host = host;
                    headers.Add("X-Forwarded-Host", "localhost");
                });
                Assert.Equal(expected, response.StatusCode);
            }
        }
    }

    [Fact]
    public async Task HealthTellsWhetherTheFoldersCanBeRead()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var folder = temporaryDirectory.FullPath / "drive";
        await using var server = await TestServer.StartAsync(temporaryDirectory.FullPath, folder);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync("/alive"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await server.GetStatusAsync("/health"));
        Directory.CreateDirectory(folder);
        Assert.Equal(HttpStatusCode.OK, await server.GetStatusAsync("/health"));
    }

    [Fact]
    public async Task ShutdownLetsRequestsInFlightFinish()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        TestServer.WriteVault(temporaryDirectory.FullPath);
        // More than what the connection holds: the server waits for the client to read.
        const int Length = 64 << 20;
        await using (var file = File.Create(temporaryDirectory.FullPath / "logs" / "large"))
        {
            file.SetLength(Length);
        }

        await using var server = await TestServer.StartAsync(temporaryDirectory.FullPath);
        using var response = await server.SendAsync(HttpMethod.Get, TestServer.ObjectPath("logs/large"), completion: HttpCompletionOption.ResponseHeadersRead);
        var stop = server.StopAsync();
        await Task.Delay(200, CancellationToken);
        Assert.False(stop.IsCompleted, "waits for the request in flight");

        Assert.HasCount(Length, await response.Content.ReadAsByteArrayAsync(CancellationToken));
        await stop.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);
        await Assert.ThrowsAsync<HttpRequestException>(() => server.GetAsync("/alive"));
    }

    [Fact]
    public async Task WebAppAndHeaders()
    {
        await using var temporaryDirectory = TemporaryDirectory.Create();
        var web = temporaryDirectory.FullPath / "web";
        Directory.CreateDirectory(web / "assets");
        await File.WriteAllTextAsync(web / "index.html", "<!doctype html><title>SealDrive</title>", CancellationToken);
        await File.WriteAllTextAsync(web / "sw.js", "self", CancellationToken);
        await File.WriteAllTextAsync(web / "manifest.webmanifest", "{}", CancellationToken);
        await File.WriteAllTextAsync(web / "assets" / "app-123.js", "console.log(1)", CancellationToken);
        await File.WriteAllTextAsync(web / "assets" / "core-123.wasm", "wasm", CancellationToken);
        await File.WriteAllTextAsync(temporaryDirectory.FullPath / "secret.txt", "server secret", CancellationToken);
        await using var server = await TestServer.StartAsync(TestServer.CreateConfig(temporaryDirectory.FullPath) with { WebDirectory = web });

        // The page answers for every address of the app.
        foreach (var path in (string[])["/", "/index.html", "/vault/abc/folder"])
        {
            var page = await server.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Equal("text/html", page.Content.Headers.ContentType?.MediaType);
            var policy = GetHeader(page, "Content-Security-Policy");
            Assert.Contains("default-src 'none'", policy, StringComparison.Ordinal);
            Assert.Contains("connect-src 'self';", policy, StringComparison.Ordinal);
            Assert.Equal("same-origin", GetHeader(page, "Cross-Origin-Opener-Policy"));
            Assert.Equal("require-corp", GetHeader(page, "Cross-Origin-Embedder-Policy"));
            Assert.Equal("nosniff", GetHeader(page, "X-Content-Type-Options"));
            Assert.Equal("no-cache", GetHeader(page, "Cache-Control"));
            Assert.Contains("SealDrive", await page.Content.ReadAsStringAsync(CancellationToken), StringComparison.Ordinal);
        }

        Assert.Equal("no-cache", GetHeader(await server.GetAsync("/sw.js"), "Cache-Control"));
        Assert.Equal("application/manifest+json", (await server.GetAsync("/manifest.webmanifest")).Content.Headers.ContentType?.MediaType);
        // Browsers only compile it while it downloads with this type.
        Assert.Equal("application/wasm", (await server.GetAsync("/assets/core-123.wasm")).Content.Headers.ContentType?.MediaType);
        Assert.DoesNotContain("server secret", await server.GetTextAsync("/..%2fsecret.txt"), StringComparison.Ordinal);

        var response = await server.GetAsync("/assets/app-123.js");
        Assert.Equal("public, max-age=31536000, immutable", GetHeader(response, "Cache-Control", raw: true));
        Assert.Equal("console.log(1)", await response.Content.ReadAsStringAsync(CancellationToken));
        // A script of an older version is missing; the page instead of it, kept for a year, would break the app.
        response = await server.GetAsync("/assets/app-000.js");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("no-store", GetHeader(response, "Cache-Control"));
        // Nor the page instead of an API.
        Assert.Equal(HttpStatusCode.NotFound, await server.GetStatusAsync("/api/v2/info"));

        // Other sites can neither read an answer nor use it in their pages.
        response = await server.SendAsync(HttpMethod.Get, "/api/v1/vaults", headers: headers => headers.Add("Origin", "https://evil.example"));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.Equal("same-origin", GetHeader(response, "Cross-Origin-Resource-Policy"));
        Assert.Equal("no-store", GetHeader(response, "Cache-Control"));
    }

    private static string? GetHeader(HttpResponseMessage response, string name, bool raw = false)
    {
        if (raw && response.Headers.NonValidated.TryGetValues(name, out var values))
            return values.ToString();

        return response.Headers.TryGetValues(name, out var result) || response.Content.Headers.TryGetValues(name, out result) ? string.Join(", ", result) : null;
    }
}
