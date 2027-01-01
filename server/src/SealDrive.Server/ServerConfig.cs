using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using Meziantou.Framework;

namespace SealDrive.Server;

/// <summary>The validated configuration of the server (spec 11 §6).</summary>
internal sealed record ServerConfig
{
    public const string SectionName = "SealDrive";

    /// <summary>The names of this computer for itself: always accepted.</summary>
    private static readonly ImmutableArray<string> LocalHostNames = ["localhost", "127.0.0.1", "[::1]"];

    public IPEndPoint Listen { get; init; } = new(IPAddress.Loopback, 8080);

    /// <summary>The names that browsers use for the server. Requests for any other name are refused.</summary>
    public ImmutableArray<string> HostNames { get; init; } = LocalHostNames;

    /// <summary>Each one is a vault, or directly contains vaults.</summary>
    public required ImmutableArray<FullPath> Folders { get; init; }

    /// <summary>The built web app, or <see langword="null"/> not to serve it.</summary>
    public FullPath? WebDirectory { get; init; }

    /// <exception cref="ConfigurationException">A value is missing, invalid or unknown.</exception>
    public static ServerConfig Load(IConfiguration configuration)
    {
        var section = configuration.GetSection(SectionName);
        var settings = new ServerSettings();
        try
        {
            section.Bind(settings, options => options.ErrorOnUnknownConfiguration = true);
        }
        catch (InvalidOperationException e)
        {
            throw new ConfigurationException(e.Message, e);
        }

        // The .NET container images set it. `Listen` can't be set in the image: when it builds for several architectures, the SDK
        // cuts the values of environment variables at the first colon.
        if (string.IsNullOrEmpty(settings.Listen) && configuration["ASPNETCORE_HTTP_PORTS"] is { Length: > 0 } port)
            settings.Listen = $"0.0.0.0:{port}";

        return Create(settings);
    }

    public static ServerConfig Create(ServerSettings settings)
    {
        if (settings.Folders is not { Count: > 0 } folders)
            throw new ConfigurationException("Folders is required: the folder of a vault, or a folder that contains vaults");

        return new ServerConfig
        {
            Listen = ParseListen(settings.Listen ?? "127.0.0.1:8080"),
            HostNames = [.. LocalHostNames, .. (settings.HostNames ?? []).Select(ValidateHostName)],
            Folders = [.. folders.Select(folder => string.IsNullOrWhiteSpace(folder) ? throw new ConfigurationException("Folders: a path is empty") : FullPath.FromPath(folder))],
            WebDirectory = GetWebDirectory(settings.WebDir),
        };
    }

    private static IPEndPoint ParseListen(string value)
    {
        // `IPEndPoint` also accepts an address without a port, and a number alone as an address.
        if (IPEndPoint.TryParse(value, out var endPoint) && value.EndsWith(string.Create(CultureInfo.InvariantCulture, $":{endPoint.Port}"), StringComparison.Ordinal))
            return endPoint;

        throw new ConfigurationException($"Listen: '{value}' is not an IP address and a port, such as 127.0.0.1:8080");
    }

    /// <summary>
    /// A name or an address, without a port. Not <c>*</c>, nor <c>0.0.0.0</c>, which mean any name for the host filter: any web
    /// site could then make its own name lead here, and read the vaults through the browser of a visitor.
    /// </summary>
    private static string ValidateHostName(string name)
    {
        var isValid = Uri.CheckHostName(name) switch
        {
            UriHostNameType.Dns => true,
            UriHostNameType.IPv4 or UriHostNameType.IPv6 => IPAddress.TryParse(name, out var address) && !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any),
            _ => false,
        };
        if (!isValid)
            throw new ConfigurationException($"HostNames: '{name}' is not the name or the address of the server, such as vault.example.com");

        return Uri.CheckHostName(name) is UriHostNameType.IPv6 && !name.StartsWith('[', StringComparison.Ordinal) ? $"[{name}]" : name;
    }

    private static FullPath? GetWebDirectory(string? configured)
    {
        if (!string.IsNullOrEmpty(configured))
        {
            var directory = FullPath.FromPath(configured);
            return File.Exists(directory / "index.html") ? directory : throw new ConfigurationException($"WebDir: '{directory}' has no index.html (build the web app first)");
        }

        // `dotnet publish` puts the web app next to the server.
        var published = FullPath.FromPath(AppContext.BaseDirectory) / "web";
        return File.Exists(published / "index.html") ? published : null;
    }
}
