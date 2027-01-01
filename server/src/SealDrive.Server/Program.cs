using SealDrive.Server;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

// Ignoring them could start the server with another configuration than the expected one.
if (args.Length > 0)
{
    Console.Error.WriteLine("The server has no command-line arguments: use a configuration file (SEALDRIVE_CONFIG) or environment variables");
    return 2;
}

IConfiguration configuration;
ServerConfig config;
try
{
    var file = Environment.GetEnvironmentVariable("SEALDRIVE_CONFIG");
    configuration = new ConfigurationBuilder()
        .AddJsonFile(Path.GetFullPath(string.IsNullOrEmpty(file) ? "sealdrive-server.json" : file), optional: string.IsNullOrEmpty(file), reloadOnChange: false)
        .AddEnvironmentVariables()
        .Build();
    config = ServerConfig.Load(configuration);
}
catch (Exception e) when (e is ConfigurationException or IOException or InvalidDataException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("configuration error: " + (e is InvalidDataException { InnerException: { } inner } ? $"{e.Message} {inner.Message}" : e.Message));
    return 2;
}

try
{
    var app = ServerHost.Create(config, configuration);
    await using (app)
    {
        await app.StartAsync();
        // Machine-readable line for scripts and tests.
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        Console.WriteLine("LISTENING " + new Uri(address).Authority);
        await app.WaitForShutdownAsync();
    }

    return 0;
}
catch (Exception e) when (e is IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("server error: " + e.Message);
    return 1;
}
