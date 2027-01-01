using Meziantou.AspNetCore.ServiceDefaults;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.FileProviders;

namespace SealDrive.Server;

/// <summary>Builds the web server (spec 11). It never sees keys or plaintext, and never writes to a vault.</summary>
internal static class ServerHost
{
    /// <param name="configuration">The levels of the logs, for example.</param>
    public static WebApplication Create(ServerConfig config, IConfiguration? configuration = null)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        if (configuration is not null)
            builder.Configuration.AddConfiguration(configuration);

        builder.Logging.ClearProviders().AddJsonConsole();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(config.Listen, listen => listen.Protocols = HttpProtocols.Http1);
            // Slow-loris protection: a client must send the request headers within this time (SRV-SEC-04).
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            // Slow connections are fine, and so is a player that pauses a video.
            options.Limits.MinResponseDataRate = null;
        });

        // On shutdown, requests in flight get this long to finish.
        builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(30));
        builder.Services.AddSingleton(config);
        builder.Services.AddSingleton<Store>();
        builder.Services.AddSingleton<Api>();
        // The server has no login. Without this, any web site could make its own name lead here (DNS rebinding), and read the vaults
        // through the browser of a visitor.
        builder.Services.AddHostFiltering(options =>
        {
            options.AllowedHosts = [.. config.HostNames];
            options.AllowEmptyHosts = false;
        });

        // Health endpoints and telemetry. `Build` registers them with these options.
        builder.UseMeziantouConventions(options =>
        {
            // Anyone can send these headers: they would defeat the check of the host name.
            options.ForwardedHeaders.ForwardedHeaders = ForwardedHeaders.None;
            // The proxy in front terminates TLS.
            options.Https.Enabled = false;
            // No request changes anything.
            options.AntiForgery.Enabled = false;
            options.OpenApi.Enabled = false;
        });
        builder.Services.AddHealthChecks().AddCheck<StorageHealthCheck>("storage");

        var app = builder.Build();
        app.UseHostFiltering();
        app.UseMiddleware<ResponseHeadersMiddleware>();
        app.UseMiddleware<ApiErrorMiddleware>();
        if (config.WebDirectory is { } directory)
        {
            // Before the routing: once it has selected the page (below), the files are not looked for.
            app.UseStaticFiles(new StaticFileOptions { FileProvider = new PhysicalFileProvider(directory), ServeUnknownFileTypes = true });
        }

        app.UseRouting();
        app.Services.GetRequiredService<Api>().Map(app);
        if (config.WebDirectory is { } web)
        {
            app.MapFallback("{**path}", context => GetPageAsync(context, web / "index.html"));
        }

        return app;
    }

    /// <summary>The web app handles its own addresses.</summary>
    private static Task GetPageAsync(HttpContext context, string index)
    {
        var path = context.Request.Path;
        // A page instead of a missing script would hide that the app was updated.
        if (path.StartsWithSegments("/assets", StringComparison.Ordinal) || path.StartsWithSegments("/api", StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }

        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return Task.CompletedTask;
        }

        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.SendFileAsync(index, context.RequestAborted);
    }
}
