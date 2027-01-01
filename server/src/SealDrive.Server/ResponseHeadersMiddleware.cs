using Microsoft.Net.Http.Headers;

namespace SealDrive.Server;

/// <summary>CSP and other security headers (spec 10 §7), and <c>no-store</c> on API responses. No CORS header: other sites can't read anything.</summary>
internal sealed class ResponseHeadersMiddleware(RequestDelegate next)
{
    private const string ContentSecurityPolicy =
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; "
        + "connect-src 'self'; frame-src 'self' blob:; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    public Task InvokeAsync(HttpContext context)
    {
        var isApi = context.Request.Path.StartsWithSegments("/api", StringComparison.Ordinal);
        // When the response starts: its status and its own `Cache-Control` are known.
        context.Response.OnStarting(() =>
        {
            if (isApi)
                SetApiHeaders(context.Response);
            else
                SetWebAppHeaders(context);

            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            // Not in the pages of other sites either, even where they can't read it.
            context.Response.Headers["Cross-Origin-Resource-Policy"] = "same-origin";
            return Task.CompletedTask;
        });

        return next(context);
    }

    private static void SetApiHeaders(HttpResponse response)
    {
        if (!response.Headers.ContainsKey(HeaderNames.CacheControl))
            response.Headers.CacheControl = "no-store";
    }

    private static void SetWebAppHeaders(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = ContentSecurityPolicy;
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Embedder-Policy"] = "require-corp";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=(), payment=(), publickey-credentials-get=(self), publickey-credentials-create=(self)";

        if (context.Request.Path.StartsWithSegments("/assets", StringComparison.Ordinal))
        {
            // Not for a file that is missing: it may be there after the next update.
            headers.CacheControl = context.Response.StatusCode is (>= 200 and < 300) or StatusCodes.Status304NotModified ? "public, max-age=31536000, immutable" : "no-store";
        }
        else if (context.Response.ContentType?.StartsWith("text/html", StringComparison.Ordinal) is true || context.Request.Path.Value is "/sw.js" or "/index.html")
        {
            // The page, whatever its address, and the service worker: they name the current assets.
            headers.CacheControl = "no-cache";
        }
    }
}
