using System.Globalization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.Primitives;

namespace SealDrive.Server;

/// <summary>HTTP API v1 (spec 11 §3): the encrypted objects of the vaults, to read. No request changes anything.</summary>
internal sealed class Api(Store store)
{
    private const int DefaultPageSize = 1000;
    private const int MaxPageSize = 5000;
    private const int CopyBufferSize = 256 * 1024;

    public void Map(IEndpointRouteBuilder routes)
    {
        var api = routes.MapGroup("/api/v1");
        api.MapGet("/vaults", ListVaultsAsync);
        api.MapGet("/vaults/{id}/objects", ListObjectsAsync);
        api.MapMethods("/vaults/{id}/objects/{**name}", [HttpMethods.Get, HttpMethods.Head], GetObjectAsync);
    }

    private Task ListVaultsAsync(HttpContext context)
        => WriteJsonAsync(context, [.. store.GetVaults().Select(vault => new VaultResponse(vault.Id.Value, vault.Label))], ApiJsonContext.Default.IReadOnlyListVaultResponse);

    private Task ListObjectsAsync(HttpContext context)
    {
        var vault = GetVault(context);
        var prefix = GetQueryValue("prefix") ?? "";
        if (prefix.Length > 255 || prefix.Contains("..", StringComparison.Ordinal) || prefix.StartsWith('/', StringComparison.Ordinal))
            throw ApiException.Invalid("invalid prefix");

        var limit = DefaultPageSize;
        if (GetQueryValue("limit") is { } value)
        {
            if (!ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var requested))
                throw ApiException.Invalid("invalid limit");

            limit = (int)Math.Clamp(requested, 1, MaxPageSize);
        }

        var page = store.List(vault, prefix, GetQueryValue("cursor"), limit);
        return WriteJsonAsync(context, new ObjectsResponse(page.Items, page.NextCursor), ApiJsonContext.Default.ObjectsResponse);

        string? GetQueryValue(string name) => context.Request.Query.TryGetValue(name, out var values) ? values[^1] : null;
    }

    private async Task GetObjectAsync(HttpContext context)
    {
        var vault = GetVault(context);
        var name = GetObjectName(context);
        var file = store.Open(vault, name);
        await using (file.ConfigureAwait(false))
        {
            var length = file.Length;
            var response = context.Response;
            var range = HttpMethods.IsHead(context.Request.Method) ? default : ByteRange.Parse(GetSingleValue(context.Request.Headers.Range), length);
            if (range.Kind is ByteRangeKind.Unsatisfiable)
            {
                response.StatusCode = StatusCodes.Status416RangeNotSatisfiable;
                response.Headers.ContentRange = string.Create(CultureInfo.InvariantCulture, $"bytes */{length}");
                return;
            }

            // Objects never change.
            response.Headers.CacheControl = "private, max-age=31536000, immutable";
            response.Headers.ETag = $"\"{name}\"";
            response.Headers.AcceptRanges = "bytes";
            response.ContentType = "application/octet-stream";
            response.ContentLength = length;
            if (range.Kind is ByteRangeKind.Partial)
            {
                response.StatusCode = StatusCodes.Status206PartialContent;
                response.Headers.ContentRange = string.Create(CultureInfo.InvariantCulture, $"bytes {range.Start}-{range.End}/{length}");
                response.ContentLength = range.End - range.Start + 1;
                file.Seek(range.Start, SeekOrigin.Begin);
            }

            if (!HttpMethods.IsHead(context.Request.Method))
                await StreamCopyOperation.CopyToAsync(file, response.Body, response.ContentLength, CopyBufferSize, context.RequestAborted).ConfigureAwait(false);
        }
    }

    public static Task WriteJsonAsync<T>(HttpContext context, T value, JsonTypeInfo<T> type)
        => context.Response.WriteAsJsonAsync(value, type, contentType: "application/json", context.RequestAborted);

    private static VaultId GetVault(HttpContext context)
        => VaultId.TryParse(context.GetRouteValue("id") as string, out var vault) ? vault : throw ApiException.Invalid("invalid vault id");

    private static ObjectName GetObjectName(HttpContext context)
        => ObjectName.TryParse(context.GetRouteValue("name") as string, out var name) ? name : throw ApiException.Invalid("invalid object name");

    private static string? GetSingleValue(StringValues values) => values.Count is 1 ? values[0] : null;
}
