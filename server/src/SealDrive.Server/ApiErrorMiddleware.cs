namespace SealDrive.Server;

/// <summary>Turns the errors of the API into responses.</summary>
internal sealed partial class ApiErrorMiddleware(RequestDelegate next, ILogger<ApiErrorMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // The client is gone.
        }
        catch (StoreException e) when (!context.Response.HasStarted)
        {
            if (e.Error is StoreError.Io)
                LogStorageError(e);

            await WriteAsync(context, ApiException.FromStore(e)).ConfigureAwait(false);
        }
        catch (ApiException e) when (!context.Response.HasStarted)
        {
            await WriteAsync(context, e).ConfigureAwait(false);
        }
        catch (Exception e) when (!context.Response.HasStarted)
        {
            LogUnexpectedError(e);
            await WriteAsync(context, new ApiException(StatusCodes.Status500InternalServerError, "internal", "internal error")).ConfigureAwait(false);
        }
    }

    private static Task WriteAsync(HttpContext context, ApiException exception)
    {
        context.Response.StatusCode = exception.StatusCode;
        return Api.WriteJsonAsync(context, new ErrorResponse(exception.Code, exception.Message), ApiJsonContext.Default.ErrorResponse);
    }

    [LoggerMessage(LogLevel.Error, "Storage error")]
    private partial void LogStorageError(Exception exception);

    [LoggerMessage(LogLevel.Error, "Unexpected error")]
    private partial void LogUnexpectedError(Exception exception);
}
