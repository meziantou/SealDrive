namespace SealDrive.Server;

/// <summary>An error answered as <c>{ "error": "&lt;code&gt;", "message": "…" }</c>.</summary>
internal sealed class ApiException(int statusCode, string code, string message, Exception? innerException = null) : Exception(message, innerException)
{
    public int StatusCode { get; } = statusCode;

    public string Code { get; } = code;

    public static ApiException Invalid(string message) => new(StatusCodes.Status400BadRequest, "invalid", message);

    public static ApiException FromStore(StoreException exception) => exception.Error switch
    {
        StoreError.NotFound => new(StatusCodes.Status404NotFound, "not_found", "not found", exception),
        StoreError.Unavailable => new(StatusCodes.Status503ServiceUnavailable, "unavailable", "the folder of the vault can't be reached", exception),
        _ => new(StatusCodes.Status500InternalServerError, "io", "storage error", exception),
    };
}
