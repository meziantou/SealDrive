namespace SealDrive.Server;

internal sealed class StoreException(StoreError error, string? message = null, Exception? innerException = null)
    : Exception(message ?? error.ToString(), innerException)
{
    public StoreError Error { get; } = error;

    /// <summary>The meaning of an error of the file system.</summary>
    public static StoreException FromFileSystem(Exception exception) => exception switch
    {
        StoreException e => e,
        FileNotFoundException or DirectoryNotFoundException => new(StoreError.NotFound, message: null, exception),
        // An object where a folder is expected: no such object.
        IOException e when IsNotADirectory(e) => new(StoreError.NotFound, message: null, exception),
        _ => new(StoreError.Io, exception.Message, exception),
    };

    /// <summary>For <c>catch (Exception e) when (IsFileSystemError(e))</c>.</summary>
    public static bool IsFileSystemError(Exception exception) => exception is IOException or UnauthorizedAccessException;

    // .NET keeps `errno` as is (ENOTDIR), and a Win32 error as an `HRESULT` (ERROR_DIRECTORY).
    private static bool IsNotADirectory(IOException exception)
        => OperatingSystem.IsWindows() ? (exception.HResult & 0xFFFF) is 267 : exception.HResult is 20;
}
