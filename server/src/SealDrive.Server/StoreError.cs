namespace SealDrive.Server;

internal enum StoreError
{
    NotFound,

    /// <summary>A vault that can't be reached now (on an unplugged drive, for example).</summary>
    Unavailable,
    Io,
}
