namespace SealDrive.Server;

internal enum ByteRangeKind
{
    /// <summary>Invalid or unsupported (several ranges, another unit): ignored, the whole object is sent.</summary>
    Full,

    /// <summary><c>Start &lt;= End &lt; length</c>.</summary>
    Partial,

    /// <summary>Valid but outside the object: <c>416</c>.</summary>
    Unsatisfiable,
}
