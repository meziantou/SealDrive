using System.Runtime.InteropServices;

namespace SealDrive.Kit;

/// <summary>A file of a vault opened with <see cref="Vault.OpenReadAsync"/>: decrypts the parts asked for.</summary>
public sealed class VaultReader : IDisposable
{
    private readonly ReaderHandle _handle;

    internal VaultReader(nint handle, long length)
    {
        _handle = new ReaderHandle(handle);
        Length = length;
    }

    /// <summary>The size of the file.</summary>
    public long Length { get; }

    /// <summary>
    /// Decrypts the bytes from <paramref name="offset"/> into <paramref name="buffer"/>. Returns how many: less than
    /// the buffer's length only at the end of the file.
    /// </summary>
    public Task<int> ReadAsync(long offset, Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Blocking.Run(() => Read(offset, buffer.Span), cancellationToken: cancellationToken);

    public void Dispose() => _handle.Dispose();

    private unsafe int Read(long offset, Span<byte> buffer)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        // The reference keeps the reader alive if it is disposed during the call.
        var added = false;
        try
        {
            _handle.DangerousAddRef(ref added);
            fixed (byte* p = buffer)
            {
                return Reply.Take(NativeMethods.sd_reader_read(_handle.DangerousGetHandle(), (ulong)offset, p, (ulong)buffer.Length)).GetInt32();
            }
        }
        finally
        {
            if (added)
            {
                _handle.DangerousRelease();
            }
        }
    }

    private sealed class ReaderHandle : SafeHandle
    {
        public ReaderHandle(nint handle)
            : base(0, ownsHandle: true) => SetHandle(handle);

        public override bool IsInvalid => handle == 0;

        protected override bool ReleaseHandle()
        {
            NativeMethods.sd_reader_free(handle);
            return true;
        }
    }
}
