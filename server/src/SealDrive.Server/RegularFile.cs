using System.Runtime.InteropServices;
using Meziantou.Framework;
using Microsoft.Win32.SafeHandles;

namespace SealDrive.Server;

/// <summary>
/// Opens files of a configured folder: only regular files, without following a link below the folder (spec 11 §2). Named pipes,
/// sockets and devices are refused without waiting for them: a pipe would otherwise block the thread until something writes to it.
/// </summary>
internal static partial class RegularFile
{
    /// <summary>Opens <c>folder/segments[0]/segments[1]/…</c> for reading.</summary>
    /// <param name="folder">A folder that the configuration names. It may be a link, or be reached through one.</param>
    /// <param name="segments">The names below it: at least one, each a single name.</param>
    /// <exception cref="FileNotFoundException">There is no such file, or it is not a regular file, or a link leads to it.</exception>
    public static FileStream Open(FullPath folder, params ReadOnlySpan<string> segments)
    {
        SafeFileHandle? handle = null;
        try
        {
            handle = OperatingSystem.IsWindows() ? OpenOnWindows(folder, segments) : OpenOnUnix(folder, segments);
            if (handle.Type is not FileHandleType.RegularFile)
                throw NotAFile(segments);

            if (!OperatingSystem.IsWindows())
                MakeBlocking(handle);

            var file = new FileStream(handle, FileAccess.Read, bufferSize: 0);
            handle = null;
            return file;
        }
        finally
        {
            handle?.Dispose();
        }
    }

    private static FileNotFoundException NotAFile(ReadOnlySpan<string> segments) => new($"'{string.Join('/', segments)}' is not a regular file");

    /// <summary>A link can still take the place of a folder between its check and the opening: Windows has no simple way to open relative to a folder.</summary>
    private static SafeFileHandle OpenOnWindows(FullPath folder, ReadOnlySpan<string> segments)
    {
        var path = folder;
        foreach (var segment in segments)
        {
            path /= segment;
            // Files that OneDrive has not downloaded yet are reparse points too, but not links.
            var info = new FileInfo(path);
            if (info.Attributes is var attributes && (int)attributes is not -1 && attributes.HasFlag(FileAttributes.ReparsePoint) && info.LinkTarget is not null)
                throw NotAFile(segments);
        }

        // Without a lock on the file: the vault may be in use by an app, or by a synchronization tool.
        return File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.Asynchronous);
    }

    /// <summary>Opens each folder relative to the previous one: nothing can be replaced by a link between a check and the opening.</summary>
    private static SafeFileHandle OpenOnUnix(FullPath folder, ReadOnlySpan<string> segments)
    {
        var flags = OpenFlags.Current;
        var current = Check(Retry(() => NativeOpen(folder, flags.Directory | flags.CloseOnExec)), folder);
        for (var i = 0; i < segments.Length; i++)
        {
            using var parent = current;
            var name = segments[i];
            // Not blocking, for a pipe. It changes nothing for a regular file.
            var options = flags.NoFollow | flags.NonBlocking | flags.CloseOnExec | (i == segments.Length - 1 ? 0 : flags.Directory);
            current = Check(Retry(() => NativeOpenAt(parent, name, options)), name);
        }

        return current;

        static SafeFileHandle Check((SafeFileHandle Handle, int Error) opened, string name)
        {
            if (!opened.Handle.IsInvalid)
                return opened.Handle;

            opened.Handle.Dispose();
            var message = $"'{name}' can't be opened (error {opened.Error})";
            throw opened.Error switch
            {
                OpenFlags.NoEntry or OpenFlags.NotADirectory => new FileNotFoundException(message),
                OpenFlags.AccessDenied or OpenFlags.NotPermitted => new UnauthorizedAccessException(message),
                // A link, a socket, or a device without a driver.
                var error when error == OpenFlags.Current.TooManyLinks || error == OpenFlags.Current.NotSupported || error is OpenFlags.NoDevice or OpenFlags.NoSuchDevice => new FileNotFoundException(message),
                var error => new IOException(message, error),
            };
        }
    }

    /// <summary>.NET would read at the position of the handle, and not where it is asked to.</summary>
    private static void MakeBlocking(SafeFileHandle handle)
    {
        const int SetFlags = 4;
        if (NativeControl(handle, SetFlags, 0, 0, 0, 0, 0, 0, 0) is -1)
            throw new IOException("The file can't be read", Marshal.GetLastPInvokeError());
    }

    /// <summary>Opens again when a signal has interrupted the call.</summary>
    private static (SafeFileHandle Handle, int Error) Retry(Func<SafeFileHandle> open)
    {
        while (true)
        {
            var handle = open();
            var error = handle.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
            if (error is not OpenFlags.Interrupted)
                return (handle, error);

            handle.Dispose();
        }
    }

    // Without a mode: nothing is created.
    [LibraryImport("libc", EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial SafeFileHandle NativeOpen(string path, int flags);

    [LibraryImport("libc", EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial SafeFileHandle NativeOpenAt(SafeFileHandle folder, string name, int flags);

    /// <summary>
    /// The third argument is a variable one, which .NET can't declare. Apple's ARM64 processors take it on the stack, after the eight
    /// registers, and the others in the third register: with zeros everywhere, it is zero for all of them.
    /// </summary>
    [LibraryImport("libc", EntryPoint = "fcntl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int NativeControl(SafeFileHandle file, int command, nint a, nint b, nint c, nint d, nint e, nint f, nint onStack);

    /// <summary>The values of <c>fcntl.h</c> and <c>errno.h</c>, which depend on the system.</summary>
    private sealed record OpenFlags(int Directory, int NoFollow, int NonBlocking, int CloseOnExec, int TooManyLinks, int NotSupported)
    {
        public const int NotPermitted = 1;
        public const int NoEntry = 2;
        public const int Interrupted = 4;
        public const int NoDevice = 6;
        public const int AccessDenied = 13;
        public const int NoSuchDevice = 19;
        public const int NotADirectory = 20;

        public static OpenFlags Current { get; } = Create();

        private static OpenFlags Create()
        {
            if (!OperatingSystem.IsLinux())
                return new(0x10_0000, 0x100, 0x4, 0x100_0000, TooManyLinks: 62, NotSupported: 102);

            var isArm = RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Arm64 or Architecture.Armv6 or Architecture.Ppc64le;
            return new(isArm ? 0x4000 : 0x1_0000, isArm ? 0x8000 : 0x2_0000, 0x800, 0x8_0000, TooManyLinks: 40, NotSupported: 95);
        }
    }
}
