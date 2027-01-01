using System.Runtime.InteropServices;

// The core is always next to this assembly.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]

namespace SealDrive.Kit;

/// <summary>
/// The C ABI of crates/sealdrive-ffi (include/sealdrive.h). Every function returning a string returns a JSON
/// document, <c>{"ok": value}</c> or <c>{"error": {"code", "message"}}</c>, to free with <see cref="sd_string_free"/>.
/// Calls block the calling thread.
/// </summary>
internal static partial class NativeMethods
{
    // Resolved as sealdrive_ffi.dll on Windows, libsealdrive_ffi.dylib / .so elsewhere.
    private const string Library = "sealdrive_ffi";

    [LibraryImport(Library)]
    internal static partial void sd_string_free(nint s);

    [LibraryImport(Library)]
    internal static partial nint sd_version();

    [LibraryImport(Library)]
    internal static partial nint sd_password_strength(ReadOnlySpan<byte> password, ulong length);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_probe(string config);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_create_secret(string config, string options, ReadOnlySpan<byte> password, ulong passwordLength, out nint recoveryKey, out nint vault);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_unlock_secret(string config, string credential, ReadOnlySpan<byte> secret, ulong secretLength, out nint vault);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_call_secret(nint vault, string method, string args, ReadOnlySpan<byte> password, ulong passwordLength, out nint recoveryKey);

    [LibraryImport(Library)]
    internal static partial nint sd_vault_export_key_bundle(nint vault, out nint secret);

    [LibraryImport(Library)]
    internal static partial nint sd_secret_data(nint secret);

    [LibraryImport(Library)]
    internal static partial ulong sd_secret_length(nint secret);

    [LibraryImport(Library)]
    internal static partial void sd_secret_free(nint secret);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_identify(string config, string credential, ReadOnlySpan<byte> secret, ulong secretLength);

    [LibraryImport(Library)]
    internal static partial void sd_vault_free(nint vault);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_call(nint vault, string method, string args);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_import_file(nint vault, string parent, string name, string sourcePath, string onConflict, nint transfer);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_import_version(nint vault, string node, string baseVersion, string sourcePath, nint transfer);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_export_file(nint vault, string node, string version, string destPath, nint transfer);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint sd_vault_open_read(nint vault, string node, string version, out nint reader);

    [LibraryImport(Library)]
    internal static unsafe partial nint sd_reader_read(nint reader, ulong offset, byte* buffer, ulong length);

    [LibraryImport(Library)]
    internal static partial void sd_reader_free(nint reader);
}
