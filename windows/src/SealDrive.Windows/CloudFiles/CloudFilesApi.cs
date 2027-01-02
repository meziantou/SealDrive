using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.CloudFilters;
using Windows.Win32.Storage.FileSystem;
using Windows.Win32.System.Ioctl;

namespace SealDrive.Windows.CloudFiles;

/// <summary>What a placeholder stores about its vault node: the node and the version its content comes from.</summary>
public readonly record struct PlaceholderIdentity(string Node, string Version)
{
    private const string Prefix = "cs1|";

    public byte[] ToBytes() => Encoding.ASCII.GetBytes($"{Prefix}{Node}|{Version}");

    public static PlaceholderIdentity? Parse(ReadOnlySpan<byte> bytes)
    {
        var s = Encoding.ASCII.GetString(bytes);
        if (!s.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        var parts = s[Prefix.Length..].Split('|');
        return parts.Length == 2 && parts[0].Length == 32 ? new PlaceholderIdentity(parts[0], parts[1]) : null;
    }
}

/// <summary>A directory entry, with its Cloud Files state.</summary>
internal readonly record struct LocalEntry(string Name, bool IsDirectory, CF_PLACEHOLDER_STATE State, long Size, FileAttributes Attributes, uint ReparseTag = 0)
{
    /// <summary>
    /// A link to another place (junction, symbolic link), whatever that place is: the entry itself says so
    /// (IsReparseTagNameSurrogate), nothing is opened. Asking for the state of the file would follow the link.
    /// </summary>
    public bool IsLink => Attributes.HasFlag(FileAttributes.ReparsePoint) && (ReparseTag & 0x20000000) != 0;

    public bool IsPlaceholder => State != CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_INVALID && State.HasFlag(CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_PLACEHOLDER);

    public bool InSync => State != CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_INVALID && State.HasFlag(CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_IN_SYNC);

    /// <summary>Content not (fully) on disk: reading it would download it.</summary>
    public bool IsDehydrated => State != CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_INVALID && State.HasFlag(CF_PLACEHOLDER_STATE.CF_PLACEHOLDER_STATE_PARTIAL);
}

/// <summary>
/// Which file a handle or path is (volume and file ID), and its last change: the update sequence number of the volume's
/// change journal, which every write, attribute or time change moves forward (and the close of a handle that changed the
/// file). <paramref name="Usn"/> is 0 if the volume keeps no change journal.
/// </summary>
internal readonly record struct FileVersion(ulong Volume, UInt128 FileId, long Usn)
{
    public bool IsSameFile(FileVersion other) => Volume == other.Volume && FileId == other.FileId;
}

/// <summary>A placeholder to create, for a vault item.</summary>
internal readonly record struct NewPlaceholder(string Name, PlaceholderIdentity Identity, CF_FS_METADATA Metadata, bool IsDirectory);

/// <summary>A file could not be opened because an application has it open for writing (or denies sharing it).</summary>
internal sealed class FileBusyException(string path) : IOException($"{path} is open in an application");

/// <summary>Thin, checked wrappers over the Cloud Files API (cfapi.h) and the file APIs it needs.</summary>
internal static unsafe class CloudFilesApi
{
    private const uint FileReadAttributes = 0x80;
    private const uint FileWriteAttributes = 0x100;
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const int ErrorNotACloudFile = 376;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorAccessDenied = 5;
    private const int ErrorSharingViolation = 32;
    private const uint WriteDac = 0x40000;
    private const uint DeleteAccess = 0x10000;

    /// <summary>"Always keep on this device" (FILE_ATTRIBUTE_PINNED).</summary>
    private const FileAttributes Pinned = (FileAttributes)0x80000;
    private const int IdentityMax = 4096;

    private static readonly FILE_SHARE_MODE ShareAll = FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE;

    public static readonly NTSTATUS StatusSuccess = new(0);
    public static readonly NTSTATUS StatusUnsuccessful = new(unchecked((int)0xC000CF12)); // STATUS_CLOUD_FILE_UNSUCCESSFUL
    public static readonly NTSTATUS StatusProviderNotRunning = new(unchecked((int)0xC000CF01)); // STATUS_CLOUD_FILE_PROVIDER_NOT_RUNNING

    private static readonly HRESULT NotProcessed = new(unchecked((int)0x80004005)); // E_FAIL

    public static void Check(HRESULT hr, string what)
    {
        if (hr.Failed)
        {
            throw new Win32Exception(hr.Value, $"{what}: {Marshal.GetPInvokeErrorMessage(hr.Value)} (0x{hr.Value:x8})");
        }
    }

    /// <summary>
    /// The path as Windows needs it: without the prefix, its functions refuse paths of 260 characters or more (248 for a
    /// folder), unless the PC was set up otherwise. .NET's own file functions do the same.
    /// </summary>
    private static string Native(string path) =>
        path.Length < 240 || path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path
        : path.StartsWith(@"\\", StringComparison.Ordinal) ? string.Concat(@"\\?\UNC\", path.AsSpan(2))
        : @"\\?\" + path;

    private static SafeFileHandle? TryOpen(string path, uint access, out int error) => TryOpen(path, access, ShareAll, out error);

    private static SafeFileHandle? TryOpen(string path, uint access, FILE_SHARE_MODE share, out int error)
    {
        var h = PInvoke.CreateFile(Native(path), access, share, null, FILE_CREATION_DISPOSITION.OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS, null);
        error = 0;
        if (h.IsInvalid)
        {
            error = Marshal.GetLastPInvokeError();
            h.Dispose();
            return null;
        }

        return h;
    }

    /// <summary>
    /// Opens a file or directory without reading its content (no download). <paramref name="write"/>: to change its Cloud
    /// Files state.
    /// </summary>
    public static SafeFileHandle Open(string path, bool write)
    {
        var h = TryOpen(path, write ? GenericRead | GenericWrite : FileReadAttributes, out var error);
        if (h is null && write && error == ErrorAccessDenied)
        {
            // A read-only file: Windows refuses to open it for writing, but this access is enough to change its state.
            h = TryOpen(path, GenericRead | WriteDac, out error);
        }

        return h ?? throw new Win32Exception(error, $"open {path}");
    }

    /// <summary>Opens a directory to change its attributes or Cloud Files state.</summary>
    public static SafeFileHandle OpenDirectoryForUpdate(string path) =>
        TryOpen(path, FileReadAttributes | FileWriteAttributes, out var error) ?? throw new Win32Exception(error, $"open {path}");

    /// <summary>
    /// Opens a file to upload it and mark it uploaded: until the handle is closed, no other program can write to it (or
    /// map it for writing), so what is read is what is marked. Programs can still read, rename and delete it. Null while a
    /// program has it open for writing, or denies reading it.
    /// </summary>
    public static SafeFileHandle? TryOpenDenyingWriters(string path)
    {
        const FILE_SHARE_MODE share = FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_DELETE;
        // WRITE_DAC is enough to change the Cloud Files state, and, unlike writing, isn't refused by a program that denies
        // writing to others while it reads the file (Word). FILE_WRITE_ATTRIBUTES: to exclude the file from indexing.
        var h = TryOpen(path, GenericRead | WriteDac | FileWriteAttributes, share, out var error);
        if (h is null && error == ErrorAccessDenied)
        {
            h = TryOpen(path, GenericRead | WriteDac, share, out error);
        }

        if (h is null && error == ErrorAccessDenied)
        {
            h = TryOpen(path, GenericRead | GenericWrite, share, out error);
        }

        return h ?? (error == ErrorSharingViolation ? null : throw new Win32Exception(error, $"open {path}"));
    }

    /// <summary>The file's identity and last change, or null if the file system can't tell.</summary>
    public static FileVersion? ReadVersion(SafeFileHandle handle)
    {
        Span<byte> id = stackalloc byte[sizeof(FILE_ID_INFO)];
        if (!PInvoke.GetFileInformationByHandleEx(handle, FILE_INFO_BY_HANDLE_CLASS.FileIdInfo, id))
        {
            return null;
        }

        long usn = 0;
        var input = new READ_FILE_USN_DATA { MinMajorVersion = 2, MaxMajorVersion = 3 };
        Span<byte> record = stackalloc byte[1024]; // a USN record with a name of up to 255 characters
        if (PInvoke.DeviceIoControl(handle, PInvoke.FSCTL_READ_FILE_USN_DATA, new ReadOnlySpan<byte>(&input, sizeof(READ_FILE_USN_DATA)), record, out var length, null)
            && length >= 8)
        {
            // USN_RECORD_V2: 64-bit file reference at 8, USN at 24. V3 (ReFS): 128-bit file ID at 8, USN at 40.
            usn = BinaryPrimitives.ReadUInt16LittleEndian(record[4..]) switch
            {
                2 when length >= 32 => BinaryPrimitives.ReadInt64LittleEndian(record[24..]),
                3 when length >= 48 => BinaryPrimitives.ReadInt64LittleEndian(record[40..]),
                _ => 0,
            };
        }

        return new FileVersion(BinaryPrimitives.ReadUInt64LittleEndian(id), BinaryPrimitives.ReadUInt128LittleEndian(id[8..]), usn);
    }

    /// <summary>The identity and last change of the file at <paramref name="path"/>; null if it is gone or can't tell.</summary>
    public static FileVersion? ReadVersion(string path)
    {
        using var h = TryOpen(path, FileReadAttributes, out var error);
        return h is null
            ? (error is ErrorFileNotFound or ErrorPathNotFound ? null : throw new Win32Exception(error, $"open {path}"))
            : ReadVersion(h);
    }

    /// <summary>
    /// Asks Windows Search not to index the content of a file or folder (FILE_ATTRIBUTE_NOT_CONTENT_INDEXED), if the
    /// handle may change its attributes. Changing an attribute clears the "in sync" mark: only for items not in sync.
    /// </summary>
    public static void ExcludeFromIndexing(SafeFileHandle handle)
    {
        FILE_BASIC_INFO info;
        if (!PInvoke.GetFileInformationByHandleEx((HANDLE)handle.DangerousGetHandle(), FILE_INFO_BY_HANDLE_CLASS.FileBasicInfo, &info, (uint)sizeof(FILE_BASIC_INFO)))
        {
            return;
        }

        var attributes = (FileAttributes)info.FileAttributes;
        if (attributes.HasFlag(FileAttributes.NotContentIndexed))
        {
            return;
        }

        // Only the attributes that can be set; zero times are left as they are.
        const FileAttributes settable = FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive
            | FileAttributes.Temporary | FileAttributes.Offline | Pinned | (FileAttributes)0x100000 /* UNPINNED */;
        var update = new FILE_BASIC_INFO { FileAttributes = (uint)((attributes & settable) | FileAttributes.NotContentIndexed) };
        _ = PInvoke.SetFileInformationByHandle((HANDLE)handle.DangerousGetHandle(), FILE_INFO_BY_HANDLE_CLASS.FileBasicInfo, &update, (uint)sizeof(FILE_BASIC_INFO));
    }

    /// <summary>What <see cref="DeleteIfInSync"/> did.</summary>
    public enum DeleteResult
    {
        Deleted,

        /// <summary>Already gone.</summary>
        Gone,

        /// <summary>A program has it open.</summary>
        InUse,

        /// <summary>Not a placeholder, or changed here since it was downloaded: its content is not in the vault.</summary>
        NotInVault,
    }

    /// <summary>
    /// Deletes a file only if its content is in the vault: a placeholder in sync, or without its content on this PC. It is
    /// checked and deleted under one handle that no other program can share, so it can't change in between.
    /// </summary>
    public static DeleteResult DeleteIfInSync(string path)
    {
        using var h = TryOpen(path, DeleteAccess | FileReadAttributes, 0, out var error);
        if (h is null)
        {
            return error switch
            {
                ErrorFileNotFound or ErrorPathNotFound => DeleteResult.Gone,
                ErrorSharingViolation => DeleteResult.InUse,
                _ => throw new Win32Exception(error, $"open {path}"),
            };
        }

        FILE_BASIC_INFO basic;
        if (!PInvoke.GetFileInformationByHandleEx((HANDLE)h.DangerousGetHandle(), FILE_INFO_BY_HANDLE_CLASS.FileBasicInfo, &basic, (uint)sizeof(FILE_BASIC_INFO)))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"read attributes of {path}");
        }

        if (GetPlaceholderInfo(h) is not { } info || !(info.InSync || IsDehydrated((FileAttributes)basic.FileAttributes)))
        {
            return DeleteResult.NotInVault;
        }

        var disposition = new FILE_DISPOSITION_INFO { DeleteFile = true };
        if (!PInvoke.SetFileInformationByHandle((HANDLE)h.DangerousGetHandle(), FILE_INFO_BY_HANDLE_CLASS.FileDispositionInfo, &disposition, (uint)sizeof(FILE_DISPOSITION_INFO)))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"delete {path}");
        }

        return DeleteResult.Deleted;
    }

    /// <summary>
    /// Opens a placeholder to mark it "in sync". Its content is not opened: it never gets in the way of an application, nor
    /// starts a download.
    /// </summary>
    public static SafeFileHandle OpenToMark(string path) =>
        TryOpen(path, FileReadAttributes | WriteDac, out var error) ?? throw new Win32Exception(error, $"open {path}");

    /// <summary>The entries of a directory with their placeholder state (from the directory listing: no file is opened).</summary>
    public static List<LocalEntry> List(string directory)
    {
        var result = new List<LocalEntry>();
        WIN32_FIND_DATAW data;
        using var find = PInvoke.FindFirstFileEx(
            Native(Path.Combine(directory, "*")),
            FINDEX_INFO_LEVELS.FindExInfoBasic,
            &data,
            FINDEX_SEARCH_OPS.FindExSearchNameMatch,
            FIND_FIRST_EX_FLAGS.FIND_FIRST_EX_LARGE_FETCH);
        if (find.IsInvalid)
        {
            var e = Marshal.GetLastPInvokeError();
            if (e is ErrorFileNotFound or ErrorPathNotFound)
            {
                return result;
            }

            throw new Win32Exception(e, $"list {directory}");
        }

        do
        {
            var name = new string((char*)&data.cFileName);
            if (name is "." or "..")
            {
                continue;
            }

            // The function reads only the leading fields (attributes and reparse tag), the same in the A and W structs.
            var state = PInvoke.CfGetPlaceholderStateFromFindData((WIN32_FIND_DATAA*)&data);
            var attributes = (FileAttributes)data.dwFileAttributes;
            var size = ((long)data.nFileSizeHigh << 32) | data.nFileSizeLow;
            result.Add(new LocalEntry(name, attributes.HasFlag(FileAttributes.Directory), state, size, attributes, data.dwReserved0));
        }
        while (PInvoke.FindNextFile(find, out data));

        return result;
    }

    /// <summary>The placeholder's identity and sync state, or null if the item is not a placeholder.</summary>
    public static (PlaceholderIdentity? Identity, bool InSync)? GetPlaceholderInfo(SafeFileHandle handle)
    {
        var buffer = new byte[sizeof(CF_PLACEHOLDER_BASIC_INFO) + IdentityMax];
        var hr = PInvoke.CfGetPlaceholderInfo(handle, CF_PLACEHOLDER_INFO_CLASS.CF_PLACEHOLDER_INFO_BASIC, buffer, out _);
        if (hr.Value == HRESULT_FROM_WIN32(ErrorNotACloudFile))
        {
            return null;
        }

        Check(hr, "CfGetPlaceholderInfo");
        fixed (byte* p = buffer)
        {
            var info = (CF_PLACEHOLDER_BASIC_INFO*)p;
            var identity = new ReadOnlySpan<byte>(&info->FileIdentity, (int)Math.Min(info->FileIdentityLength, IdentityMax));
            return (PlaceholderIdentity.Parse(identity), info->InSyncState == CF_IN_SYNC_STATE.CF_IN_SYNC_STATE_IN_SYNC);
        }
    }

    public static (PlaceholderIdentity? Identity, bool InSync)? GetPlaceholderInfo(string path)
    {
        using var h = Open(path, write: false);
        return GetPlaceholderInfo(h);
    }

    /// <summary>
    /// How much of a placeholder's content is on the disk. It can be a part of the file only: Windows keeps what an
    /// interrupted download brought.
    /// </summary>
    public static long LocalContentSize(SafeFileHandle handle)
    {
        var buffer = new byte[sizeof(CF_PLACEHOLDER_STANDARD_INFO) + IdentityMax];
        Check(PInvoke.CfGetPlaceholderInfo(handle, CF_PLACEHOLDER_INFO_CLASS.CF_PLACEHOLDER_INFO_STANDARD, buffer, out _), "CfGetPlaceholderInfo");
        fixed (byte* p = buffer)
        {
            return ((CF_PLACEHOLDER_STANDARD_INFO*)p)->OnDiskDataSize;
        }
    }

    public static long LocalContentSize(string path)
    {
        using var h = Open(path, write: false);
        return LocalContentSize(h);
    }

    private static int HRESULT_FROM_WIN32(int error) => unchecked((int)0x80070000 | (error & 0xffff));

    public static CF_FS_METADATA Metadata(bool isDirectory, long size, DateTimeOffset created, DateTimeOffset modified)
    {
        var c = created.UtcDateTime.ToFileTimeUtc();
        var m = modified.UtcDateTime.ToFileTimeUtc();
        return new CF_FS_METADATA
        {
            FileSize = isDirectory ? 0 : size,
            BasicInfo = new FILE_BASIC_INFO
            {
                CreationTime = c,
                LastWriteTime = m,
                ChangeTime = m,
                LastAccessTime = m,
                // Decrypted content is not for Windows Search (spec 16 §5.5).
                FileAttributes = (uint)((isDirectory ? FileAttributes.Directory : 0) | FileAttributes.NotContentIndexed),
            },
        };
    }

    /// <summary>Creates placeholders (marked in sync) in <paramref name="parentDirectory"/>. One that fails doesn't stop the others.</summary>
    /// <returns>What happened to each of them.</returns>
    public static HRESULT[] CreatePlaceholders(string parentDirectory, IReadOnlyList<NewPlaceholder> placeholders)
    {
        var results = new HRESULT[placeholders.Count];
        if (results.Length == 0)
        {
            return results;
        }

        // Names (with their terminating zero) and identities, one after the other: Windows gets pointers into them.
        var names = string.Concat(placeholders.Select(p => p.Name + '\0'));
        var identities = placeholders.Select(p => p.Identity.ToBytes()).ToList();
        var identityBytes = identities.SelectMany(i => i).ToArray();
        var infos = new CF_PLACEHOLDER_CREATE_INFO[results.Length];
        fixed (char* pNames = names)
        fixed (byte* pIdentities = identityBytes)
        {
            var name = pNames;
            var identity = pIdentities;
            for (var i = 0; i < infos.Length; i++)
            {
                infos[i] = new CF_PLACEHOLDER_CREATE_INFO
                {
                    RelativeFileName = name,
                    FsMetadata = placeholders[i].Metadata,
                    FileIdentity = identity,
                    FileIdentityLength = (uint)identities[i].Length,
                    Flags = CF_PLACEHOLDER_CREATE_FLAGS.CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC
                        | (placeholders[i].IsDirectory ? CF_PLACEHOLDER_CREATE_FLAGS.CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION : 0),
                };
                name += placeholders[i].Name.Length + 1;
                identity += identities[i].Length;
            }

            // Without CF_CREATE_FLAG_STOP_ON_ERROR, it goes on after an error, returns the first one, and each entry has its own.
            var hr = PInvoke.CfCreatePlaceholders(Native(parentDirectory), infos, CF_CREATE_FLAGS.CF_CREATE_FLAG_NONE, out var processed);
            for (var i = 0; i < results.Length; i++)
            {
                results[i] = i < processed ? infos[i].Result
                    : hr.Failed ? hr // refused as a whole, for example because the folder is gone
                    : NotProcessed;
            }
        }

        return results;
    }

    /// <summary>Turns a regular file or directory into a placeholder of <paramref name="identity"/>.</summary>
    public static void Convert(SafeFileHandle handle, PlaceholderIdentity identity, bool markInSync, string what) =>
        Check(PInvoke.CfConvertToPlaceholder(handle, identity.ToBytes(), markInSync ? CF_CONVERT_FLAGS.CF_CONVERT_FLAG_MARK_IN_SYNC : CF_CONVERT_FLAGS.CF_CONVERT_FLAG_NONE), $"convert {what}");

    public static void Update(SafeHandle handle, PlaceholderIdentity identity, CF_FS_METADATA? metadata, CF_UPDATE_FLAGS flags, string what) =>
        Check(PInvoke.CfUpdatePlaceholder(handle, metadata, identity.ToBytes(), default, flags), $"update {what}");

    public static void SetInSync(SafeFileHandle handle, string what) =>
        Check(PInvoke.CfSetInSyncState(handle, CF_IN_SYNC_STATE.CF_IN_SYNC_STATE_IN_SYNC, CF_SET_IN_SYNC_FLAGS.CF_SET_IN_SYNC_FLAG_NONE), $"set in sync {what}");

    /// <summary>
    /// Marks a file "in sync" whose content is not on this PC, unless a program changes it meanwhile. Nothing keeps
    /// programs from writing to it, so it is checked once marked: a write before the mark brought the content here (or
    /// changed the size), and the mark is removed; a later one removes the mark itself.
    /// </summary>
    /// <remarks>
    /// CfSetInSyncState accepts a USN for this purpose, but refuses even the current one of a file that nobody touches, and
    /// each call moves it (seen on Windows 11 26H1, NTFS, with every kind of handle that may set the mark).
    /// </remarks>
    /// <param name="unchanged">Whether the file still has the date and size it had.</param>
    /// <returns>False if it changed: it is not marked.</returns>
    public static bool SetInSyncWithoutContent(SafeFileHandle handle, Func<bool> unchanged, string what)
    {
        SetInSync(handle, what);
        var marked = false;
        try
        {
            marked = IsDehydrated(File.GetAttributes(handle)) && unchanged();
            return marked;
        }
        finally
        {
            if (!marked)
            {
                Check(PInvoke.CfSetInSyncState(handle, CF_IN_SYNC_STATE.CF_IN_SYNC_STATE_NOT_IN_SYNC, CF_SET_IN_SYNC_FLAGS.CF_SET_IN_SYNC_FLAG_NONE), $"set not in sync {what}");
            }
        }
    }

    /// <summary>
    /// Opens a placeholder exclusively (fails while another program has it open), for changes that must not race with
    /// an application: replacing its content with a newer version, removing its local copy.
    /// </summary>
    /// <remarks>
    /// A program that opens the file later is not refused: Windows closes the file of this handle to let it in, and the
    /// handle is of no use anymore.
    /// </remarks>
    public static CfCloseHandleSafeHandle? TryOpenExclusive(string path)
    {
        var hr = PInvoke.CfOpenFileWithOplock(Native(path), CF_OPEN_FILE_FLAGS.CF_OPEN_FILE_FLAG_EXCLUSIVE | CF_OPEN_FILE_FLAGS.CF_OPEN_FILE_FLAG_WRITE_ACCESS, out var h);
        if (hr.Failed)
        {
            h.Dispose();
            return null;
        }

        return h;
    }

    /// <summary>
    /// Removes the content of an open placeholder from the disk, also of one marked "Always keep on this device" (Windows
    /// refuses while it is).
    /// </summary>
    /// <returns>False if it holds changes that were not uploaded, null if another program opened it meanwhile.</returns>
    public static bool? Dehydrate(SafeHandle protectedHandle, string what) => WithFile(protectedHandle, file =>
    {
        if (IsDehydrated(File.GetAttributes(file)))
        {
            SetInSync(file, what); // cleared by a rename, but a file that is not all here has nothing to upload
        }

        if (GetPlaceholderInfo(file) is not { InSync: true })
        {
            return false;
        }

        if (File.GetAttributes(file).HasFlag(Pinned))
        {
            Check(PInvoke.CfSetPinState((HANDLE)file.DangerousGetHandle(), CF_PIN_STATE.CF_PIN_STATE_UNSPECIFIED, CF_SET_PIN_FLAGS.CF_SET_PIN_FLAG_NONE, null), $"unpin {what}");
            SetInSync(file, what); // cleared by any change of the attributes
        }

        Check(PInvoke.CfDehydratePlaceholder((HANDLE)file.DangerousGetHandle(), 0, -1, CF_DEHYDRATE_FLAGS.CF_DEHYDRATE_FLAG_NONE, null), $"dehydrate {what}");
        return true;
    });

    /// <summary>Changes an open placeholder, as <see cref="Update"/> does.</summary>
    /// <returns>False if another program opened it meanwhile: it was not changed.</returns>
    public static bool TryUpdate(SafeHandle protectedHandle, PlaceholderIdentity identity, CF_FS_METADATA? metadata, CF_UPDATE_FLAGS flags, string what) => WithFile(protectedHandle, file =>
    {
        Update(file, identity, metadata, flags, what);
        return true;
    }) is not null;

    /// <summary>Marks a file "in sync" if its content is not (all) on this PC: there is nothing to upload from it.</summary>
    /// <returns>False if another program opened it meanwhile: it was not checked.</returns>
    public static bool SetInSyncIfDehydrated(SafeHandle protectedHandle, string what) => WithFile(protectedHandle, file =>
    {
        if (IsDehydrated(File.GetAttributes(file)))
        {
            SetInSync(file, what);
        }

        return true;
    }) is not null;

    /// <summary>Whether the content of a file is not (all) on this PC (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS).</summary>
    public static bool IsDehydrated(FileAttributes attributes) => attributes.HasFlag((FileAttributes)0x400000);

    /// <summary>
    /// Uses the file of a handle returned by <see cref="TryOpenExclusive"/>. It stays open during <paramref name="action"/>:
    /// without the reference, Windows closes it as soon as another program opens the file, and its number can then be that
    /// of another file. The other program waits meanwhile, so the action must be short.
    /// </summary>
    /// <returns>Null, without calling <paramref name="action"/>, if another program opened the file since.</returns>
    private static bool? WithFile(SafeHandle protectedHandle, Func<SafeFileHandle, bool> action)
    {
        var added = false;
        var referenced = false;
        protectedHandle.DangerousAddRef(ref added);
        try
        {
            referenced = PInvoke.CfReferenceProtectedHandle((HANDLE)protectedHandle.DangerousGetHandle());
            if (!referenced)
            {
                return null;
            }

            using var file = new SafeFileHandle(PInvoke.CfGetWin32HandleFromProtectedHandle((HANDLE)protectedHandle.DangerousGetHandle()), ownsHandle: false);
            return action(file);
        }
        finally
        {
            if (referenced)
            {
                PInvoke.CfReleaseProtectedHandle((HANDLE)protectedHandle.DangerousGetHandle());
            }

            if (added)
            {
                protectedHandle.DangerousRelease();
            }
        }
    }

    /// <summary>Gives the platform a range of a file's content (or a failure status) for a FETCH_DATA request.</summary>
    public static HRESULT TransferData(CF_CONNECTION_KEY connection, long transferKey, long requestKey, NTSTATUS status, byte* buffer, long offset, long length)
    {
        var op = Operation(CF_OPERATION_TYPE.CF_OPERATION_TYPE_TRANSFER_DATA, connection, transferKey, requestKey);
        var p = default(CF_OPERATION_PARAMETERS);
        p.ParamSize = ParamSize(&p, &p.Anonymous.TransferData, sizeof(CF_OPERATION_PARAMETERS._Anonymous_e__Union._TransferData_e__Struct));
        p.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAGS.CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
        p.TransferData.CompletionStatus = status;
        p.TransferData.Buffer = buffer;
        p.TransferData.Offset = offset;
        p.TransferData.Length = length;
        return PInvoke.CfExecute(&op, &p);
    }

    public static HRESULT AckDelete(CF_CONNECTION_KEY connection, long transferKey, long requestKey, NTSTATUS status)
    {
        var op = Operation(CF_OPERATION_TYPE.CF_OPERATION_TYPE_ACK_DELETE, connection, transferKey, requestKey);
        var p = default(CF_OPERATION_PARAMETERS);
        p.ParamSize = ParamSize(&p, &p.Anonymous.AckDelete, sizeof(CF_OPERATION_PARAMETERS._Anonymous_e__Union._AckDelete_e__Struct));
        p.AckDelete.CompletionStatus = status;
        return PInvoke.CfExecute(&op, &p);
    }

    public static HRESULT AckRename(CF_CONNECTION_KEY connection, long transferKey, long requestKey, NTSTATUS status)
    {
        var op = Operation(CF_OPERATION_TYPE.CF_OPERATION_TYPE_ACK_RENAME, connection, transferKey, requestKey);
        var p = default(CF_OPERATION_PARAMETERS);
        p.ParamSize = ParamSize(&p, &p.Anonymous.AckRename, sizeof(CF_OPERATION_PARAMETERS._Anonymous_e__Union._AckRename_e__Struct));
        p.AckRename.CompletionStatus = status;
        return PInvoke.CfExecute(&op, &p);
    }

    private static CF_OPERATION_INFO Operation(CF_OPERATION_TYPE type, CF_CONNECTION_KEY connection, long transferKey, long requestKey) => new()
    {
        StructSize = (uint)sizeof(CF_OPERATION_INFO),
        Type = type,
        ConnectionKey = connection,
        TransferKey = transferKey,
        RequestKey = requestKey,
    };

    // "ParamSize must be set to the exact size of the operation's parameters plus their offset" (CF_SIZE_OF_OP_PARAM).
    private static uint ParamSize(void* start, void* member, int memberSize) => (uint)((byte*)member - (byte*)start + memberSize);
}
