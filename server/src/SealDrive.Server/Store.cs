using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.IO.Enumeration;
using System.Text.Json;
using Meziantou.Framework;

namespace SealDrive.Server;

/// <summary>The vaults of the configured folders, to read. Apps and synchronization tools change them meanwhile (spec 11 §2).</summary>
internal sealed partial class Store
{
    public const string Marker = "sealdrive.json";

    /// <summary>
    /// The largest marker or label that is read. They take less than 1 KiB
    /// (spec 11 §2).
    /// </summary>
    public const int MaxJsonSize = 64 * 1024;

    private readonly ImmutableArray<FullPath> _folders;
    private readonly ILogger _logger;

    private readonly Lock _vaultsLock = new();

    /// <summary>Kept while a folder is unavailable: "try again later" and "no such vault" are different answers.</summary>
    private readonly Dictionary<VaultId, VaultFolder> _vaults = [];

    /// <summary>Second copies of a vault, reported once.</summary>
    private readonly HashSet<FullPath> _ignored = [];

    public Store(ServerConfig config, ILogger<Store> logger)
    {
        _folders = config.Folders;
        _logger = logger;
        ScanFolders();
        foreach (var folder in _folders)
        {
            if (FindVaults(folder).Count is 0)
                LogEmptyFolder(folder);
        }
    }

    /// <summary>The vaults that can be read now, in the order of their IDs.</summary>
    public IReadOnlyList<(VaultId Id, string Label)> GetVaults()
    {
        ScanFolders();
        KeyValuePair<VaultId, VaultFolder>[] vaults;
        lock (_vaultsLock)
        {
            vaults = [.. _vaults];
        }

        return [.. vaults.Where(vault => ReadVaultId(vault.Value) == vault.Key).OrderBy(vault => vault.Key.Value, StringComparer.Ordinal).Select(vault => (vault.Key, GetLabel(vault.Value)))];
    }

    /// <summary>The folder of a vault. Fails if there is no such vault, or if it can't be reached now.</summary>
    private VaultFolder GetFolder(VaultId vault)
    {
        if (GetKnown() is not { } folder)
        {
            ScanFolders();
            folder = GetKnown() ?? throw new StoreException(StoreError.NotFound);
        }

        // Another drive may be mounted at the same place: never give the objects of another vault.
        return ReadVaultId(folder) == vault ? folder : throw new StoreException(StoreError.Unavailable);

        VaultFolder? GetKnown()
        {
            lock (_vaultsLock)
            {
                return _vaults.TryGetValue(vault, out var known) ? known : null;
            }
        }
    }

    /// <summary>Opens an object for reading. What is not a regular file, or is behind a link, is no object.</summary>
    public FileStream Open(VaultId vault, ObjectName name)
    {
        var folder = GetFolder(vault);
        try
        {
            return folder.Open(name.Value);
        }
        catch (Exception e) when (StoreException.IsFileSystemError(e))
        {
            // A file is also missing when its drive is: clients must not take that for a deleted object.
            GetFolder(vault);
            // Windows doesn't open a folder as a file.
            if (e is UnauthorizedAccessException && Directory.Exists(folder.Directory / name.Value))
                throw new StoreException(StoreError.NotFound, message: null, e);

            throw StoreException.FromFileSystem(e);
        }
    }

    /// <summary>
    /// Lists objects whose name starts with <paramref name="prefix"/>, sorted by name, after <paramref name="cursor"/>.
    /// Walks folders in name order and stops after the page: a page costs the folders it covers, not the vault.
    /// </summary>
    public ObjectPage List(VaultId vault, string prefix, string? cursor, int limit)
    {
        var directory = GetFolder(vault).Directory;
        List<ObjectEntry> items;
        try
        {
            items = [.. Walk(directory, "", prefix, cursor).Take(limit + 1)];
        }
        catch (Exception e) when (StoreException.IsFileSystemError(e))
        {
            throw StoreException.FromFileSystem(e);
        }

        // The walk skips what is missing: a drive removed meanwhile would look like deleted objects.
        GetFolder(vault);
        if (items.Count <= limit)
            return new ObjectPage(items, NextCursor: null);

        items.RemoveAt(limit);
        return new ObjectPage(items, items[^1].Name);
    }

    /// <summary>The current public label (spec 05 §2.1), or the name of the folder.</summary>
    private static string GetLabel(VaultFolder folder)
    {
        string? label = null;
        var newest = 0ul;
        try
        {
            foreach (var entry in Walk(folder.Directory, "", "labels/", after: null))
            {
                if (TryReadJson(folder, entry.Name) is { ValueKind: JsonValueKind.Object } json
                    && json.TryGetProperty("label", out var value) && value.ValueKind is JsonValueKind.String
                    && json.TryGetProperty("updated", out var updated) && updated.ValueKind is JsonValueKind.Number && updated.TryGetUInt64(out var time)
                    // The walk is in name order: on a tie, the last name wins.
                    && (label is null || time >= newest))
                {
                    newest = time;
                    label = value.GetString();
                }
            }
        }
        catch (Exception e) when (StoreException.IsFileSystemError(e))
        {
            // Only informative.
        }

        return label ?? folder.Directory.Name ?? "";
    }

    /// <summary>Whether every configured folder can be read.</summary>
    public bool IsReadable()
    {
        try
        {
            foreach (var folder in _folders)
            {
                // An empty one is fine.
                _ = EnumerateEntries(folder).Any();
            }

            return true;
        }
        catch (Exception e) when (StoreException.IsFileSystemError(e))
        {
            return false;
        }
    }

    /// <summary>Looks for vaults in the configured folders: some may be new, or on a drive that was just connected.</summary>
    private void ScanFolders()
    {
        foreach (var (vault, folder) in _folders.SelectMany(FindVaults))
        {
            lock (_vaultsLock)
            {
                var isKnown = _vaults.TryGetValue(vault, out var known);
                if (isKnown && known == folder)
                    continue;

                if (isKnown && ReadVaultId(known) == vault)
                {
                    if (_ignored.Add(folder.Directory))
                        LogVaultIgnored(vault, folder.Directory);
                }
                else
                {
                    _vaults[vault] = folder;
                    LogVaultFound(vault, folder.Directory);
                }
            }
        }
    }

    /// <summary>
    /// The vaults of a configured folder: itself, or the folders directly inside, in name order. Does not follow symbolic links
    /// inside: they could lead to places that the configuration does not name.
    /// </summary>
    private static List<(VaultId Vault, VaultFolder Folder)> FindVaults(FullPath folder)
    {
        var itself = new VaultFolder(folder, Name: null);
        if (ReadVaultId(itself) is { } single)
            return [(single, itself)];

        var result = new List<(VaultId Vault, VaultFolder Folder)>();
        try
        {
            foreach (var (name, kind) in EnumerateEntries(folder).OrderBy(entry => entry.Name, StringComparer.Ordinal))
            {
                var inside = new VaultFolder(folder, name);
                if (kind is EntryKind.Directory && ReadVaultId(inside) is { } vault)
                    result.Add((vault, inside));
            }
        }
        catch (Exception e) when (StoreException.IsFileSystemError(e))
        {
            // Not connected, for example.
        }

        return result;
    }

    /// <summary>The vault ID in the marker of a vault folder. <see langword="null"/> if it is not one.</summary>
    private static VaultId? ReadVaultId(VaultFolder folder)
        => TryReadJson(folder, Marker) is { } marker && IsMarker(marker, out var vault) ? vault : null;

    private static bool IsMarker(JsonElement marker, [NotNullWhen(true)] out VaultId? vault)
    {
        vault = null;
        return marker.ValueKind is JsonValueKind.Object
            && marker.TryGetProperty("format", out var format) && format.ValueKind is JsonValueKind.String && format.ValueEquals("sealdrive-vault")
            && marker.TryGetProperty("vault_id", out var id) && id.ValueKind is JsonValueKind.String && VaultId.TryParse(id.GetString(), out vault);
    }

    /// <summary><see langword="null"/> for a file that is missing, is not JSON or is larger than <see cref="MaxJsonSize"/>.</summary>
    private static JsonElement? TryReadJson(VaultFolder folder, string name)
    {
        try
        {
            using var file = folder.Open(name);
            var size = file.Length;
            if (size > MaxJsonSize)
                return null;

            // One more byte than expected tells that the file is growing: it is not complete.
            var content = new byte[size + 1];
            var length = file.ReadAtLeast(content, content.Length, throwOnEndOfStream: false);
            return length < content.Length ? JsonElement.Parse(content.AsSpan(0, length)) : null;
        }
        catch (Exception e) when (e is JsonException || StoreException.IsFileSystemError(e))
        {
            return null;
        }
    }

    /// <summary>
    /// The objects under <paramref name="directory"/> (named <paramref name="relative"/>, empty or ending with <c>/</c>) in name
    /// order, those that start with <paramref name="prefix"/> and come after <paramref name="after"/>. Skips what is deleted
    /// meanwhile: another client may run its maintenance.
    /// </summary>
    private static IEnumerable<ObjectEntry> Walk(FullPath directory, string relative, string prefix, string? after)
    {
        foreach (var (name, isDirectory) in GetSortedEntries(directory, relative, prefix, after))
        {
            var path = directory / name[relative.Length..];
            if (isDirectory)
            {
                foreach (var entry in Walk(path, name, prefix, after))
                    yield return entry;
            }
            else if (GetFileSize(directory, name[relative.Length..]) is { } size)
            {
                yield return new ObjectEntry(name, size);
            }
        }
    }

    /// <summary>A folder is named <c>name/</c>, and sorts as such: walking each folder in this order lists full names in byte order.</summary>
    private static List<(string Name, bool IsDirectory)> GetSortedEntries(FullPath directory, string relative, string prefix, string? after)
    {
        var entries = new List<(string Name, bool IsDirectory)>();
        try
        {
            // An error stops the enumeration: an incomplete list would look like missing data.
            foreach (var (name, kind) in EnumerateEntries(directory))
            {
                if (kind is EntryKind.Directory)
                {
                    if ((relative is "" && name is "tmp") || relative.Count(c => c is '/') >= ObjectName.MaxSegments - 1)
                        continue;

                    var full = relative + name + "/";
                    var inPrefix = prefix.StartsWith(full, StringComparison.Ordinal) || full.StartsWith(prefix, StringComparison.Ordinal);
                    var beforeCursor = after is not null && string.CompareOrdinal(after, full) > 0 && !after.StartsWith(full, StringComparison.Ordinal);
                    if (inPrefix && !beforeCursor)
                        entries.Add((full, IsDirectory: true));
                }
                else if (kind is EntryKind.File)
                {
                    var full = relative + name;
                    if (full.StartsWith(prefix, StringComparison.Ordinal)
                        && full is not Marker
                        && (after is null || string.CompareOrdinal(full, after) > 0)
                        && ObjectName.TryParse(full, out _))
                    {
                        entries.Add((full, IsDirectory: false));
                    }
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
            return [];
        }

        entries.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return entries;
    }

    /// <summary><see langword="null"/> if it is deleted meanwhile, or is not a regular file.</summary>
    private static long? GetFileSize(FullPath directory, string name)
    {
        try
        {
            var size = new FileInfo(directory / name).Length;
            // No object is empty, but for a write that was interrupted. Pipes, sockets and devices are, and only opening tells.
            if (size is 0)
                RegularFile.Open(directory, name).Dispose();

            return size;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            // An empty file that can't be opened is listed, as one with a content is.
            return 0;
        }
    }

    /// <summary>The folder of a vault: a configured folder, or a folder directly inside, which must not be a link.</summary>
    private readonly record struct VaultFolder(FullPath Configured, string? Name)
    {
        public FullPath Directory => Name is null ? Configured : Configured / Name;

        public FileStream Open(string objectName)
        {
            var segments = objectName.Split('/');
            return Name is null ? RegularFile.Open(Configured, segments) : RegularFile.Open(Configured, [Name, .. segments]);
        }
    }

    private enum EntryKind
    {
        File,
        Directory,

        /// <summary>A symbolic link: never followed.</summary>
        Link,
    }

    private static FileSystemEnumerable<(string Name, EntryKind Kind)> EnumerateEntries(FullPath directory)
    {
        return new(directory, Transform, new EnumerationOptions { AttributesToSkip = FileAttributes.None, IgnoreInaccessible = false });

        static (string Name, EntryKind Kind) Transform(ref FileSystemEntry entry)
        {
            // On Windows, files that OneDrive has not downloaded yet are reparse points too, but not links.
            var isLink = entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && entry.ToFileSystemInfo().LinkTarget is not null;
            return (entry.FileName.ToString(), isLink ? EntryKind.Link : entry.IsDirectory ? EntryKind.Directory : EntryKind.File);
        }
    }

    [LoggerMessage(LogLevel.Warning, "No vault in the configured folder '{Folder}' for now")]
    private partial void LogEmptyFolder(FullPath folder);

    [LoggerMessage(LogLevel.Information, "Serving the vault {Vault} from the configured folder '{Folder}'")]
    private partial void LogVaultFound(VaultId vault, FullPath folder);

    [LoggerMessage(LogLevel.Warning, "Ignored '{Folder}': another folder has the same vault {Vault}")]
    private partial void LogVaultIgnored(VaultId vault, FullPath folder);
}
