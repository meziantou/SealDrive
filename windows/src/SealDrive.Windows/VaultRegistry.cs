using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using SealDrive.Kit;

namespace SealDrive.Windows;

/// <summary>A vault added to this PC. Holds no secret.</summary>
public sealed record RegisteredVault
{
    public required string VaultId { get; init; }

    /// <summary>Where the vault is stored.</summary>
    public required Storage Storage { get; init; }

    /// <summary>The vault's name once it has been unlocked on this PC (encrypted in the vault, cached here).</summary>
    public string? DisplayName { get; init; }

    /// <summary>The vault's public label (plaintext, unverified), shown before the first unlock.</summary>
    public string? PublicLabel { get; init; }

    /// <summary>This PC's local store for the vault (device identity, journal, caches).</summary>
    public required string StateDirectory { get; init; }

    /// <summary>The folder shown in File Explorer while the vault is unlocked.</summary>
    public required string SyncRoot { get; init; }

    /// <summary>Remove decrypted copies of files from the disk when the vault locks (spec 16 §5.5).</summary>
    public bool RemoveLocalCopiesOnLock { get; init; } = true;

    /// <summary>Whether a Windows Hello–protected key bundle is stored for this vault.</summary>
    public bool RememberedWithHello { get; init; }

    /// <summary>What the vault list shows: the name, or before the first unlock the label or a short ID.</summary>
    [JsonIgnore]
    public string Title => DisplayName ?? (PublicLabel is { } l ? $"{l} (unverified)" : $"Vault {VaultId[..8]}");
}

/// <summary>
/// The list of vaults added to this PC (<c>vaults.json</c>), saved atomically. A list that can't be read never prevents the
/// app from starting: it is empty then, and <see cref="Problem"/> says why.
/// </summary>
public sealed class VaultRegistry
{
    private readonly string _path;
    private readonly object _lock = new();
    private readonly bool _readOnly;
    private List<RegisteredVault> _vaults = [];

    public VaultRegistry(AppPaths paths)
    {
        _path = paths.Registry;
        try
        {
            _vaults = Load(_path);
        }
        catch (Exception e)
        {
            Error = e;
            // Not the message of the error: it can have a part of the file, or say nothing useful.
            const string reason = "The list of your vaults can't be read. The vaults themselves are not affected.";
            if (e is not (IOException or UnauthorizedAccessException) && SetAside() is { } kept)
            {
                Problem = $"{reason} Add them again with \"Add existing vault\". The damaged list was kept as {kept}.";
            }
            else
            {
                // It may be fine: another program keeps it open, or the disk has a problem. It must not be replaced.
                _readOnly = true;
                Problem = $"{reason} Nothing is saved in the list until it can be read: quit SealDrive and open it again to retry. The list is {_path}.";
            }
        }
    }

    /// <summary>What to tell the user if the list could not be read when the app started; otherwise null.</summary>
    public string? Problem { get; }

    /// <summary>The error behind <see cref="Problem"/>.</summary>
    public Exception? Error { get; }

    /// <summary>Renames a damaged list, next to it, without replacing an earlier one. Null if it can't be renamed.</summary>
    private string? SetAside()
    {
        try
        {
            var kept = Path.Combine(Path.GetDirectoryName(_path)!, $"vaults (unreadable {Guid.NewGuid().ToString("N")[..8]}).json");
            File.Move(_path, kept, overwrite: false);
            return kept;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public IReadOnlyList<RegisteredVault> Vaults
    {
        get
        {
            lock (_lock)
            {
                return [.. _vaults];
            }
        }
    }

    public RegisteredVault? Find(string vaultId)
    {
        lock (_lock)
        {
            return _vaults.Find(v => v.VaultId == vaultId);
        }
    }

    /// <summary>Adds or replaces the entry of <see cref="RegisteredVault.VaultId"/>.</summary>
    public void Save(RegisteredVault vault)
    {
        lock (_lock)
        {
            ThrowIfReadOnly();
            var i = _vaults.FindIndex(v => v.VaultId == vault.VaultId);
            if (i >= 0)
            {
                _vaults[i] = vault;
            }
            else
            {
                _vaults.Add(vault);
            }

            Write();
        }
    }

    public void Remove(string vaultId)
    {
        lock (_lock)
        {
            ThrowIfReadOnly();
            _vaults.RemoveAll(v => v.VaultId == vaultId);
            Write();
        }
    }

    /// <summary>Fails if nothing can be saved: the list could not be read, and may be fine.</summary>
    internal void ThrowIfReadOnly()
    {
        if (_readOnly)
        {
            throw new IOException(Problem);
        }
    }

    private void Write()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var tmp = _path + ".tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(_vaults, RegistryJsonContext.Default.ListRegisteredVault));
        File.Move(tmp, _path, overwrite: true);
    }

    private static List<RegisteredVault> Load(string path)
    {
        try
        {
            var vaults = JsonNode.Parse(File.ReadAllBytes(path))?.AsArray() ?? [];
            // Older versions could also use vaults on a server. They don't prevent opening the others.
            if (vaults.RemoveAll(v => (string?)v?["storage"]?["kind"] == "server") > 0)
            {
                // It has the location of their local state, where changes may still wait to be saved.
                File.Copy(path, path + ".old", overwrite: true);
            }

            var result = vaults.Deserialize(RegistryJsonContext.Default.ListRegisteredVault) ?? [];
            // The deserializer accepts null where the types don't.
            if (result.Exists(v => v is not { VaultId.Length: >= 8, Storage: not null and not FolderStorage { Path: null }, StateDirectory: not null, SyncRoot: not null }))
            {
                throw new JsonException("an entry is incomplete");
            }

            return result;
        }
        catch (FileNotFoundException)
        {
            return [];
        }
        catch (DirectoryNotFoundException)
        {
            return [];
        }
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<RegisteredVault>))]
internal sealed partial class RegistryJsonContext : JsonSerializerContext;
