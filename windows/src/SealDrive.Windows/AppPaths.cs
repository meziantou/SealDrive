namespace SealDrive.Windows;

/// <summary>Where the app keeps its local state (spec 16 §8). Tests point it at a temporary directory.</summary>
public sealed class AppPaths(string root)
{
    /// <summary><c>%LOCALAPPDATA%\SealDrive</c>.</summary>
    public static AppPaths Default { get; } = new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SealDrive"));

    public string Root { get; } = root;

    /// <summary>Registered vaults (no secrets).</summary>
    public string Registry => Path.Combine(Root, "vaults.json");

    /// <summary>A new local store for a vault (device identity, clock, journal, caches).</summary>
    public string NewState() => Path.Combine(States, Guid.NewGuid().ToString("N"));

    private string States => Path.Combine(Root, "state");

    /// <summary>
    /// The local store that this PC already has for a vault that is no longer in the list, or null. It has the saves that
    /// are not in the vault's storage yet, if any.
    /// </summary>
    public string? FindState(string vaultId)
    {
        if (!Directory.Exists(States))
        {
            return null;
        }

        return new DirectoryInfo(States).EnumerateDirectories()
            .Select(d => (d.FullName, Files: d.EnumerateFiles($"vault~{vaultId}~*").ToList()))
            .Where(d => d.Files.Count > 0)
            .OrderByDescending(d => d.Files.Max(f => f.LastWriteTimeUtc))
            .Select(d => d.FullName)
            .FirstOrDefault();
    }

    /// <summary>Where earlier versions put decrypted downloads in progress. Emptied when the vault is unlocked.</summary>
    public string Scratch(string vaultId) => Path.Combine(Root, "scratch", vaultId);

    /// <summary>
    /// Which vault file each local file of a vault's folder shows, kept across restarts (file names and IDs, no content).
    /// </summary>
    public string KnownItems(string vaultId) => Path.Combine(Root, "known", vaultId + ".txt");

    /// <summary>Windows Hello–protected key bundles.</summary>
    public string Remembered(string vaultId) => Path.Combine(Root, "remembered", vaultId + ".bin");

    /// <summary>Where the vaults' File Explorer folders go: <c>%USERPROFILE%\SealDrive</c>.</summary>
    public string SyncRoots { get; init; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "SealDrive");

    /// <summary>The File Explorer folder of a vault by default: <c>&lt;SyncRoots&gt;\&lt;name&gt;</c>.</summary>
    public string DefaultSyncRoot(string displayName)
    {
        var name = displayName.Trim().TrimEnd('.');
        return LocalNames.Combine(SyncRoots, name.Length == 0 ? "Vault" : LocalNames.For(name));
    }
}
