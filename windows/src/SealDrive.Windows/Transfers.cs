using SealDrive.Kit;

namespace SealDrive.Windows;

/// <summary>A file or folder that could not be added to a vault or saved from it.</summary>
public sealed record TransferFailure(string Name, string Message);

/// <summary>What a transfer did. A problem with one file doesn't stop the others: it is listed here.</summary>
public sealed record TransferResult(int Files, IReadOnlyList<TransferFailure> Failures)
{
    /// <summary>Throws if something could not be transferred.</summary>
    public void ThrowIfIncomplete()
    {
        if (Failures.Count > 0)
        {
            throw new IncompleteTransferException(this);
        }
    }
}

/// <summary>Some files of a transfer failed. The others were transferred.</summary>
public sealed class IncompleteTransferException(TransferResult result)
    : Exception(
        $"{result.Files} file(s) done, {result.Failures.Count} failed:"
        + string.Concat(result.Failures.Take(10).Select(f => $"{Environment.NewLine}{f.Name}: {f.Message}"))
        + (result.Failures.Count > 10 ? $"{Environment.NewLine}and {result.Failures.Count - 10} more" : ""))
{
    public TransferResult Result { get; } = result;
}

/// <summary>Adds local files and folders to a vault, and saves files and folders of a vault on this PC.</summary>
public sealed class Transfers
{
    private readonly Vault _vault;
    private readonly bool _writesVault;
    private readonly List<TransferFailure> _failures = [];
    private int _files;

    private Transfers(Vault vault, bool writesVault)
    {
        _vault = vault;
        _writesVault = writesVault;
    }

    /// <summary>Adds files and folders to the folder <paramref name="parent"/> of the vault.</summary>
    public static async Task<TransferResult> ImportAsync(Vault vault, IEnumerable<string> sources, string parent)
    {
        var t = new Transfers(vault, writesVault: true);
        foreach (var s in sources)
        {
            var name = Path.GetFileName(Path.TrimEndingDirectorySeparator(s));
            await (Directory.Exists(s) ? t.ImportFolderAsync(s, name, parent) : t.ImportFileAsync(s, name, parent)).ConfigureAwait(false);
        }

        return new TransferResult(t._files, t._failures);
    }

    /// <summary>Saves items of the vault in <paramref name="targetFolder"/>, without replacing what is there.</summary>
    public static async Task<TransferResult> ExportAsync(Vault vault, IEnumerable<NodeInfo> nodes, string targetFolder)
    {
        var t = new Transfers(vault, writesVault: false);
        foreach (var n in nodes)
        {
            await t.ExportAsync(n, n.Name, targetFolder).ConfigureAwait(false);
        }

        return new TransferResult(t._files, t._failures);
    }

    private Task ImportFileAsync(string source, string name, string parent) => TryAsync(name, async () =>
    {
        await _vault.ImportFileAsync(source, parent, onConflict: OnConflict.KeepBoth).ConfigureAwait(false);
        _files++;
    });

    private Task ImportFolderAsync(string source, string name, string parent) => TryAsync(name, async () =>
    {
        // First: nothing is created for a folder that can't be read.
        var files = Directory.GetFiles(source);
        var folders = Directory.GetDirectories(source);
        var leaf = Path.GetFileName(Path.TrimEndingDirectorySeparator(source));
        string id;
        try
        {
            id = await _vault.CreateFolderAsync(parent, leaf).ConfigureAwait(false);
        }
        catch (SealDriveException c) when (c.Code == "NameConflict")
        {
            // Merge into the folder that already has this name.
            var existing = (await _vault.ListAsync(parent).ConfigureAwait(false)).FirstOrDefault(n => n.IsFolder && string.Equals(n.Name, leaf, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                throw; // a file has it
            }

            id = existing.Id;
        }

        foreach (var f in files)
        {
            await ImportFileAsync(f, Path.Combine(name, Path.GetFileName(f)), id).ConfigureAwait(false);
        }

        foreach (var d in folders)
        {
            if (!File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint))
            {
                await ImportFolderAsync(d, Path.Combine(name, Path.GetFileName(d)), id).ConfigureAwait(false);
            }
        }
    });

    private Task ExportAsync(NodeInfo node, string name, string targetFolder) => TryAsync(name, async () =>
    {
        var dest = LocalNames.FreePath(targetFolder, node);
        if (!node.IsFolder)
        {
            await _vault.ExportFileAsync(node.Id, dest).ConfigureAwait(false);
            _files++;
            return;
        }

        Directory.CreateDirectory(dest);
        foreach (var child in await _vault.ListAsync(node.Id).ConfigureAwait(false))
        {
            await ExportAsync(child, $"{name}/{child.Name}", dest).ConfigureAwait(false);
        }
    });

    private async Task TryAsync(string name, Func<Task> action)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (Exception e) when (e is SealDriveException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            if (await IsFatalAsync(e).ConfigureAwait(false))
            {
                throw;
            }

            _failures.Add(new TransferFailure(name, e.Message));
        }
    }

    /// <summary>Whether every other file would fail too: nothing can be saved, or the storage can't be reached any more.</summary>
    private async Task<bool> IsFatalAsync(Exception e)
    {
        switch ((e as SealDriveException)?.Code)
        {
            case "Locked":
                return true;
            case "PermissionDenied" or "UnknownKeyEpoch" or "UpdateRequired":
                return _writesVault;
            case "Unavailable" or "Storage":
                try
                {
                    await _vault.SyncAsync().ConfigureAwait(false);
                    return false;
                }
                catch (SealDriveException)
                {
                    return true;
                }

            default:
                return false;
        }
    }
}
