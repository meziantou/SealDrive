namespace SealDrive.Windows.CloudFiles;

/// <summary>A decrypted file that is still in the folder of a locked vault.</summary>
/// <param name="Path">The file.</param>
/// <param name="InVault">
/// Whether its content is in the vault: an application only has to close it. Otherwise it is the only copy (new, or changed
/// since), and is uploaded when the vault is unlocked.
/// </param>
public sealed record KeptFile(string Path, bool InVault)
{
    /// <summary>What was uploaded from it, if Windows could not be told so yet.</summary>
    internal UploadedContent? Uploaded { get; init; }
}

/// <summary>
/// What was uploaded from a local file: the vault file and version it became, and the file's stamp and
/// <paramref name="Version"/> (identity and last change) when it was read. <paramref name="Replaces"/>: the deleted vault
/// file that its placeholder shows until it is marked. <paramref name="Hash"/>: of the content, if an application had the
/// file open for writing, as closing it changes the version too.
/// </summary>
internal readonly record struct UploadedContent(PlaceholderIdentity Identity, (DateTime Modified, long Size) Stamp, string? Replaces = null, FileVersion? Version = null, string? Hash = null)
{
    public bool IsFor(PlaceholderIdentity placeholder) => placeholder.Node == Identity.Node || placeholder.Node == Replaces;
}

/// <summary>A local file whose upload keeps failing since <paramref name="Since"/> (UTC), the last time with <paramref name="Message"/>.</summary>
public sealed record UploadProblem(string Path, string Message, DateTime Since);

/// <summary>Why the sync cycles of a vault fail since <paramref name="Since"/> (UTC): the error of the last one.</summary>
public sealed record SyncProblem(Exception Error, DateTime Since);
