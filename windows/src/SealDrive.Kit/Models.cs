using System.Text.Json;
using System.Text.Json.Serialization;

namespace SealDrive.Kit;

/// <summary>Where a vault's encrypted objects live.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(FolderStorage), "folder")]
public abstract record Storage;

/// <summary>A local folder (it may be inside a OneDrive, Google Drive or Dropbox folder, or on a network share).</summary>
public sealed record FolderStorage(string Path) : Storage;

/// <summary>What unlocks a vault.</summary>
public abstract record Credential
{
    public sealed record Password(string Secret) : Credential;

    /// <summary>The 24-word recovery phrase.</summary>
    public sealed record RecoveryKey(string Phrase) : Credential;

    /// <summary>A key bundle exported from an unlocked vault (kept behind Windows Hello).</summary>
    public sealed record KeyBundle(byte[] Bundle) : Credential;

    public sealed record Passkey(byte[] CredentialId, byte[] PrfOutput) : Credential;
}

/// <summary>What an import does when the name is taken.</summary>
public enum OnConflict
{
    Fail,
    NewVersion,
    KeepBoth,
    Skip,
}

/// <summary>An error reported by the core. <see cref="Code"/> is stable (NotFound, NameConflict, WrongCredentials, Locked…).</summary>
public sealed class SealDriveException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>Node flags (spec 06 §5).</summary>
[Flags]
public enum NodeConditions : uint
{
    None = 0,
    Recovered = 1,
    Cycle = 2,
    NameConflict = 4,
    VersionConflict = 8,
    Resurrected = 16,
}

public sealed record NodeInfo(
    string Id,
    string Parent,
    string Kind,
    string Name,
    ulong Size,
    long? Mtime,
    ulong CreatedMs,
    ulong ModifiedMs,
    string? Version,
    NodeConditions Flags,
    string State)
{
    public bool IsFolder => Kind == "folder";

    public bool HasVersionConflict => Flags.HasFlag(NodeConditions.VersionConflict);

    /// <summary>The file's modification time (its attribute, or when the current version was written).</summary>
    public DateTimeOffset Modified => DateTimeOffset.FromUnixTimeMilliseconds(Mtime ?? (long)ModifiedMs);

    public DateTimeOffset Created => DateTimeOffset.FromUnixTimeMilliseconds((long)CreatedMs);
}

public sealed record TrashItem(
    string Id,
    string Kind,
    string Name,
    string OriginalParent,
    string OriginalPath,
    ulong TrashedMs,
    string TrashedBy,
    ulong SizeEstimate,
    ulong ItemCount)
{
    public bool IsFolder => Kind == "folder";

    public DateTimeOffset Trashed => DateTimeOffset.FromUnixTimeMilliseconds((long)TrashedMs);
}

public sealed record VersionInfo(string Id, ulong Size, long Mtime, ulong CreatedMs, string Device, string DeviceName, bool Current, bool Conflict)
{
    public DateTimeOffset Created => DateTimeOffset.FromUnixTimeMilliseconds((long)CreatedMs);
}

public sealed record SlotInfo(string Id, string Kind, string? Label, uint? ArgonMKib, string? RpId, string? CredentialId, string? PrfSalt);

public sealed record RotatedSlot(string Id, bool IsRecoveryKey);

/// <summary>The unlock methods created by a master key rotation; <see cref="Problem"/> is a non-fatal cleanup failure.</summary>
public sealed record RotationResult(List<RotatedSlot> Slots, string? Problem)
{
    /// <summary>The phrase of the new recovery key, if one was asked for.</summary>
    [JsonIgnore]
    public string? RecoveryKey { get; init; }
}

public sealed record DeviceInfo(string Id, string Name, ulong FirstSeenMs, ulong LastSeenMs, bool ThisDevice);

/// <summary>A vault's public information, readable without a key.</summary>
/// <param name="VaultId">Null if the vault lost its <c>sealdrive.json</c>: see <see cref="Connection.IdentifyAsync"/>.</param>
/// <param name="Label">The label that anyone can read.</param>
/// <param name="Slots">The unlock methods.</param>
public sealed record VaultInfo(string? VaultId, string? Label, IReadOnlyList<SlotInfo> Slots);

public sealed record SearchResult(NodeInfo Node, string Path);

public sealed record UploadedVersion(string Node, string Version);

public sealed record SyncReport(
    int NewLogs,
    int AppliedTxns,
    int PendingTxns,
    int UnreadableLogs,
    ulong CheckpointGeneration,
    bool BaseChanged,
    bool RollbackSuspected,
    IReadOnlyList<string> ClockSkewDevices,
    bool NeedsReunlock)
{
    /// <summary>A newer version of SealDrive changed the vault: files can be read, and nothing can be saved.</summary>
    public bool NeedsUpdate { get; init; }

    /// <summary>The vault has no valid <c>sealdrive.json</c>, which is written again within minutes when possible.</summary>
    public bool MarkerMissing { get; init; }

    public int UnreadableCheckpoints { get; init; }
    public int RecoveryPending { get; init; }
    public string? RecoveryError { get; init; }
    public bool MaintenanceDeferred { get; init; }
}

public sealed record VerifyReport(
    bool Ok,
    int PacksChecked,
    int BlobsChecked,
    IReadOnlyList<string> MissingPacks,
    IReadOnlyList<string> SizeMismatches,
    IReadOnlyList<string> DamagedBlobs,
    IReadOnlyList<string> DamagedFiles,
    int UnreadableLogs,
    int UnreadableCheckpoints,
    bool RollbackSuspected,
    bool NeedsReunlock)
{
    /// <summary>What a newer version of SealDrive wrote was not checked.</summary>
    public bool NeedsUpdate { get; init; }

    /// <summary>The vault has no valid <c>sealdrive.json</c>, and it could not be written again.</summary>
    public bool MarkerMissing { get; init; }

    public bool Full { get; init; }
    public bool Incomplete { get; init; }
    public int PendingTransactions { get; init; }
    public int RecoveryPending { get; init; }
    public string? RecoveryError { get; init; }
    public IReadOnlyList<string> ChunksWithoutLocation { get; init; } = [];

    /// <summary>Unlock methods (kind, label and ID) whose file is damaged.</summary>
    public IReadOnlyList<string> DamagedUnlockMethods { get; init; } = [];

    /// <summary>Unlock methods whose file is no longer in the vault.</summary>
    public IReadOnlyList<string> MissingUnlockMethods { get; init; } = [];

    /// <summary>How many unlock methods an older version added: the vault has nothing to compare them with.</summary>
    public int UncheckedUnlockMethods { get; init; }

    /// <summary>What to tell the user about the unlock methods, or null.</summary>
    public string? UnlockMethodsMessage
    {
        get
        {
            List<string> parts = [];
            if (DamagedUnlockMethods.Count > 0)
            {
                parts.Add($"These unlock methods are damaged and no longer open the vault: {string.Join(", ", DamagedUnlockMethods)}.");
            }

            if (MissingUnlockMethods.Count > 0)
            {
                parts.Add($"These unlock methods are missing and no longer open the vault: {string.Join(", ", MissingUnlockMethods)}.");
            }

            if (parts.Count > 0)
            {
                parts.Add("Restore the \u201ckeys\u201d folder of the vault from a backup, or add new ones here.");
                return string.Join(' ', parts);
            }

            return UncheckedUnlockMethods == 0 ? null : $"{UncheckedUnlockMethods} unlock method(s) could not be checked: they were added by an older version.";
        }
    }
}

public sealed record VaultStats(
    ulong Folders,
    ulong Files,
    ulong LogicalBytes,
    ulong HistoryBytes,
    ulong TrashItems,
    ulong TrashBytes,
    ulong Versions,
    ulong Chunks,
    ulong Packs,
    ulong StoredBytes,
    ulong CondemnedPacks,
    ulong Logs,
    ulong Checkpoints,
    ulong CheckpointGeneration);

internal sealed record CreatedReply(string VaultId, string? Problem);

internal sealed record UnlockedReply(string VaultId, string Name);

internal sealed record IdentifiedReply(string VaultId);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, UseStringEnumConverter = false)]
[JsonSerializable(typeof(NodeInfo))]
[JsonSerializable(typeof(List<NodeInfo>))]
[JsonSerializable(typeof(List<TrashItem>))]
[JsonSerializable(typeof(List<VersionInfo>))]
[JsonSerializable(typeof(UploadedVersion))]
[JsonSerializable(typeof(List<SlotInfo>))]
[JsonSerializable(typeof(RotationResult))]
[JsonSerializable(typeof(List<DeviceInfo>))]
[JsonSerializable(typeof(List<SearchResult>))]
[JsonSerializable(typeof(VaultInfo))]
[JsonSerializable(typeof(SyncReport))]
[JsonSerializable(typeof(VerifyReport))]
[JsonSerializable(typeof(VaultStats))]
[JsonSerializable(typeof(PasswordStrength))]
[JsonSerializable(typeof(CreatedReply))]
[JsonSerializable(typeof(UnlockedReply))]
[JsonSerializable(typeof(IdentifiedReply))]
[JsonSerializable(typeof(Dictionary<string, JsonElement>))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(ulong))]
[JsonSerializable(typeof(int))]
[JsonSerializable(typeof(bool))]
internal sealed partial class KitJsonContext : JsonSerializerContext;
