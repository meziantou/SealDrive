using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace SealDrive.Kit;

/// <summary>
/// An unlocked vault. <see cref="Lock"/> (or <see cref="Dispose"/>) erases its keys from memory.
/// </summary>
/// <remarks>
/// Calls run concurrently on the native handle (the core is thread-safe). Locking returns at once even while a long
/// import runs: the native handle is a <see cref="SafeHandle"/>, whose reference count keeps it alive until the last
/// call in flight returns; then it is freed. Calls made after locking fail with code <c>Locked</c>.
/// </remarks>
public sealed class Vault : IDisposable
{
    private readonly VaultHandle _handle;
    private volatile bool _locked;

    internal Vault(nint handle, string vaultId)
    {
        _handle = new VaultHandle(handle);
        VaultId = vaultId;
    }

    public string VaultId { get; }

    public bool IsLocked => _locked;

    /// <summary>Erases the keys. Calls already running finish first.</summary>
    public void Lock()
    {
        // A disposed SafeHandle that a running call still references is not closed yet and still accepts new
        // references: this flag refuses new calls at once.
        _locked = true;
        _handle.Dispose();
    }

    public void Dispose() => Lock();

    private T WithHandle<T>(Func<nint, T> f)
    {
        var added = false;
        try
        {
            try
            {
                _handle.DangerousAddRef(ref added);
            }
            catch (ObjectDisposedException)
            {
            }

            if (!added || _locked)
            {
                throw new SealDriveException("Locked", "the vault is locked");
            }

            return f(_handle.DangerousGetHandle());
        }
        finally
        {
            if (added)
            {
                _handle.DangerousRelease();
            }
        }
    }

    /// <summary>Calls a core method (see sealdrive-ffi <c>call</c>) and returns its raw JSON result.</summary>
    public Task<JsonElement> CallAsync(string method, JsonArray? args = null, bool longRunning = false, CancellationToken cancellationToken = default)
    {
        var a = (args ?? []).ToJsonString();
        return Blocking.Run(() => WithHandle(h => Reply.Take(NativeMethods.sd_vault_call(h, method, a))), longRunning, cancellationToken);
    }

    private async Task<T> CallAsync<T>(string method, JsonTypeInfo<T> type, JsonArray? args = null, CancellationToken cancellationToken = default)
    {
        var r = await CallAsync(method, args, cancellationToken: cancellationToken).ConfigureAwait(false);
        return r.Deserialize(type) ?? throw new SealDriveException("Error", $"{method}: missing result");
    }

    /// <summary>
    /// Calls a core method that takes a new password or creates a recovery key (see sealdrive-ffi <c>call_secret</c>): neither
    /// goes through JSON.
    /// </summary>
    private Task<(T Result, string? RecoveryKey)> CallSecretAsync<T>(string method, JsonTypeInfo<T> type, JsonArray args, string password = "") =>
        Blocking.Run(() => Reply.WithUtf8(password, bytes => WithHandle(h =>
        {
            var reply = NativeMethods.sd_vault_call_secret(h, method, args.ToJsonString(), bytes, (ulong)bytes.Length, out var phrase);
            return (Reply.Take(reply, type), Reply.TakePhrase(phrase));
        })));

    private static JsonArray A(params ReadOnlySpan<JsonNode?> args) => Reply.Args(args);

    private static KitJsonContext J => KitJsonContext.Default;

    // ---------- Sync and tree ----------

    public Task<SyncReport> SyncAsync(CancellationToken cancellationToken = default) => CallAsync("sync", J.SyncReport, cancellationToken: cancellationToken);

    /// <summary>Accepts the state the storage shows after a suspected rollback (a restored backup, for example).</summary>
    public Task AcceptRollbackAsync() => CallAsync("accept_rollback");

    /// <summary>
    /// The user says that the date of this PC is right: automatic deletion, paused after a long absence or because of a
    /// device with a wrong date, resumes.
    /// </summary>
    public Task ConfirmDateAsync() => CallAsync("confirm_date");

    /// <summary>A number that changes whenever what the vault shows changes (local or synced edits).</summary>
    public Task<ulong> ChangeCounterAsync() => CallAsync("change_counter", J.UInt64);

    public Task<string> DisplayNameAsync() => CallAsync("display_name", J.String);

    public Task<string> DeviceIdAsync() => CallAsync("device_id", J.String);

    /// <summary>The children of a folder ("" for the root), sorted by name.</summary>
    public Task<List<NodeInfo>> ListAsync(string folder = "") => CallAsync("list", J.ListNodeInfo, A(folder));

    public Task<List<NodeInfo>> ListTrashedFolderAsync(string folder) => CallAsync("list_trashed_folder", J.ListNodeInfo, A(folder));

    public Task<NodeInfo> StatAsync(string node) => CallAsync("stat", J.NodeInfo, A(node));

    /// <summary>The node's path ("/a/b"), or null if it is not active.</summary>
    public async Task<string?> PathOfAsync(string node)
    {
        var r = await CallAsync("path_of", A(node)).ConfigureAwait(false);
        return r.ValueKind == JsonValueKind.String ? r.GetString() : null;
    }

    public Task<string> ResolvePathAsync(string path) => CallAsync("resolve_path", J.String, A(path));

    public Task<List<SearchResult>> SearchAsync(string query) => CallAsync("search", J.ListSearchResult, A(query));

    public Task<string> CreateFolderAsync(string parent, string name) => CallAsync("create_folder", J.String, A(parent, name));

    /// <summary>Creates the folders of a path that do not exist; returns the last one.</summary>
    public Task<string> MkdirPAsync(string path) => CallAsync("mkdir_p", J.String, A(path));

    public Task RenameAsync(string node, string name) => CallAsync("rename", A(node, name));

    public Task MoveAsync(string node, string parent, string? name = null) => CallAsync("move", name is null ? A(node, parent) : A(node, parent, name));

    /// <summary>Copies a node into <paramref name="parent"/>; a taken name gets a suffix like "Docs (1)".</summary>
    public Task<string> CopyAsync(string node, string parent) => CallAsync("copy", J.String, A(node, parent));

    // ---------- Recycle bin and versions ----------

    public Task TrashAsync(IEnumerable<string> nodes) => CallAsync("trash", A(Reply.Ids(nodes)));

    public Task<List<TrashItem>> ListTrashAsync() => CallAsync("list_trash", J.ListTrashItem);

    /// <summary>Restores an item to where it was, or into <paramref name="folder"/>.</summary>
    public Task RestoreAsync(string node, string? folder = null) => CallAsync("restore", folder is null ? A(node) : A(node, folder));

    /// <summary>Deletes recycle bin items for good.</summary>
    public Task PurgeAsync(IEnumerable<string> nodes) => CallAsync("purge", A(Reply.Ids(nodes)));

    public Task<int> EmptyTrashAsync() => CallAsync("empty_trash", J.Int32);

    public Task<List<VersionInfo>> VersionsAsync(string node) => CallAsync("versions", J.ListVersionInfo, A(node));

    public Task RestoreVersionAsync(string node, string version) => CallAsync("restore_version", A(node, version));

    public Task DeleteVersionAsync(string node, string version) => CallAsync("delete_version", A(node, version));

    public Task ResolveConflictAsync(string node, string keepVersion) => CallAsync("resolve_conflict", A(node, keepVersion));

    // ---------- Settings, keys, devices ----------

    public Task<Dictionary<string, JsonElement>> SettingsAsync() => CallAsync("settings", J.DictionaryStringJsonElement);

    public Task SetSettingAsync(string key, bool value) => CallAsync("set_setting", A(key, value));

    public Task SetSettingAsync(string key, ulong value) => CallAsync("set_setting", A(key, value));

    public Task SetSettingAsync(string key, string value) => CallAsync("set_setting", A(key, value));

    public Task<List<DeviceInfo>> DevicesAsync() => CallAsync("devices", J.ListDeviceInfo);

    public Task<List<SlotInfo>> KeySlotsAsync() => CallAsync("key_slots", J.ListSlotInfo);

    public async Task<string> AddPasswordSlotAsync(string password, string? label = null) =>
        (await CallSecretAsync("add_password_slot", J.String, label is null ? A() : A(label), password).ConfigureAwait(false)).Result;

    /// <summary>Adds a recovery key slot; returns its 24-word phrase.</summary>
    public async Task<string> AddRecoverySlotAsync() =>
        (await CallSecretAsync("add_recovery_slot", J.String, A()).ConfigureAwait(false)).RecoveryKey
            ?? throw new SealDriveException("Error", "add_recovery_slot: missing result");

    public Task RemoveSlotAsync(string slot) => CallAsync("remove_slot", A(slot));

    public async Task<string> ChangePasswordAsync(string slot, string newPassword) =>
        (await CallSecretAsync("change_password", J.String, A(slot), newPassword).ConfigureAwait(false)).Result;

    /// <summary>
    /// Replaces the master key so that old passwords, removed unlock methods, copies of old key files and
    /// saved key bundles (Windows Hello) stop working. Every unlock method is replaced by
    /// <paramref name="password"/> (and a new recovery key when <paramref name="recoveryKey"/>); other
    /// passwords and passkeys must be added again. Call <see cref="MigrateAsync"/> afterwards.
    /// </summary>
    /// <param name="removeSlot">An unlock method being removed at the same time, or null.</param>
    public async Task<RotationResult> RotateMasterKeyAsync(string password, bool recoveryKey, string? removeSlot = null)
    {
        var specs = new JsonArray(new JsonObject { ["kind"] = "password" });
        if (recoveryKey)
        {
            specs.Add((JsonNode)new JsonObject { ["kind"] = "recovery" });
        }

        var call = removeSlot is null
            ? CallSecretAsync("rotate_master_key", J.RotationResult, A(specs), password)
            : CallSecretAsync("remove_slot_and_rotate", J.RotationResult, A(removeSlot, specs), password);
        var (result, phrase) = await call.ConfigureAwait(false);
        return result with { RecoveryKey = phrase };
    }

    /// <summary>Re-encrypts the vault under the current master key after a rotation.</summary>
    public Task<JsonElement> MigrateAsync(CancellationToken cancellationToken = default) => CallAsync("migrate", longRunning: true, cancellationToken: cancellationToken);

    public Task SetPublicLabelAsync(string? label) => CallAsync("set_public_label", A(label ?? ""));

    /// <summary>The vault's keys, for the Windows Hello unlock. Store it only behind Windows Hello.</summary>
    public Task<byte[]> ExportKeyBundleAsync() => Blocking.Run(() => WithHandle(h =>
    {
        Reply.Take(NativeMethods.sd_vault_export_key_bundle(h, out var bundle));
        return Reply.TakeSecret(bundle) ?? throw new SealDriveException("Error", "missing result");
    }));

    // ---------- Maintenance ----------

    public Task<JsonElement> MaintenanceAsync(CancellationToken cancellationToken = default) => CallAsync("maintenance", longRunning: true, cancellationToken: cancellationToken);

    public async Task<VerifyReport> VerifyAsync(bool full)
    {
        var r = await CallAsync("verify", A(full), longRunning: true).ConfigureAwait(false);
        return r.Deserialize(J.VerifyReport)!;
    }

    public Task<VaultStats> StatsAsync() => CallAsync("stats", J.VaultStats);

    public Task CheckpointAsync() => CallAsync("checkpoint");

    // ---------- File content ----------

    /// <summary>Encrypts a local file into the vault. Returns the node ID ("" when skipped).</summary>
    public Task<string> ImportFileAsync(string source, string parent, string? name = null, OnConflict onConflict = OnConflict.Fail, CancellationToken cancellationToken = default)
    {
        var n = name ?? Path.GetFileName(source);
        var c = onConflict.ToWire();
        return Blocking.Run(() => WithHandle(h => Reply.Take(NativeMethods.sd_vault_import_file(h, parent, n, source, c, 0)).GetString() ?? ""), longRunning: true, cancellationToken);
    }

    /// <summary>Returns the exact node and revision uploaded, or null if the file was skipped.</summary>
    public async Task<UploadedVersion?> ImportFileWithIdsAsync(string source, string parent, string? name = null, OnConflict onConflict = OnConflict.Fail, CancellationToken cancellationToken = default)
    {
        var args = A(parent, name ?? Path.GetFileName(source), source, onConflict.ToWire());
        var result = await CallAsync("import_file", args, longRunning: true, cancellationToken).ConfigureAwait(false);
        return result.Deserialize(J.UploadedVersion);
    }

    /// <summary>
    /// Encrypts a local file as a new version of the file <paramref name="node"/>, wherever it now is.
    /// <paramref name="baseVersion"/> is the version the content was edited from (null: the current one): if another
    /// device added a version since, the two become a version conflict instead of one silently replacing the other. Returns the node ID.
    /// </summary>
    public Task<string> ImportVersionAsync(string source, string node, string? baseVersion, CancellationToken cancellationToken = default) =>
        Blocking.Run(() => WithHandle(h => Reply.Take(NativeMethods.sd_vault_import_version(h, node, baseVersion ?? "", source, 0)).GetString() ?? ""), longRunning: true, cancellationToken);

    /// <summary>Like <see cref="ImportVersionAsync"/>, but returns both the node and the revision actually uploaded.</summary>
    public async Task<UploadedVersion> ImportVersionWithIdsAsync(string source, string node, string? baseVersion, CancellationToken cancellationToken = default)
    {
        var result = await CallAsync("import_version", A(node, baseVersion ?? "", source), longRunning: true, cancellationToken).ConfigureAwait(false);
        return result.Deserialize(J.UploadedVersion) ?? throw new SealDriveException("Error", "import_version: missing result");
    }

    /// <summary>Decrypts a file (or one of its versions) to <paramref name="destination"/>, written to a temporary file then renamed. Returns its size.</summary>
    public Task<ulong> ExportFileAsync(string node, string destination, string? version = null, CancellationToken cancellationToken = default) =>
        Blocking.Run(() => WithHandle(h => Reply.Take(NativeMethods.sd_vault_export_file(h, node, version ?? "", destination, 0)).GetUInt64()), longRunning: true, cancellationToken);

    /// <summary>
    /// Opens a file (or one of its versions) for reading by parts, for callers that must not wait for the whole file.
    /// Until it is disposed, the reader keeps the keys in memory, even after <see cref="Lock"/>.
    /// </summary>
    public Task<VaultReader> OpenReadAsync(string node, string? version = null, CancellationToken cancellationToken = default) =>
        Blocking.Run(() => WithHandle(h =>
        {
            var size = Reply.Take(NativeMethods.sd_vault_open_read(h, node, version ?? "", out var reader)).GetInt64();
            return new VaultReader(reader, size);
        }), cancellationToken: cancellationToken);

    private sealed class VaultHandle : SafeHandle
    {
        public VaultHandle(nint handle)
            : base(0, ownsHandle: true) => SetHandle(handle);

        public override bool IsInvalid => handle == 0;

        protected override bool ReleaseHandle()
        {
            NativeMethods.sd_vault_free(handle);
            return true;
        }
    }
}
