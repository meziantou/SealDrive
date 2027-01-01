using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Windows.Win32;
using Windows.Win32.Storage.CloudFilters;

namespace SealDrive.Windows.CloudFiles;

/// <summary>How a vault's folder is registered with Windows (spec 16 §5.1).</summary>
public enum SyncRootRegistration
{
    /// <summary>Not registered.</summary>
    None,

    /// <summary>Registered with the shell: the folder appears in File Explorer's navigation pane with the app's icon.</summary>
    Shell,

    /// <summary>Registered with the Cloud Files filter only (placeholders work; no navigation-pane entry).</summary>
    FilterOnly,
}

/// <summary>Registers and unregisters a vault's local folder as a Cloud Files sync root.</summary>
public static unsafe class SyncRoot
{
    public const string ProviderName = "SealDrive";

    /// <summary>Identifies SealDrive to the Cloud Files platform; never changes.</summary>
    public static readonly Guid ProviderId = new("7d0b5d6c-5f0e-4c8e-9a51-2f3c7c1b8e64");

    private static string ProviderVersion => typeof(SyncRoot).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    /// <summary>The shell's ID of a vault's sync root: <c>SealDrive!&lt;user SID&gt;!&lt;vault ID&gt;</c>.</summary>
    public static string Id(string vaultId) => $"{ProviderName}!{WindowsIdentity.GetCurrent().User?.Value}!{vaultId}";

    /// <summary>
    /// Registers <paramref name="path"/> (created if missing) as the sync root of <paramref name="vaultId"/>. With
    /// <paramref name="shell"/>, tries the shell registration first (navigation pane entry), which Windows may refuse
    /// for an unpackaged app, then falls back to the Cloud Files filter registration.
    /// </summary>
    public static SyncRootRegistration Register(string path, string vaultId, string displayName, bool shell, string? iconPath = null)
    {
        var root = Directory.CreateDirectory(path);
        // Windows Search must not copy decrypted content into its index (spec 16 §5.5). New items may not inherit it: the
        // provider also sets it on its placeholders and on what it uploads. Before registering, which marks the root in sync.
        if (!root.Attributes.HasFlag(FileAttributes.NotContentIndexed))
        {
            root.Attributes |= FileAttributes.NotContentIndexed;
        }

        if (shell && TryRegisterWithShell(path, vaultId, displayName, iconPath))
        {
            return SyncRootRegistration.Shell;
        }

        var identity = Encoding.ASCII.GetBytes(vaultId);
        fixed (char* name = ProviderName)
        fixed (char* version = ProviderVersion)
        fixed (byte* id = identity)
        {
            var registration = new CF_SYNC_REGISTRATION
            {
                StructSize = (uint)sizeof(CF_SYNC_REGISTRATION),
                ProviderName = name,
                ProviderVersion = version,
                SyncRootIdentity = id,
                SyncRootIdentityLength = (uint)identity.Length,
                ProviderId = ProviderId,
            };
            var policies = Policies();
            CloudFilesApi.Check(
                PInvoke.CfRegisterSyncRoot(
                    path,
                    registration,
                    policies,
                    CF_REGISTER_FLAGS.CF_REGISTER_FLAG_UPDATE | CF_REGISTER_FLAGS.CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT | CF_REGISTER_FLAGS.CF_REGISTER_FLAG_MARK_IN_SYNC_ON_ROOT),
                $"register sync root {path}");
        }

        return SyncRootRegistration.FilterOnly;
    }

    /// <summary>
    /// The vault that a folder (or the one it is in) is registered for, or null if it isn't a sync root. For the folder of
    /// another app, such as OneDrive, it is whatever that app registered, never the ID of a vault.
    /// </summary>
    public static string? RegisteredFor(string path)
    {
        if (!Directory.Exists(path))
        {
            return null;
        }

        const int maxIdentity = 64 * 1024;
        var buffer = new byte[sizeof(CF_SYNC_ROOT_STANDARD_INFO) + maxIdentity];
        fixed (byte* p = buffer)
        {
            if (PInvoke.CfGetSyncRootInfoByPath(path, CF_SYNC_ROOT_INFO_CLASS.CF_SYNC_ROOT_INFO_STANDARD, p, (uint)buffer.Length, out _).Failed)
            {
                return null;
            }

            var info = (CF_SYNC_ROOT_STANDARD_INFO*)p;
            return Encoding.ASCII.GetString(new ReadOnlySpan<byte>(&info->SyncRootIdentity, (int)Math.Min(info->SyncRootIdentityLength, maxIdentity)));
        }
    }

    /// <summary>Unregisters the folder (its files stay; placeholders become plain files or empty stubs).</summary>
    public static void Unregister(string path, string vaultId)
    {
        try
        {
            global::Windows.Storage.Provider.StorageProviderSyncRootManager.Unregister(Id(vaultId));
        }
        catch (Exception e) when (e is COMException or ArgumentException or UnauthorizedAccessException or InvalidOperationException)
        {
            // Not registered with the shell.
        }

        var hr = PInvoke.CfUnregisterSyncRoot(path);
        const int notUnderSyncRoot = unchecked((int)0x80070186);
        const int fileNotFound = unchecked((int)0x80070002);
        const int pathNotFound = unchecked((int)0x80070003);
        if (hr.Failed && hr.Value is not (notUnderSyncRoot or fileNotFound or pathNotFound))
        {
            CloudFilesApi.Check(hr, $"unregister sync root {path}");
        }
    }

    // Spec 16 §5.1: files are downloaded whole when opened, folders are always populated by the provider ahead of time,
    // and any local change to content, attributes or times clears the in-sync state so it gets uploaded.
    private static CF_SYNC_POLICIES Policies() => new()
    {
        StructSize = (uint)sizeof(CF_SYNC_POLICIES),
        Hydration = new CF_HYDRATION_POLICY { Primary = CF_HYDRATION_POLICY_PRIMARY.CF_HYDRATION_POLICY_FULL },
        Population = new CF_POPULATION_POLICY { Primary = CF_POPULATION_POLICY_PRIMARY.CF_POPULATION_POLICY_ALWAYS_FULL },
        InSync = CF_INSYNC_POLICY.CF_INSYNC_POLICY_TRACK_ALL,
        HardLink = CF_HARDLINK_POLICY.CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement = CF_PLACEHOLDER_MANAGEMENT_POLICY.CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };

    private static bool TryRegisterWithShell(string path, string vaultId, string displayName, string? iconPath)
    {
        try
        {
            var folder = global::Windows.Storage.StorageFolder.GetFolderFromPathAsync(path).AsTask().GetAwaiter().GetResult();
            var info = new global::Windows.Storage.Provider.StorageProviderSyncRootInfo
            {
                Id = Id(vaultId),
                Path = folder,
                DisplayNameResource = displayName,
                IconResource = iconPath ?? $"{Environment.ProcessPath},0",
                HydrationPolicy = global::Windows.Storage.Provider.StorageProviderHydrationPolicy.Full,
                PopulationPolicy = global::Windows.Storage.Provider.StorageProviderPopulationPolicy.AlwaysFull,
                InSyncPolicy = global::Windows.Storage.Provider.StorageProviderInSyncPolicy.Default,
                HardlinkPolicy = global::Windows.Storage.Provider.StorageProviderHardlinkPolicy.None,
                ProtectionMode = global::Windows.Storage.Provider.StorageProviderProtectionMode.Unknown,
                ShowSiblingsAsGroup = false,
                Version = ProviderVersion,
                AllowPinning = true,
                Context = global::System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions.AsBuffer(Encoding.ASCII.GetBytes(vaultId)),
            };
            global::Windows.Storage.Provider.StorageProviderSyncRootManager.Register(info);
            return true;
        }
        catch (Exception e) when (e is COMException or ArgumentException or UnauthorizedAccessException or InvalidOperationException or FileNotFoundException)
        {
            return false;
        }
    }
}
